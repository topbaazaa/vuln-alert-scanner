package feeds

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestFetchCISAKEV(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"catalogVersion": "2026.01.01",
			"vulnerabilities": [
				{
					"cveID": "cve-2024-12345",
					"vendorProject": "Acme",
					"product": "Widget",
					"vulnerabilityName": "Acme RCE",
					"dateAdded": "2024-06-01",
					"requiredAction": "Upgrade immediately",
					"dueDate": "2024-06-22"
				}
			]
		}`))
	}))
	defer srv.Close()

	client := &http.Client{Timeout: 5 * time.Second}
	kevMap, err := FetchCISAKEV(context.Background(), client, srv.URL)
	if err != nil {
		t.Fatalf("FetchCISAKEV error: %v", err)
	}

	detail, ok := kevMap["CVE-2024-12345"]
	if !ok {
		t.Fatalf("expected CVE-2024-12345 in KEV map, got %+v", kevMap)
	}
	if detail.VulnerabilityName != "Acme RCE" {
		t.Errorf("got VulnerabilityName %q, want Acme RCE", detail.VulnerabilityName)
	}
}

func TestFetchFIRSTEPSS_GzipStreamSkipsComments(t *testing.T) {
	csvBody := "#model_version:v2023.03.01,score_date:2026-01-01T00:00:00+0000\n" +
		"cve,epss,percentile\n" +
		"CVE-2024-12345,0.87321,0.9912\n" +
		"cve-2023-99999,0.12000,0.4500\n"

	var gzBuf bytes.Buffer
	gz := gzip.NewWriter(&gzBuf)
	_, _ = gz.Write([]byte(csvBody))
	_ = gz.Close()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/gzip")
		_, _ = w.Write(gzBuf.Bytes())
	}))
	defer srv.Close()

	scores, err := FetchFIRSTEPSS(context.Background(), srv.Client(), srv.URL)
	if err != nil {
		t.Fatalf("FetchFIRSTEPSS error: %v", err)
	}

	if got := scores["CVE-2024-12345"]; got != 0.87321 {
		t.Errorf("got EPSS %v, want 0.87321", got)
	}
	if got := scores["CVE-2023-99999"]; got != 0.12 {
		t.Errorf("got EPSS %v, want 0.12", got)
	}
	if len(scores) != 2 {
		t.Errorf("expected 2 EPSS scores, got %d", len(scores))
	}
}

func TestOSVClient_QueryPURLsBatchAndConcurrentDetails(t *testing.T) {
	var detailCalls atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1/querybatch":
			var req osvBatchRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			// Verify only PURLs were sent (Zero-Code Exposure).
			if len(req.Queries) != 2 {
				http.Error(w, "expected 2 queries", http.StatusBadRequest)
				return
			}
			if req.Queries[0].Package.PURL != "pkg:npm/lodash@4.17.20" {
				http.Error(w, "unexpected purl", http.StatusBadRequest)
				return
			}
			_ = json.NewEncoder(w).Encode(osvBatchResponse{
				Results: []osvBatchResult{
					{Vulns: []osvVulnStub{{ID: "GHSA-xxxx-1111"}}},
					{Vulns: []osvVulnStub{{ID: "GHSA-xxxx-1111"}, {ID: "GHSA-yyyy-2222"}}},
				},
			})

		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/v1/vulns/"):
			detailCalls.Add(1)
			id := strings.TrimPrefix(r.URL.Path, "/v1/vulns/")
			_ = json.NewEncoder(w).Encode(OSVVulnerability{
				ID:      id,
				Summary: "Test vulnerability " + id,
				Aliases: []string{"CVE-2024-55555"},
				Affected: []OSVAffected{
					{
						Package: OSVPackage{Ecosystem: "npm", Name: "lodash"},
						Ranges: []OSVRange{
							{
								Type:   "SEMVER",
								Events: []OSVEvent{{Introduced: "0"}, {Fixed: "4.17.21"}},
							},
						},
					},
				},
			})

		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	osvClient := NewOSVClient(srv.URL, srv.Client(), 3)
	matches, err := osvClient.QueryPURLs(context.Background(), []string{
		"pkg:npm/lodash@4.17.20",
		"pkg:npm/%40nestjs/core@10.3.0",
	})
	if err != nil {
		t.Fatalf("QueryPURLs error: %v", err)
	}

	// Duplicate vuln ID across 2 PURLs must only trigger 1 GET /v1/vulns/{id} call per unique ID.
	if got := detailCalls.Load(); got != 2 {
		t.Errorf("expected 2 unique detail calls, got %d", got)
	}
	if len(matches["pkg:npm/lodash@4.17.20"]) != 1 {
		t.Errorf("expected 1 vuln for lodash, got %d", len(matches["pkg:npm/lodash@4.17.20"]))
	}
	if len(matches["pkg:npm/%40nestjs/core@10.3.0"]) != 2 {
		t.Errorf("expected 2 vulns for @nestjs/core, got %d", len(matches["pkg:npm/%40nestjs/core@10.3.0"]))
	}
}
