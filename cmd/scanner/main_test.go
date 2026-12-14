package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"vuln-alert-scanner/internal/config"
)

func TestRunPipelineEndToEnd_ZeroCodeExposure(t *testing.T) {
	// 1. Create a realistic mock NestJS + Prisma repository.
	repoDir := t.TempDir()
	lockJSON := `{
		"name": "order-service",
		"lockfileVersion": 3,
		"packages": {
			"": { "name": "order-service", "version": "1.0.0" },
			"node_modules/@nestjs/core": { "version": "10.3.0" },
			"node_modules/@prisma/client": { "version": "5.15.0" },
			"node_modules/lodash": { "version": "4.17.20" },
			"node_modules/@mycompany/secret-billing": { "version": "1.0.0" }
		}
	}`
	if err := os.WriteFile(filepath.Join(repoDir, "package-lock.json"), []byte(lockJSON), 0o600); err != nil {
		t.Fatal(err)
	}

	srcDir := filepath.Join(repoDir, "src", "orders")
	if err := os.MkdirAll(srcDir, 0o755); err != nil {
		t.Fatal(err)
	}
	serviceCode := `import { Injectable } from '@nestjs/core';
import { PrismaClient } from '@prisma/client';
import { SecretAlgorithm } from '@mycompany/secret-billing';
import { LocalHelper } from '@app/common';
import * as _ from 'lodash';
`
	if err := os.WriteFile(filepath.Join(srcDir, "orders.service.ts"), []byte(serviceCode), 0o600); err != nil {
		t.Fatal(err)
	}

	// 2. Stand up mock threat intelligence feeds and assert ZERO internal data ever leaks outbound.
	var outboundPayloads []string

	mockServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/kev.json":
			_, _ = w.Write([]byte(`{
				"vulnerabilities": [
					{
						"cveID": "CVE-2024-88888",
						"vulnerabilityName": "Prisma Critical Issue",
						"dueDate": "2026-12-31"
					}
				]
			}`))

		case r.URL.Path == "/epss.csv.gz":
			var buf bytes.Buffer
			gz := gzip.NewWriter(&buf)
			_, _ = gz.Write([]byte("#model_version:v2023.03.01\ncve,epss,percentile\nCVE-2024-88888,0.40,0.95\nCVE-2021-23337,0.86,0.99\n"))
			_ = gz.Close()
			_, _ = w.Write(buf.Bytes())

		case r.Method == http.MethodPost && r.URL.Path == "/v1/querybatch":
			raw, _ := io.ReadAll(r.Body)
			outboundPayloads = append(outboundPayloads, string(raw))

			var req struct {
				Queries []struct {
					Package struct {
						PURL string `json:"purl"`
					} `json:"package"`
				} `json:"queries"`
			}
			_ = json.Unmarshal(raw, &req)

			type stub struct {
				ID string `json:"id"`
			}
			type resItem struct {
				Vulns []stub `json:"vulns,omitempty"`
			}
			results := make([]resItem, len(req.Queries))
			for i, q := range req.Queries {
				switch q.Package.PURL {
				case "pkg:npm/%40prisma/client@5.15.0":
					results[i] = resItem{Vulns: []stub{{ID: "GHSA-prisma-kev"}}}
				case "pkg:npm/lodash@4.17.20":
					results[i] = resItem{Vulns: []stub{{ID: "GHSA-lodash-high"}}}
				}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"results": results})

		case r.Method == http.MethodGet && r.URL.Path == "/v1/vulns/GHSA-prisma-kev":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":      "GHSA-prisma-kev",
				"summary": "Critical issue in Prisma Client",
				"aliases": []string{"CVE-2024-88888"},
				"affected": []map[string]any{
					{
						"package": map[string]any{"ecosystem": "npm", "name": "@prisma/client"},
						"ranges": []map[string]any{
							{"type": "SEMVER", "events": []map[string]any{{"fixed": "5.16.0"}}},
						},
					},
				},
			})

		case r.Method == http.MethodGet && r.URL.Path == "/v1/vulns/GHSA-lodash-high":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":      "GHSA-lodash-high",
				"summary": "Command Injection in lodash",
				"aliases": []string{"CVE-2021-23337"},
				"affected": []map[string]any{
					{
						"package": map[string]any{"ecosystem": "npm", "name": "lodash"},
						"ranges": []map[string]any{
							{"type": "SEMVER", "events": []map[string]any{{"fixed": "4.17.21"}}},
						},
					},
				},
			})

		default:
			http.NotFound(w, r)
		}
	}))
	defer mockServer.Close()

	cfg := &config.Config{
		TargetRepoDir:       repoDir,
		TargetRepoName:      "order-service",
		InternalPkgPrefixes: []string{"@mycompany/"},
		AllowedEcosystems:   []string{"npm"},
		OnlyUsedInCode:      true,
		EPSSThreshold:       0.50,
		OSVConcurrency:      4,
		HTTPTimeout:         10 * time.Second,
		CISAKEVURL:          mockServer.URL + "/kev.json",
		FIRSTEPSSURL:        mockServer.URL + "/epss.csv.gz",
		OSVBaseURL:          mockServer.URL,
		SMTPPort:            587,
		DryRun:              true,
	}

	var reportOut bytes.Buffer
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))

	if err := run(context.Background(), cfg, logger, &reportOut); err != nil {
		t.Fatalf("end-to-end run failed: %v", err)
	}

	// Assert Zero-Code Exposure: no internal package, TS alias, filename, or source code leaked outbound.
	joinedOutbound := strings.Join(outboundPayloads, "\n")
	for _, forbidden := range []string{"@mycompany", "secret-billing", "@app/common", "orders.service.ts", "SecretAlgorithm", "order-service"} {
		if strings.Contains(joinedOutbound, forbidden) {
			t.Fatalf("SECURITY VIOLATION: outbound payload leaked %q: %s", forbidden, joinedOutbound)
		}
	}

	// Assert internal report contains both prioritized findings with exact file/line traceability.
	report := reportOut.String()
	for _, expected := range []string{
		"[CRITICAL - CISA KEV] order-service: 2 actionable vulnerability alert(s)",
		"CVE-2024-88888",
		"5.16.0",
		"src/orders/orders.service.ts:2",
		"CVE-2021-23337",
		"86.0%",
		"4.17.21",
		"src/orders/orders.service.ts:5",
	} {
		if !strings.Contains(report, expected) {
			t.Errorf("report missing %q:\n%s", expected, report)
		}
	}
}
