package feeds

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
)

const osvBatchMaxSize = 1000

// OSVClient interacts with the OSV.dev REST API using ONLY public package PURLs.
type OSVClient struct {
	BaseURL     string
	HTTPClient  *http.Client
	Concurrency int
}

// OSVVulnerability represents a vulnerability advisory returned by GET /v1/vulns/{id}.
type OSVVulnerability struct {
	ID         string         `json:"id"`
	Summary    string         `json:"summary"`
	Details    string         `json:"details"`
	Aliases    []string       `json:"aliases"`
	Affected   []OSVAffected  `json:"affected"`
	References []OSVReference `json:"references"`
	Severity   []OSVSeverity  `json:"severity"`
}

type OSVAffected struct {
	Package OSVPackage `json:"package"`
	Ranges  []OSVRange `json:"ranges"`
}

type OSVPackage struct {
	Ecosystem string `json:"ecosystem"`
	Name      string `json:"name"`
	PURL      string `json:"purl"`
}

type OSVRange struct {
	Type   string     `json:"type"`
	Events []OSVEvent `json:"events"`
}

type OSVEvent struct {
	Introduced   string `json:"introduced,omitempty"`
	Fixed        string `json:"fixed,omitempty"`
	LastAffected string `json:"last_affected,omitempty"`
}

type OSVReference struct {
	Type string `json:"type"`
	URL  string `json:"url"`
}

type OSVSeverity struct {
	Type  string `json:"type"`
	Score string `json:"score"`
}

type osvBatchRequest struct {
	Queries []osvQuery `json:"queries"`
}

type osvQuery struct {
	Package osvQueryPackage `json:"package"`
}

type osvQueryPackage struct {
	PURL string `json:"purl"`
}

type osvBatchResponse struct {
	Results []osvBatchResult `json:"results"`
}

type osvBatchResult struct {
	Vulns []osvVulnStub `json:"vulns"`
}

type osvVulnStub struct {
	ID string `json:"id"`
}

// NewOSVClient creates an OSV.dev API client with safe defaults.
func NewOSVClient(baseURL string, httpClient *http.Client, concurrency int) *OSVClient {
	if baseURL == "" {
		baseURL = "https://api.osv.dev"
	}
	if httpClient == nil {
		httpClient = http.DefaultClient
	}
	if concurrency < 1 {
		concurrency = 5
	}
	return &OSVClient{
		BaseURL:     strings.TrimRight(baseURL, "/"),
		HTTPClient:  httpClient,
		Concurrency: concurrency,
	}
}

// QueryPURLs performs POST /v1/querybatch for all PURLs and concurrently fetches full
// advisory details via GET /v1/vulns/{id} for every unique vulnerability ID discovered.
// Returns a map of PURL -> slice of full OSVVulnerability records.
func (c *OSVClient) QueryPURLs(ctx context.Context, purls []string) (map[string][]OSVVulnerability, error) {
	if len(purls) == 0 {
		return map[string][]OSVVulnerability{}, nil
	}

	// Step 1: Batch query OSV to collect vuln IDs per PURL.
	purlToIDs := make(map[string][]string)
	uniqueIDs := make(map[string]struct{})

	for start := 0; start < len(purls); start += osvBatchMaxSize {
		end := start + osvBatchMaxSize
		if end > len(purls) {
			end = len(purls)
		}
		chunk := purls[start:end]

		batchRes, err := c.queryBatchChunk(ctx, chunk)
		if err != nil {
			return nil, err
		}
		if len(batchRes.Results) != len(chunk) {
			return nil, fmt.Errorf("OSV querybatch result length mismatch: sent %d, got %d", len(chunk), len(batchRes.Results))
		}

		for i, res := range batchRes.Results {
			if len(res.Vulns) == 0 {
				continue
			}
			purl := chunk[i]
			for _, v := range res.Vulns {
				if v.ID == "" {
					continue
				}
				purlToIDs[purl] = append(purlToIDs[purl], v.ID)
				uniqueIDs[v.ID] = struct{}{}
			}
		}
	}

	if len(uniqueIDs) == 0 {
		return map[string][]OSVVulnerability{}, nil
	}

	// Step 2: Fetch full vulnerability details concurrently via a bounded worker pool.
	ids := make([]string, 0, len(uniqueIDs))
	for id := range uniqueIDs {
		ids = append(ids, id)
	}

	detailsByID, err := c.fetchVulnDetailsConcurrent(ctx, ids)
	if err != nil {
		return nil, err
	}

	out := make(map[string][]OSVVulnerability, len(purlToIDs))
	for purl, vulnIDs := range purlToIDs {
		vulns := make([]OSVVulnerability, 0, len(vulnIDs))
		for _, id := range vulnIDs {
			if detail, ok := detailsByID[id]; ok {
				vulns = append(vulns, detail)
			}
		}
		if len(vulns) > 0 {
			out[purl] = vulns
		}
	}

	return out, nil
}

func (c *OSVClient) queryBatchChunk(ctx context.Context, purls []string) (*osvBatchResponse, error) {
	reqPayload := osvBatchRequest{
		Queries: make([]osvQuery, len(purls)),
	}
	for i, p := range purls {
		reqPayload.Queries[i] = osvQuery{
			Package: osvQueryPackage{PURL: p},
		}
	}

	bodyBytes, err := json.Marshal(reqPayload)
	if err != nil {
		return nil, fmt.Errorf("marshal OSV batch request: %w", err)
	}

	endpoint := c.BaseURL + "/v1/querybatch"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(bodyBytes))
	if err != nil {
		return nil, fmt.Errorf("create OSV batch request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "vuln-alert-scanner/1.0")

	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("call OSV querybatch: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return nil, fmt.Errorf("OSV querybatch returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}

	var batchRes osvBatchResponse
	if err := json.NewDecoder(resp.Body).Decode(&batchRes); err != nil {
		return nil, fmt.Errorf("decode OSV querybatch response: %w", err)
	}
	return &batchRes, nil
}

func (c *OSVClient) fetchVulnDetail(ctx context.Context, id string) (OSVVulnerability, error) {
	endpoint := fmt.Sprintf("%s/v1/vulns/%s", c.BaseURL, url.PathEscape(id))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return OSVVulnerability{}, fmt.Errorf("create OSV vuln request for %s: %w", id, err)
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "vuln-alert-scanner/1.0")

	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return OSVVulnerability{}, fmt.Errorf("fetch OSV vuln %s: %w", id, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return OSVVulnerability{}, fmt.Errorf("OSV vuln %s returned HTTP %d: %s", id, resp.StatusCode, strings.TrimSpace(string(body)))
	}

	var vuln OSVVulnerability
	if err := json.NewDecoder(resp.Body).Decode(&vuln); err != nil {
		return OSVVulnerability{}, fmt.Errorf("decode OSV vuln %s: %w", id, err)
	}
	return vuln, nil
}

func (c *OSVClient) fetchVulnDetailsConcurrent(ctx context.Context, ids []string) (map[string]OSVVulnerability, error) {
	workers := c.Concurrency
	if workers > len(ids) {
		workers = len(ids)
	}

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	jobs := make(chan string)
	results := make(map[string]OSVVulnerability, len(ids))
	var mu sync.Mutex
	var firstErr error
	var errOnce sync.Once

	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for id := range jobs {
				if ctx.Err() != nil {
					return
				}
				vuln, err := c.fetchVulnDetail(ctx, id)
				if err != nil {
					errOnce.Do(func() {
						firstErr = err
						cancel()
					})
					return
				}
				mu.Lock()
				results[id] = vuln
				mu.Unlock()
			}
		}()
	}

	for _, id := range ids {
		select {
		case <-ctx.Done():
		case jobs <- id:
		}
		if ctx.Err() != nil {
			break
		}
	}
	close(jobs)
	wg.Wait()

	if firstErr != nil {
		return nil, firstErr
	}
	return results, nil
}
