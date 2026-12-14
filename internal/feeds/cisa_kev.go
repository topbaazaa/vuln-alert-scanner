package feeds

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
)

// KEVDetail holds key metadata from CISA's Known Exploited Vulnerabilities catalog.
type KEVDetail struct {
	CVEID                      string `json:"cveID"`
	VendorProject              string `json:"vendorProject"`
	Product                    string `json:"product"`
	VulnerabilityName          string `json:"vulnerabilityName"`
	DateAdded                  string `json:"dateAdded"`
	ShortDescription           string `json:"shortDescription"`
	RequiredAction             string `json:"requiredAction"`
	DueDate                    string `json:"dueDate"`
	KnownRansomwareCampaignUse string `json:"knownRansomwareCampaignUse"`
}

type kevCatalog struct {
	CatalogVersion  string      `json:"catalogVersion"`
	Vulnerabilities []KEVDetail `json:"vulnerabilities"`
}

// FetchCISAKEV downloads and parses the CISA KEV JSON feed into a map keyed by uppercased CVE ID.
func FetchCISAKEV(ctx context.Context, client *http.Client, feedURL string) (map[string]KEVDetail, error) {
	if client == nil {
		client = http.DefaultClient
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, feedURL, nil)
	if err != nil {
		return nil, fmt.Errorf("create CISA KEV request: %w", err)
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "vuln-alert-scanner/1.0")

	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch CISA KEV feed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return nil, fmt.Errorf("CISA KEV feed returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}

	var catalog kevCatalog
	if err := json.NewDecoder(resp.Body).Decode(&catalog); err != nil {
		return nil, fmt.Errorf("decode CISA KEV JSON: %w", err)
	}

	kevMap := make(map[string]KEVDetail, len(catalog.Vulnerabilities))
	for _, v := range catalog.Vulnerabilities {
		id := strings.ToUpper(strings.TrimSpace(v.CVEID))
		if id == "" {
			continue
		}
		v.CVEID = id
		kevMap[id] = v
	}

	return kevMap, nil
}
