package feeds

import (
	"bufio"
	"compress/gzip"
	"context"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
)

// FetchFIRSTEPSS downloads and stream-parses the daily FIRST EPSS gzipped CSV feed.
// Comment lines beginning with '#' and the CSV header row are skipped.
// Returns a map of uppercased CVE_ID -> EPSS probability score (0.0 to 1.0).
func FetchFIRSTEPSS(ctx context.Context, client *http.Client, feedURL string) (map[string]float64, error) {
	if client == nil {
		client = http.DefaultClient
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, feedURL, nil)
	if err != nil {
		return nil, fmt.Errorf("create FIRST EPSS request: %w", err)
	}
	req.Header.Set("User-Agent", "vuln-alert-scanner/1.0")

	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch FIRST EPSS feed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return nil, fmt.Errorf("FIRST EPSS feed returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}

	gzReader, err := gzip.NewReader(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("open FIRST EPSS gzip stream: %w", err)
	}
	defer gzReader.Close()

	return ParseEPSSCSVStream(gzReader)
}

// ParseEPSSCSVStream parses a plain-text EPSS CSV stream line-by-line into map[CVE_ID]float64.
func ParseEPSSCSVStream(r io.Reader) (map[string]float64, error) {
	scores := make(map[string]float64, 250000)

	scanner := bufio.NewScanner(r)
	buf := make([]byte, 0, 64*1024)
	scanner.Buffer(buf, 1024*1024)

	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}

		// Expected format: cve,epss,percentile
		parts := strings.Split(line, ",")
		if len(parts) < 2 {
			continue
		}

		cve := strings.ToUpper(strings.TrimSpace(parts[0]))
		if cve == "" || cve == "CVE" {
			continue
		}

		score, err := strconv.ParseFloat(strings.TrimSpace(parts[1]), 64)
		if err != nil {
			continue
		}
		scores[cve] = score
	}

	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("stream FIRST EPSS CSV: %w", err)
	}

	return scores, nil
}
