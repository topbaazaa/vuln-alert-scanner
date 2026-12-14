package risk

import (
	"testing"

	"vuln-alert-scanner/internal/extractor"
	"vuln-alert-scanner/internal/feeds"
)

func TestEvaluator_PrioritizesKEVAndFiltersLowEPSS(t *testing.T) {
	pkgByPURL := map[string]extractor.Package{
		"pkg:npm/%40prisma/client@5.15.0": {Name: "@prisma/client", Version: "5.15.0", PURL: "pkg:npm/%40prisma/client@5.15.0"},
		"pkg:npm/lodash@4.17.20":          {Name: "lodash", Version: "4.17.20", PURL: "pkg:npm/lodash@4.17.20"},
		"pkg:npm/lowrisk@1.0.0":           {Name: "lowrisk", Version: "1.0.0", PURL: "pkg:npm/lowrisk@1.0.0"},
	}

	osvMatches := map[string][]feeds.OSVVulnerability{
		"pkg:npm/lodash@4.17.20": {
			{
				ID:      "GHSA-35jh-r3h4-6jhm",
				Summary: "Command Injection in lodash",
				Aliases: []string{"CVE-2021-23337"},
				Affected: []feeds.OSVAffected{
					{
						Package: feeds.OSVPackage{Ecosystem: "npm", Name: "lodash"},
						Ranges:  []feeds.OSVRange{{Events: []feeds.OSVEvent{{Introduced: "0"}, {Fixed: "4.17.21"}}}},
					},
				},
			},
		},
		"pkg:npm/%40prisma/client@5.15.0": {
			{
				ID:      "GHSA-kev-0001",
				Summary: "Actively exploited RCE",
				Aliases: []string{"CVE-2024-99999"},
				Affected: []feeds.OSVAffected{
					{
						Package: feeds.OSVPackage{Ecosystem: "npm", Name: "@prisma/client"},
						Ranges:  []feeds.OSVRange{{Events: []feeds.OSVEvent{{Fixed: "5.16.2"}}}},
					},
				},
			},
		},
		"pkg:npm/lowrisk@1.0.0": {
			{
				ID:      "GHSA-low-0002",
				Summary: "Noise vulnerability below threshold",
				Aliases: []string{"CVE-2022-00001"},
			},
		},
	}

	kevMap := map[string]feeds.KEVDetail{
		"CVE-2024-99999": {
			CVEID:          "CVE-2024-99999",
			RequiredAction: "Upgrade immediately",
			DueDate:        "2026-01-15",
		},
	}

	epssMap := map[string]float64{
		"CVE-2024-99999": 0.35, // Below threshold, but MUST still alert because it's in CISA KEV!
		"CVE-2021-23337": 0.82, // High EPSS >= 0.50 -> alerts as HIGH
		"CVE-2022-00001": 0.04, // Low EPSS & not KEV -> filtered out
	}

	eval := NewEvaluator(0.50)
	findings := eval.Evaluate(osvMatches, pkgByPURL, kevMap, epssMap)

	if len(findings) != 2 {
		t.Fatalf("expected 2 prioritized findings, got %d: %+v", len(findings), findings)
	}

	// First finding must be the CISA KEV critical one.
	if !findings[0].IsKEV || findings[0].RiskLevel != RiskCritical || findings[0].PrimaryCVE != "CVE-2024-99999" {
		t.Errorf("expected CISA KEV finding first, got %+v", findings[0])
	}
	if len(findings[0].FixedVersions) != 1 || findings[0].FixedVersions[0] != "5.16.2" {
		t.Errorf("expected fixed version 5.16.2, got %v", findings[0].FixedVersions)
	}

	// Second finding must be lodash HIGH EPSS.
	if findings[1].IsKEV || findings[1].RiskLevel != RiskHigh || findings[1].PrimaryCVE != "CVE-2021-23337" {
		t.Errorf("expected lodash HIGH finding second, got %+v", findings[1])
	}
	if findings[1].EPSSPercent < 81.9 || findings[1].EPSSPercent > 82.1 {
		t.Errorf("expected EPSSPercent ~82.0, got %v", findings[1].EPSSPercent)
	}
}
