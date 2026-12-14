package risk

import (
	"net/url"
	"sort"
	"strings"

	"vuln-alert-scanner/internal/extractor"
	"vuln-alert-scanner/internal/feeds"
)

// RiskLevel indicates alert severity prioritized by real-world exploitation likelihood.
type RiskLevel string

const (
	RiskCritical RiskLevel = "CRITICAL"
	RiskHigh     RiskLevel = "HIGH"
	RiskMedium   RiskLevel = "MEDIUM"
)

// Finding is a prioritized, actionable vulnerability that passed CISA KEV or EPSS filtering.
type Finding struct {
	PURL           string
	PackageName    string
	CurrentVersion string
	AdvisoryID     string
	CVEIDs         []string
	PrimaryCVE     string
	Summary        string
	FixedVersions  []string
	IsKEV          bool
	KEVDetail      *feeds.KEVDetail
	EPSSScore      float64 // 0.00 - 1.00
	EPSSPercent    float64 // 0.0 - 100.0
	RiskLevel      RiskLevel
	AdvisoryURL    string
}

// Evaluator scores OSV findings against CISA KEV and FIRST EPSS and filters out low-risk noise.
type Evaluator struct {
	EPSSThreshold float64
}

// NewEvaluator constructs a Risk Filtering Engine with the given EPSS probability threshold (0.0 - 1.0).
func NewEvaluator(epssThreshold float64) *Evaluator {
	return &Evaluator{EPSSThreshold: epssThreshold}
}

// Evaluate filters and prioritizes vulnerabilities matched from OSV.dev.
func (e *Evaluator) Evaluate(
	osvMatches map[string][]feeds.OSVVulnerability,
	pkgByPURL map[string]extractor.Package,
	kevMap map[string]feeds.KEVDetail,
	epssMap map[string]float64,
) []Finding {
	var findings []Finding
	seen := make(map[string]struct{})

	for purl, vulns := range osvMatches {
		pkgName, curVersion := resolvePackageMeta(purl, pkgByPURL)

		for _, vuln := range vulns {
			dedupKey := purl + "::" + vuln.ID
			if _, exists := seen[dedupKey]; exists {
				continue
			}
			seen[dedupKey] = struct{}{}

			cves := extractCVEs(vuln)

			var (
				isKEV      bool
				kevDetail  *feeds.KEVDetail
				maxEPSS    float64
				primaryCVE string
			)

			for _, cve := range cves {
				if primaryCVE == "" {
					primaryCVE = cve
				}
				if detail, ok := kevMap[cve]; ok {
					isKEV = true
					d := detail
					kevDetail = &d
					primaryCVE = cve
				}
				if score, ok := epssMap[cve]; ok && score > maxEPSS {
					maxEPSS = score
					if !isKEV {
						primaryCVE = cve
					}
				}
			}

			// Core Risk Filtering rule: alert only if actively exploited (CISA KEV) OR EPSS >= threshold.
			if !isKEV && maxEPSS < e.EPSSThreshold {
				continue
			}

			if primaryCVE == "" {
				primaryCVE = vuln.ID
			}

			fixedVersions := extractFixedVersions(vuln, pkgName)
			advisoryURL := extractAdvisoryURL(vuln)
			summary := strings.TrimSpace(vuln.Summary)
			if summary == "" {
				summary = firstLine(vuln.Details)
			}

			findings = append(findings, Finding{
				PURL:           purl,
				PackageName:    pkgName,
				CurrentVersion: curVersion,
				AdvisoryID:     vuln.ID,
				CVEIDs:         cves,
				PrimaryCVE:     primaryCVE,
				Summary:        summary,
				FixedVersions:  fixedVersions,
				IsKEV:          isKEV,
				KEVDetail:      kevDetail,
				EPSSScore:      maxEPSS,
				EPSSPercent:    maxEPSS * 100.0,
				RiskLevel:      classifyRisk(isKEV, maxEPSS, e.EPSSThreshold),
				AdvisoryURL:    advisoryURL,
			})
		}
	}

	sort.Slice(findings, func(i, j int) bool {
		if findings[i].IsKEV != findings[j].IsKEV {
			return findings[i].IsKEV
		}
		if findings[i].EPSSScore != findings[j].EPSSScore {
			return findings[i].EPSSScore > findings[j].EPSSScore
		}
		if findings[i].PURL != findings[j].PURL {
			return findings[i].PURL < findings[j].PURL
		}
		return findings[i].AdvisoryID < findings[j].AdvisoryID
	})

	return findings
}

func classifyRisk(isKEV bool, epss, threshold float64) RiskLevel {
	if isKEV {
		return RiskCritical
	}
	highCutoff := 0.70
	if threshold > highCutoff {
		highCutoff = threshold
	}
	if epss >= highCutoff {
		return RiskHigh
	}
	return RiskMedium
}

func extractCVEs(vuln feeds.OSVVulnerability) []string {
	seen := make(map[string]struct{})
	var out []string
	add := func(id string) {
		u := strings.ToUpper(strings.TrimSpace(id))
		if !strings.HasPrefix(u, "CVE-") {
			return
		}
		if _, ok := seen[u]; ok {
			return
		}
		seen[u] = struct{}{}
		out = append(out, u)
	}

	add(vuln.ID)
	for _, alias := range vuln.Aliases {
		add(alias)
	}
	sort.Strings(out)
	return out
}

func extractFixedVersions(vuln feeds.OSVVulnerability, pkgName string) []string {
	collect := func(matchPkgName bool) []string {
		seen := make(map[string]struct{})
		var fixed []string
		for _, aff := range vuln.Affected {
			if matchPkgName && pkgName != "" {
				if !strings.EqualFold(aff.Package.Name, pkgName) {
					continue
				}
			}
			for _, r := range aff.Ranges {
				for _, ev := range r.Events {
					v := strings.TrimSpace(ev.Fixed)
					if v == "" {
						continue
					}
					if _, exists := seen[v]; !exists {
						seen[v] = struct{}{}
						fixed = append(fixed, v)
					}
				}
			}
		}
		return fixed
	}

	if matched := collect(true); len(matched) > 0 {
		return matched
	}
	return collect(false)
}

func extractAdvisoryURL(vuln feeds.OSVVulnerability) string {
	for _, ref := range vuln.References {
		if strings.EqualFold(ref.Type, "ADVISORY") && ref.URL != "" {
			return ref.URL
		}
	}
	if len(vuln.References) > 0 && vuln.References[0].URL != "" {
		return vuln.References[0].URL
	}
	if vuln.ID != "" {
		return "https://osv.dev/vulnerability/" + url.PathEscape(vuln.ID)
	}
	return ""
}

func resolvePackageMeta(purl string, pkgByPURL map[string]extractor.Package) (name, version string) {
	if pkg, ok := pkgByPURL[purl]; ok {
		return pkg.Name, pkg.Version
	}
	// Fallback parser for pkg:npm/<encoded-name>@<version>
	trimmed := strings.TrimPrefix(purl, "pkg:npm/")
	if at := strings.LastIndex(trimmed, "@"); at > 0 {
		rawName := trimmed[:at]
		version = trimmed[at+1:]
		if unescaped, err := url.PathUnescape(rawName); err == nil {
			name = unescaped
		} else {
			name = rawName
		}
		return name, version
	}
	return purl, ""
}

func firstLine(s string) string {
	s = strings.TrimSpace(s)
	if idx := strings.IndexAny(s, "\r\n"); idx != -1 {
		s = s[:idx]
	}
	if len(s) > 180 {
		return s[:177] + "..."
	}
	return s
}
