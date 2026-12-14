package notifier

import (
	"strings"
	"testing"
	"time"

	"vuln-alert-scanner/internal/feeds"
	"vuln-alert-scanner/internal/risk"
	"vuln-alert-scanner/internal/storage"
)

func TestJoinAndRenderReport(t *testing.T) {
	repo := storage.NewInMemoryMappingRepo()
	repo.Add("pkg:npm/%40prisma/client@5.15.0", storage.CodeLocation{
		Repo:     "order-service",
		FilePath: "src/prisma/prisma.service.ts",
		Line:     12,
	})

	findings := []risk.Finding{
		{
			PURL:           "pkg:npm/%40prisma/client@5.15.0",
			PackageName:    "@prisma/client",
			CurrentVersion: "5.15.0",
			AdvisoryID:     "GHSA-demo-1111",
			PrimaryCVE:     "CVE-2024-99999",
			Summary:        "Critical remote execution vulnerability",
			FixedVersions:  []string{"5.16.2"},
			IsKEV:          true,
			KEVDetail:      &feeds.KEVDetail{CVEID: "CVE-2024-99999", DueDate: "2026-01-15"},
			EPSSScore:      0.912,
			EPSSPercent:    91.2,
			RiskLevel:      risk.RiskCritical,
			AdvisoryURL:    "https://osv.dev/vulnerability/GHSA-demo-1111",
		},
	}

	items := JoinFindingsWithMappings(findings, repo)
	subject, textBody, htmlBody, err := RenderReport("order-service", 24, items, time.Date(2026, 12, 14, 9, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatalf("RenderReport error: %v", err)
	}

	if !strings.Contains(subject, "[CRITICAL - CISA KEV]") {
		t.Errorf("expected CRITICAL CISA KEV subject prefix, got %q", subject)
	}
	for _, needle := range []string{"CVE-2024-99999", "91.2%", "5.16.2", "src/prisma/prisma.service.ts:12", "ACTIVE EXPLOITATION"} {
		if !strings.Contains(textBody, needle) {
			t.Errorf("text report missing %q:\n%s", needle, textBody)
		}
	}
	if !strings.Contains(htmlBody, "src/prisma/prisma.service.ts:12") || !strings.Contains(htmlBody, "91.2%") {
		t.Errorf("html report missing expected details:\n%s", htmlBody)
	}
}
