package config

import (
	"testing"
	"time"
)

func mapLookup(m map[string]string) func(string) (string, bool) {
	return func(k string) (string, bool) {
		v, ok := m[k]
		return v, ok
	}
}

func TestLoadFromLookup_ValidFullConfig(t *testing.T) {
	env := map[string]string{
		"TARGET_REPO_DIR":       "/workspace/order-service",
		"TARGET_REPO_NAME":      "order-service",
		"INTERNAL_PKG_PREFIXES": "@mycompany/, @internal/",
		"ONLY_USED_IN_CODE":     "false",
		"EPSS_THRESHOLD":        "0.75",
		"OSV_CONCURRENCY":       "8",
		"HTTP_TIMEOUT_SECONDS":  "45",
		"SMTP_HOST":             "smtp.internal.company.com",
		"SMTP_PORT":             "2525",
		"SMTP_USER":             "security-bot@company.com",
		"SMTP_PASS":             "secret",
		"ALERT_RECIPIENTS":      "dev-team@company.com, sec@company.com",
	}

	cfg, err := LoadFromLookup(mapLookup(env))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if cfg.TargetRepoName != "order-service" {
		t.Errorf("got repo name %q, want order-service", cfg.TargetRepoName)
	}
	if len(cfg.InternalPkgPrefixes) != 2 || cfg.InternalPkgPrefixes[0] != "@mycompany/" || cfg.InternalPkgPrefixes[1] != "@internal/" {
		t.Errorf("unexpected InternalPkgPrefixes: %#v", cfg.InternalPkgPrefixes)
	}
	if cfg.OnlyUsedInCode {
		t.Errorf("expected OnlyUsedInCode=false")
	}
	if cfg.EPSSThreshold != 0.75 {
		t.Errorf("got EPSSThreshold=%v, want 0.75", cfg.EPSSThreshold)
	}
	if cfg.OSVConcurrency != 8 {
		t.Errorf("got OSVConcurrency=%d, want 8", cfg.OSVConcurrency)
	}
	if cfg.HTTPTimeout != 45*time.Second {
		t.Errorf("got HTTPTimeout=%v, want 45s", cfg.HTTPTimeout)
	}
	if cfg.SMTPFrom != "security-bot@company.com" {
		t.Errorf("got SMTPFrom=%q, want security-bot@company.com", cfg.SMTPFrom)
	}
	if len(cfg.AlertRecipients) != 2 {
		t.Errorf("got %d recipients, want 2", len(cfg.AlertRecipients))
	}
}

func TestLoadFromLookup_DryRunAllowsNoSMTP(t *testing.T) {
	env := map[string]string{
		"TARGET_REPO_DIR": "/workspace/payment-api",
		"DRY_RUN":         "true",
	}
	cfg, err := LoadFromLookup(mapLookup(env))
	if err != nil {
		t.Fatalf("unexpected error in dry run: %v", err)
	}
	if cfg.TargetRepoName != "payment-api" {
		t.Errorf("expected derived TargetRepoName payment-api, got %q", cfg.TargetRepoName)
	}
	if !cfg.OnlyUsedInCode {
		t.Errorf("expected default OnlyUsedInCode=true")
	}
	if cfg.EPSSThreshold != 0.50 {
		t.Errorf("expected default EPSSThreshold=0.50, got %v", cfg.EPSSThreshold)
	}
}

func TestLoadFromLookup_ValidationErrors(t *testing.T) {
	cases := []struct {
		name string
		env  map[string]string
	}{
		{
			name: "missing target dir",
			env:  map[string]string{"DRY_RUN": "true"},
		},
		{
			name: "missing smtp when not dry run",
			env:  map[string]string{"TARGET_REPO_DIR": "/repo"},
		},
		{
			name: "epss threshold out of range",
			env:  map[string]string{"TARGET_REPO_DIR": "/repo", "DRY_RUN": "true", "EPSS_THRESHOLD": "1.5"},
		},
		{
			name: "zero concurrency",
			env:  map[string]string{"TARGET_REPO_DIR": "/repo", "DRY_RUN": "true", "OSV_CONCURRENCY": "0"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := LoadFromLookup(mapLookup(tc.env)); err == nil {
				t.Fatalf("expected error for case %q, got nil", tc.name)
			}
		})
	}
}
