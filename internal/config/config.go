package config

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const (
	DefaultCISAKEVURL   = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
	DefaultFIRSTEPSSURL = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
	DefaultOSVBaseURL   = "https://api.osv.dev"
)

// Config holds all runtime settings loaded from environment variables / K8s Secrets.
type Config struct {
	TargetRepoDir       string
	TargetRepoName      string
	InternalPkgPrefixes []string
	AllowedEcosystems   []string
	OnlyUsedInCode      bool

	EPSSThreshold  float64
	OSVConcurrency int
	HTTPTimeout    time.Duration

	CISAKEVURL   string
	FIRSTEPSSURL string
	OSVBaseURL   string

	SMTPHost        string
	SMTPPort        int
	SMTPUser        string
	SMTPPass        string
	SMTPFrom        string
	SMTPUseStartTLS bool
	AlertRecipients []string
	DryRun          bool
}

// Load reads configuration from process environment variables and validates it.
func Load() (*Config, error) {
	return LoadFromLookup(os.LookupEnv)
}

// LoadFromLookup allows deterministic unit testing without mutating global env.
func LoadFromLookup(lookup func(string) (string, bool)) (*Config, error) {
	get := func(key string) string {
		v, _ := lookup(key)
		return strings.TrimSpace(v)
	}

	cfg := &Config{
		TargetRepoDir:       get("TARGET_REPO_DIR"),
		TargetRepoName:      get("TARGET_REPO_NAME"),
		InternalPkgPrefixes: parseCSV(get("INTERNAL_PKG_PREFIXES")),
		AllowedEcosystems:   parseCSV(get("ALLOWED_ECOSYSTEMS")),
		OnlyUsedInCode:      true,
		EPSSThreshold:       0.50,
		OSVConcurrency:      5,
		HTTPTimeout:         30 * time.Second,
		CISAKEVURL:          DefaultCISAKEVURL,
		FIRSTEPSSURL:        DefaultFIRSTEPSSURL,
		OSVBaseURL:          DefaultOSVBaseURL,
		SMTPHost:            get("SMTP_HOST"),
		SMTPPort:            587,
		SMTPUser:            get("SMTP_USER"),
		SMTPPass:            get("SMTP_PASS"),
		SMTPFrom:            get("SMTP_FROM"),
		SMTPUseStartTLS:     true,
		AlertRecipients:     parseCSV(get("ALERT_RECIPIENTS")),
		DryRun:              false,
	}

	if len(cfg.AllowedEcosystems) == 0 {
		cfg.AllowedEcosystems = []string{"npm"}
	}
	for i, eco := range cfg.AllowedEcosystems {
		cfg.AllowedEcosystems[i] = strings.ToLower(eco)
	}

	if v := get("ONLY_USED_IN_CODE"); v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			return nil, fmt.Errorf("invalid ONLY_USED_IN_CODE %q: %w", v, err)
		}
		cfg.OnlyUsedInCode = b
	}

	if v := get("EPSS_THRESHOLD"); v != "" {
		f, err := strconv.ParseFloat(v, 64)
		if err != nil {
			return nil, fmt.Errorf("invalid EPSS_THRESHOLD %q: %w", v, err)
		}
		cfg.EPSSThreshold = f
	}

	if v := get("OSV_CONCURRENCY"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil {
			return nil, fmt.Errorf("invalid OSV_CONCURRENCY %q: %w", v, err)
		}
		cfg.OSVConcurrency = n
	}

	if v := get("HTTP_TIMEOUT_SECONDS"); v != "" {
		secs, err := strconv.Atoi(v)
		if err != nil {
			return nil, fmt.Errorf("invalid HTTP_TIMEOUT_SECONDS %q: %w", v, err)
		}
		cfg.HTTPTimeout = time.Duration(secs) * time.Second
	}

	if v := get("CISA_KEV_URL"); v != "" {
		cfg.CISAKEVURL = v
	}
	if v := get("FIRST_EPSS_URL"); v != "" {
		cfg.FIRSTEPSSURL = v
	}
	if v := get("OSV_API_BASE_URL"); v != "" {
		cfg.OSVBaseURL = strings.TrimRight(v, "/")
	}

	if v := get("SMTP_PORT"); v != "" {
		p, err := strconv.Atoi(v)
		if err != nil {
			return nil, fmt.Errorf("invalid SMTP_PORT %q: %w", v, err)
		}
		cfg.SMTPPort = p
	}

	if v := get("SMTP_USE_STARTTLS"); v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			return nil, fmt.Errorf("invalid SMTP_USE_STARTTLS %q: %w", v, err)
		}
		cfg.SMTPUseStartTLS = b
	}

	if v := get("DRY_RUN"); v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			return nil, fmt.Errorf("invalid DRY_RUN %q: %w", v, err)
		}
		cfg.DryRun = b
	}

	if cfg.TargetRepoName == "" && cfg.TargetRepoDir != "" {
		cfg.TargetRepoName = filepath.Base(filepath.Clean(cfg.TargetRepoDir))
	}

	if cfg.SMTPFrom == "" {
		if strings.Contains(cfg.SMTPUser, "@") {
			cfg.SMTPFrom = cfg.SMTPUser
		} else {
			cfg.SMTPFrom = "security-bot@localhost"
		}
	}

	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return cfg, nil
}

// Validate checks required fields and safe value ranges.
func (c *Config) Validate() error {
	var errs []error

	if c.TargetRepoDir == "" {
		errs = append(errs, errors.New("TARGET_REPO_DIR is required"))
	}
	if c.EPSSThreshold < 0.0 || c.EPSSThreshold > 1.0 {
		errs = append(errs, fmt.Errorf("EPSS_THRESHOLD must be between 0.0 and 1.0, got %v", c.EPSSThreshold))
	}
	if c.OSVConcurrency < 1 {
		errs = append(errs, fmt.Errorf("OSV_CONCURRENCY must be >= 1, got %d", c.OSVConcurrency))
	}
	if c.HTTPTimeout <= 0 {
		errs = append(errs, fmt.Errorf("HTTP_TIMEOUT_SECONDS must be > 0, got %v", c.HTTPTimeout))
	}
	if c.SMTPPort < 1 || c.SMTPPort > 65535 {
		errs = append(errs, fmt.Errorf("SMTP_PORT must be between 1 and 65535, got %d", c.SMTPPort))
	}
	if !c.DryRun {
		if c.SMTPHost == "" {
			errs = append(errs, errors.New("SMTP_HOST is required when DRY_RUN is false"))
		}
		if len(c.AlertRecipients) == 0 {
			errs = append(errs, errors.New("ALERT_RECIPIENTS is required when DRY_RUN is false"))
		}
	}

	return errors.Join(errs...)
}

func parseCSV(raw string) []string {
	if raw == "" {
		return nil
	}
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if trimmed := strings.TrimSpace(p); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}
