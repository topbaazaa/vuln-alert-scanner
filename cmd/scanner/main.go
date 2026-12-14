package main

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"vuln-alert-scanner/internal/config"
	"vuln-alert-scanner/internal/extractor"
	"vuln-alert-scanner/internal/feeds"
	"vuln-alert-scanner/internal/notifier"
	"vuln-alert-scanner/internal/risk"
	"vuln-alert-scanner/internal/storage"
)

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))

	cfg, err := config.Load()
	if err != nil {
		logger.Error("configuration error", "error", err)
		os.Exit(1)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	if err := run(ctx, cfg, logger, os.Stdout); err != nil {
		logger.Error("scanner execution failed", "error", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, cfg *config.Config, logger *slog.Logger, out io.Writer) error {
	start := time.Now()
	logger.Info("starting zero-code-exposure vulnerability scan",
		"repo", cfg.TargetRepoName,
		"only_used_in_code", cfg.OnlyUsedInCode,
		"epss_threshold", cfg.EPSSThreshold,
		"dry_run", cfg.DryRun,
	)

	// =========================================================================
	// Step 1: Internal Offline Extraction (strictly inside private network)
	// =========================================================================
	pkgFilter := extractor.NewFilter(cfg.AllowedEcosystems, cfg.InternalPkgPrefixes)
	lockRes, err := extractor.ParseNPMLockfile(cfg.TargetRepoDir, pkgFilter)
	if err != nil {
		return fmt.Errorf("step 1 (parse lockfile): %w", err)
	}

	mappingRepo := storage.NewInMemoryMappingRepo()
	if err := extractor.MapTypeScriptImports(cfg.TargetRepoDir, cfg.TargetRepoName, lockRes, mappingRepo); err != nil {
		return fmt.Errorf("step 1 (map TypeScript imports): %w", err)
	}

	var targetPURLs []string
	if cfg.OnlyUsedInCode {
		targetPURLs = mappingRepo.UsedPURLs()
	} else {
		targetPURLs = lockRes.AllPURLs()
	}

	logger.Info("offline extraction complete",
		"public_lockfile_packages", len(lockRes.Packages),
		"code_mapped_purls", len(mappingRepo.UsedPURLs()),
		"purls_selected_for_query", len(targetPURLs),
	)

	if len(targetPURLs) == 0 {
		logger.Info("no public PURLs selected for vulnerability lookup; exiting cleanly")
		return nil
	}

	// =========================================================================
	// Step 2: Threat Intelligence Feed Ingestion (CISA KEV + FIRST EPSS)
	// =========================================================================
	httpClient := &http.Client{Timeout: cfg.HTTPTimeout}

	var (
		kevMap  map[string]feeds.KEVDetail
		epssMap map[string]float64
		kevErr  error
		epssErr error
		wg      sync.WaitGroup
	)

	wg.Add(2)
	go func() {
		defer wg.Done()
		kevMap, kevErr = feeds.FetchCISAKEV(ctx, httpClient, cfg.CISAKEVURL)
	}()
	go func() {
		defer wg.Done()
		epssMap, epssErr = feeds.FetchFIRSTEPSS(ctx, httpClient, cfg.FIRSTEPSSURL)
	}()
	wg.Wait()

	if kevErr != nil {
		return fmt.Errorf("step 2 (CISA KEV): %w", kevErr)
	}
	if epssErr != nil {
		return fmt.Errorf("step 2 (FIRST EPSS): %w", epssErr)
	}

	logger.Info("threat intelligence feeds loaded",
		"cisa_kev_count", len(kevMap),
		"first_epss_count", len(epssMap),
	)

	// =========================================================================
	// Step 3: Vulnerability Query (PURL-only outbound) & Risk Scoring
	// =========================================================================
	osvClient := feeds.NewOSVClient(cfg.OSVBaseURL, httpClient, cfg.OSVConcurrency)
	osvMatches, err := osvClient.QueryPURLs(ctx, targetPURLs)
	if err != nil {
		return fmt.Errorf("step 3 (OSV query): %w", err)
	}

	evaluator := risk.NewEvaluator(cfg.EPSSThreshold)
	findings := evaluator.Evaluate(osvMatches, lockRes.ByPURL, kevMap, epssMap)

	logger.Info("vulnerability evaluation complete",
		"matched_purls", len(osvMatches),
		"actionable_findings", len(findings),
	)

	if len(findings) == 0 {
		logger.Info("no actionable vulnerabilities passed risk thresholds; no alert sent",
			"duration", time.Since(start).String(),
		)
		return nil
	}

	// =========================================================================
	// Step 4: Internal Code Mapping Join & SMTP Alert Notification
	// =========================================================================
	alertItems := notifier.JoinFindingsWithMappings(findings, mappingRepo)

	if cfg.DryRun {
		subject, textBody, _, err := notifier.RenderReport(cfg.TargetRepoName, len(targetPURLs), alertItems, time.Now())
		if err != nil {
			return fmt.Errorf("step 4 (render dry-run report): %w", err)
		}
		_, _ = fmt.Fprintf(out, "Subject: %s\n\n%s", subject, textBody)
		logger.Info("dry-run report printed to stdout", "duration", time.Since(start).String())
		return nil
	}

	smtpNotifier := notifier.NewSMTPNotifier(notifier.SMTPConfig{
		Host:        cfg.SMTPHost,
		Port:        cfg.SMTPPort,
		User:        cfg.SMTPUser,
		Pass:        cfg.SMTPPass,
		From:        cfg.SMTPFrom,
		Recipients:  cfg.AlertRecipients,
		UseStartTLS: cfg.SMTPUseStartTLS,
	})
	if err := smtpNotifier.Send(cfg.TargetRepoName, len(targetPURLs), alertItems); err != nil {
		return fmt.Errorf("step 4 (send SMTP alert): %w", err)
	}

	logger.Info("security alert email sent successfully",
		"recipients_count", len(cfg.AlertRecipients),
		"findings_count", len(alertItems),
		"duration", time.Since(start).String(),
	)
	return nil
}
