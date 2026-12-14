package notifier

import (
	"bytes"
	"crypto/tls"
	"fmt"
	htmltmpl "html/template"
	"net"
	"net/smtp"
	"strings"
	texttmpl "text/template"
	"time"

	"vuln-alert-scanner/internal/risk"
	"vuln-alert-scanner/internal/storage"
)

// AlertItem joins a prioritized external vulnerability finding with internal source locations.
type AlertItem struct {
	Finding   risk.Finding
	Locations []storage.CodeLocation
}

// SMTPConfig holds parameters for sending alert emails over an internal SMTP server.
type SMTPConfig struct {
	Host        string
	Port        int
	User        string
	Pass        string
	From        string
	Recipients  []string
	UseStartTLS bool
}

// SMTPNotifier renders vulnerability reports and delivers them via net/smtp.
type SMTPNotifier struct {
	cfg SMTPConfig
}

// NewSMTPNotifier creates a new SMTPNotifier.
func NewSMTPNotifier(cfg SMTPConfig) *SMTPNotifier {
	return &SMTPNotifier{cfg: cfg}
}

// JoinFindingsWithMappings merges external vulnerability findings with internal code locations.
func JoinFindingsWithMappings(findings []risk.Finding, repo storage.MappingRepository) []AlertItem {
	items := make([]AlertItem, 0, len(findings))
	for _, f := range findings {
		var locs []storage.CodeLocation
		if repo != nil {
			locs = repo.GetByPURL(f.PURL)
		}
		items = append(items, AlertItem{
			Finding:   f,
			Locations: locs,
		})
	}
	return items
}

type reportTemplateData struct {
	RepoName     string
	ScannedPURLs int
	TotalAlerts  int
	KEVCount     int
	GeneratedAt  string
	Items        []AlertItem
}

var textReportTmpl = texttmpl.Must(texttmpl.New("report-text").Funcs(texttmpl.FuncMap{
	"join": strings.Join,
	"fmtPct": func(v float64) string {
		return fmt.Sprintf("%.1f%%", v)
	},
}).Parse(`[Zero-Code-Exposure Security Alert]
Repository     : {{.RepoName}}
Generated At   : {{.GeneratedAt}}
Scanned PURLs  : {{.ScannedPURLs}}
Actionable CVEs: {{.TotalAlerts}} (CISA KEV Active Exploitation: {{.KEVCount}})
========================================================================
{{range $idx, $item := .Items}}
#{{ $item.Finding.RiskLevel }} | {{ $item.Finding.PrimaryCVE }} ({{ $item.Finding.AdvisoryID }})
  Package        : {{ $item.Finding.PackageName }}@{{ $item.Finding.CurrentVersion }}
  PURL           : {{ $item.Finding.PURL }}
  EPSS Risk      : {{ fmtPct $item.Finding.EPSSPercent }} (30-day exploitation probability)
  CISA KEV       : {{ if $item.Finding.IsKEV }}YES - ACTIVE EXPLOITATION{{ if $item.Finding.KEVDetail }} (Due: {{ $item.Finding.KEVDetail.DueDate }}){{ end }}{{ else }}No{{ end }}
  Fixed Version  : {{ if $item.Finding.FixedVersions }}{{ join $item.Finding.FixedVersions ", " }}{{ else }}No fixed version published yet{{ end }}
  Summary        : {{ $item.Finding.Summary }}
  Advisory URL   : {{ $item.Finding.AdvisoryURL }}
  Code Locations :{{ if $item.Locations }}{{ range $item.Locations }}
    - {{ .Repo }} :: {{ .FilePath }}:{{ .Line }}{{ end }}{{ else }}
    - Indirect / transitive dependency (no direct import found in .ts files){{ end }}
------------------------------------------------------------------------
{{end}}`))

var htmlReportTmpl = htmltmpl.Must(htmltmpl.New("report-html").Funcs(htmltmpl.FuncMap{
	"join": strings.Join,
	"fmtPct": func(v float64) string {
		return fmt.Sprintf("%.1f%%", v)
	},
	"badgeColor": func(level risk.RiskLevel) string {
		switch level {
		case risk.RiskCritical:
			return "#b91c1c"
		case risk.RiskHigh:
			return "#c2410c"
		default:
			return "#a16207"
		}
	},
}).Parse(`<!DOCTYPE html>
<html>
<head><meta charset="UTF-8"></head>
<body style="font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Arial, sans-serif; color: #1f2937; line-height: 1.5;">
  <h2 style="margin-bottom: 4px;">Security Vulnerability Alert: {{.RepoName}}</h2>
  <p style="color: #4b5563; margin-top: 0;">
    Generated: {{.GeneratedAt}} &bull; Scanned Public PURLs: <strong>{{.ScannedPURLs}}</strong> &bull;
    Alerts: <strong>{{.TotalAlerts}}</strong> &bull; CISA KEV: <strong style="color:#b91c1c;">{{.KEVCount}}</strong>
  </p>
  <hr style="border: 0; border-top: 1px solid #e5e7eb; margin: 16px 0;" />
  {{range .Items}}
  <div style="border: 1px solid #e5e7eb; border-left: 5px solid {{badgeColor .Finding.RiskLevel}}; border-radius: 6px; padding: 12px 16px; margin-bottom: 14px;">
    <div style="margin-bottom: 6px;">
      <span style="background: {{badgeColor .Finding.RiskLevel}}; color: #fff; padding: 2px 8px; border-radius: 4px; font-size: 12px; font-weight: 600;">{{.Finding.RiskLevel}}</span>
      <strong style="margin-left: 6px; font-size: 15px;">{{.Finding.PrimaryCVE}}</strong>
      <span style="color: #6b7280; font-size: 13px;">({{.Finding.AdvisoryID}})</span>
    </div>
    <table style="border-collapse: collapse; width: 100%; font-size: 13px;">
      <tr><td style="padding: 3px 8px 3px 0; color: #4b5563; width: 150px;">Package</td><td><code>{{.Finding.PackageName}}@{{.Finding.CurrentVersion}}</code></td></tr>
      <tr><td style="padding: 3px 8px 3px 0; color: #4b5563;">EPSS (30d Risk)</td><td><strong>{{fmtPct .Finding.EPSSPercent}}</strong></td></tr>
      <tr><td style="padding: 3px 8px 3px 0; color: #4b5563;">CISA KEV</td><td>{{if .Finding.IsKEV}}<strong style="color:#b91c1c;">YES — Active Exploitation</strong>{{if .Finding.KEVDetail}} (Due: {{.Finding.KEVDetail.DueDate}}){{end}}{{else}}No{{end}}</td></tr>
      <tr><td style="padding: 3px 8px 3px 0; color: #4b5563;">Upgrade To (Fixed)</td><td><strong>{{if .Finding.FixedVersions}}{{join .Finding.FixedVersions ", "}}{{else}}No fixed version published yet{{end}}</strong></td></tr>
      <tr><td style="padding: 3px 8px 3px 0; color: #4b5563;">Summary</td><td>{{.Finding.Summary}}{{if .Finding.AdvisoryURL}} (<a href="{{.Finding.AdvisoryURL}}">Advisory</a>){{end}}</td></tr>
      <tr>
        <td style="padding: 3px 8px 3px 0; color: #4b5563; vertical-align: top;">Internal Code Usage</td>
        <td>
          {{if .Locations}}
            <ul style="margin: 0; padding-left: 18px;">
            {{range .Locations}}
              <li><code>{{.Repo}} / {{.FilePath}}:{{.Line}}</code></li>
            {{end}}
            </ul>
          {{else}}
            <span style="color: #6b7280;">Indirect / transitive dependency (no direct import found in .ts files)</span>
          {{end}}
        </td>
      </tr>
    </table>
  </div>
  {{end}}
  <p style="font-size: 12px; color: #6b7280;">Generated internally by Zero-Code-Exposure Vulnerability Scanner. No source code was transmitted externally.</p>
</body>
</html>`))

// RenderReport creates the subject, plain-text body, and HTML body for an alert email.
func RenderReport(repoName string, scannedPURLs int, items []AlertItem, generatedAt time.Time) (subject, textBody, htmlBody string, err error) {
	kevCount := 0
	for _, it := range items {
		if it.Finding.IsKEV {
			kevCount++
		}
	}

	prefix := "[HIGH RISK]"
	if kevCount > 0 {
		prefix = "[CRITICAL - CISA KEV]"
	}
	subject = fmt.Sprintf("%s %s: %d actionable vulnerability alert(s)", prefix, sanitizeHeader(repoName), len(items))

	data := reportTemplateData{
		RepoName:     repoName,
		ScannedPURLs: scannedPURLs,
		TotalAlerts:  len(items),
		KEVCount:     kevCount,
		GeneratedAt:  generatedAt.UTC().Format(time.RFC3339),
		Items:        items,
	}

	var txtBuf bytes.Buffer
	if err := textReportTmpl.Execute(&txtBuf, data); err != nil {
		return "", "", "", fmt.Errorf("render text alert template: %w", err)
	}

	var htmlBuf bytes.Buffer
	if err := htmlReportTmpl.Execute(&htmlBuf, data); err != nil {
		return "", "", "", fmt.Errorf("render html alert template: %w", err)
	}

	return subject, txtBuf.String(), htmlBuf.String(), nil
}

// Send renders and delivers the vulnerability alert email via the configured internal SMTP server.
func (n *SMTPNotifier) Send(repoName string, scannedPURLs int, items []AlertItem) error {
	if len(items) == 0 {
		return nil
	}

	subject, textBody, htmlBody, err := RenderReport(repoName, scannedPURLs, items, time.Now())
	if err != nil {
		return err
	}

	rawMsg := buildMIMEMessage(n.cfg.From, n.cfg.Recipients, subject, textBody, htmlBody)
	addr := net.JoinHostPort(n.cfg.Host, fmt.Sprintf("%d", n.cfg.Port))

	var auth smtp.Auth
	if n.cfg.User != "" {
		auth = smtp.PlainAuth("", n.cfg.User, n.cfg.Pass, n.cfg.Host)
	}

	if n.cfg.Port == 465 {
		return sendImplicitTLS(addr, n.cfg.Host, auth, n.cfg.From, n.cfg.Recipients, rawMsg)
	}
	return sendWithOptionalStartTLS(addr, n.cfg.Host, auth, n.cfg.From, n.cfg.Recipients, rawMsg, n.cfg.UseStartTLS)
}

func sendImplicitTLS(addr, host string, auth smtp.Auth, from string, to []string, msg []byte) error {
	conn, err := tls.Dial("tcp", addr, &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12})
	if err != nil {
		return fmt.Errorf("dial SMTPS %s: %w", addr, err)
	}
	client, err := smtp.NewClient(conn, host)
	if err != nil {
		_ = conn.Close()
		return fmt.Errorf("create SMTPS client: %w", err)
	}
	defer client.Close()

	return deliverWithClient(client, auth, from, to, msg)
}

func sendWithOptionalStartTLS(addr, host string, auth smtp.Auth, from string, to []string, msg []byte, useStartTLS bool) error {
	client, err := smtp.Dial(addr)
	if err != nil {
		return fmt.Errorf("dial SMTP %s: %w", addr, err)
	}
	defer client.Close()

	if useStartTLS {
		if ok, _ := client.Extension("STARTTLS"); ok {
			if err := client.StartTLS(&tls.Config{ServerName: host, MinVersion: tls.VersionTLS12}); err != nil {
				return fmt.Errorf("SMTP STARTTLS: %w", err)
			}
		}
	}

	return deliverWithClient(client, auth, from, to, msg)
}

func deliverWithClient(client *smtp.Client, auth smtp.Auth, from string, to []string, msg []byte) error {
	if auth != nil {
		if ok, _ := client.Extension("AUTH"); ok {
			if err := client.Auth(auth); err != nil {
				return fmt.Errorf("SMTP auth: %w", err)
			}
		}
	}
	if err := client.Mail(sanitizeHeader(from)); err != nil {
		return fmt.Errorf("SMTP MAIL FROM: %w", err)
	}
	for _, rcpt := range to {
		if err := client.Rcpt(sanitizeHeader(rcpt)); err != nil {
			return fmt.Errorf("SMTP RCPT TO %s: %w", rcpt, err)
		}
	}
	w, err := client.Data()
	if err != nil {
		return fmt.Errorf("SMTP DATA: %w", err)
	}
	if _, err := w.Write(msg); err != nil {
		_ = w.Close()
		return fmt.Errorf("write SMTP body: %w", err)
	}
	if err := w.Close(); err != nil {
		return fmt.Errorf("close SMTP DATA writer: %w", err)
	}
	return client.Quit()
}

func buildMIMEMessage(from string, to []string, subject, textBody, htmlBody string) []byte {
	const boundary = "vuln-alert-scanner-mime-boundary-9f3a2c"
	cleanRecipients := make([]string, len(to))
	for i, r := range to {
		cleanRecipients[i] = sanitizeHeader(r)
	}

	var b strings.Builder
	b.WriteString("From: " + sanitizeHeader(from) + "\r\n")
	b.WriteString("To: " + strings.Join(cleanRecipients, ", ") + "\r\n")
	b.WriteString("Subject: " + sanitizeHeader(subject) + "\r\n")
	b.WriteString("MIME-Version: 1.0\r\n")
	b.WriteString("Content-Type: multipart/alternative; boundary=\"" + boundary + "\"\r\n\r\n")

	b.WriteString("--" + boundary + "\r\n")
	b.WriteString("Content-Type: text/plain; charset=\"UTF-8\"\r\n\r\n")
	b.WriteString(textBody + "\r\n")

	b.WriteString("--" + boundary + "\r\n")
	b.WriteString("Content-Type: text/html; charset=\"UTF-8\"\r\n\r\n")
	b.WriteString(htmlBody + "\r\n")

	b.WriteString("--" + boundary + "--\r\n")
	return []byte(b.String())
}

func sanitizeHeader(v string) string {
	v = strings.ReplaceAll(v, "\r", "")
	v = strings.ReplaceAll(v, "\n", "")
	return strings.TrimSpace(v)
}
