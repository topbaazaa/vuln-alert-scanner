# Zero-Code-Exposure Vulnerability Alerting System (Go)

Enterprise-grade ephemeral vulnerability scanner built as a zero-dependency Go single binary for **NestJS + Prisma** (`npm` / TypeScript) projects.

## Security Guarantees

1. **Zero Source Code Exposure:** Source files, file paths, repository names, and business logic never leave the internal network.
2. **PURL-Only Outbound Lookup:** Only public open-source `purl` identifiers (e.g. `pkg:npm/%40nestjs/core@10.3.0`) are sent to OSV.dev.
3. **Internal Package & TS Alias Filtering:** Packages matching `INTERNAL_PKG_PREFIXES` (e.g. `@mycompany/`) and TypeScript path aliases (e.g. `@app/common`) are strictly excluded.
4. **Local Code Traceability:** `PURL <-> Repo / FilePath:Line` mappings are joined strictly inside the pod before emailing via internal SMTP.

## Quick Start (Local Dry-Run)

```powershell
cd vuln-alert-scanner
$env:TARGET_REPO_DIR = "C:\path\to\your-nestjs-project"
$env:TARGET_REPO_NAME = "order-service"
$env:INTERNAL_PKG_PREFIXES = "@mycompany/,@internal/"
$env:DRY_RUN = "true"
go run ./cmd/scanner
```

## Build & Test

```powershell
cd vuln-alert-scanner
go test -v ./...
go build -o vuln-scanner.exe ./cmd/scanner
```

## Build Linux Single Binary / Container Image

```bash
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o vuln-scanner ./cmd/scanner
docker build -t vuln-alert-scanner:latest .
```

## Environment Variables

| Variable | Default | Description |
| :--- | :--- | :--- |
| `TARGET_REPO_DIR` | *(required)* | Path to target NestJS/Prisma repository containing `package-lock.json` |
| `TARGET_REPO_NAME` | basename of `TARGET_REPO_DIR` | Service/repository name displayed in internal alert emails |
| `INTERNAL_PKG_PREFIXES` | *(empty)* | Comma-separated internal prefixes excluded from external lookup (e.g. `@mycompany/,@internal/`) |
| `ALLOWED_ECOSYSTEMS` | `npm` | Comma-separated allowlisted package ecosystems |
| `ONLY_USED_IN_CODE` | `true` | Query only PURLs directly imported in `.ts` files (`false` scans all public lockfile PURLs) |
| `EPSS_THRESHOLD` | `0.50` | Minimum FIRST EPSS probability (`0.0` - `1.0`) to trigger an alert (CISA KEV always alerts) |
| `OSV_CONCURRENCY` | `5` | Max concurrent workers calling `GET /v1/vulns/{id}` |
| `HTTP_TIMEOUT_SECONDS` | `30` | Timeout per external HTTP request |
| `SMTP_HOST` | *(required unless `DRY_RUN=true`)* | Internal SMTP server hostname |
| `SMTP_PORT` | `587` | Internal SMTP port (`465` uses implicit TLS; `587` uses STARTTLS if advertised) |
| `SMTP_USER` / `SMTP_PASS` | *(optional)* | SMTP credentials (from K8s Secret) |
| `SMTP_FROM` | `SMTP_USER` or `security-bot@localhost` | Sender address |
| `SMTP_USE_STARTTLS` | `true` | Upgrade plain SMTP connection using STARTTLS when supported |
| `ALERT_RECIPIENTS` | *(required unless `DRY_RUN=true`)* | Comma-separated recipient emails |
| `DRY_RUN` | `false` | Print formatted alert report to stdout instead of sending SMTP |

---

## Example Output (Final Email Alert)

ระบบส่งอีเมลแบบ `MIME multipart/alternative` (มีทั้ง **Plain-Text** และ **HTML Card** แยกแถบสีตามความเสี่ยง: แดง `#b91c1c` = `CRITICAL`, ส้ม `#c2410c` = `HIGH`, เหลือง `#a16207` = `MEDIUM`)

### Case 1: ตัวอย่างผลสแกนจริงจากโปรเจกต์ NestJS + Prisma (`sample-nestjs-backend`)

เมื่อรันด้วยค่ามาตรฐาน (`ONLY_USED_IN_CODE=false`, `EPSS_THRESHOLD=0.50`) ระบบพบช่องโหว่ใน transitive dependencies 6 แพ็กเกจ (31 CVEs) แต่ทั้งหมดไม่ติด CISA KEV และมี EPSS ≤ 1.0% จึงคัดกรองออกเพื่อลด Alert Fatigue และไม่ส่งอีเมลรบกวนทีม:

```json
{"level":"INFO","msg":"offline extraction complete","public_lockfile_packages":579,"code_mapped_purls":21,"purls_selected_for_query":579}
{"level":"INFO","msg":"threat intelligence feeds loaded","cisa_kev_count":1826,"first_epss_count":426203}
{"level":"INFO","msg":"vulnerability evaluation complete","matched_purls":6,"actionable_findings":0}
{"level":"INFO","msg":"no actionable vulnerabilities passed risk thresholds; no alert sent","duration":"5.26s"}
```

หากปรับ `EPSS_THRESHOLD=0.0` เพื่อดูรายการทั้งหมด อีเมลที่ระบบสร้างจะมีหน้าตาดังนี้ (ตัดมาแสดงตัวอย่างบางรายการ):

```text
From: security-bot@company.com
To: dev-team@company.com, security-team@company.com
Subject: [HIGH RISK] sample-nestjs-backend: 31 actionable vulnerability alert(s)

[Zero-Code-Exposure Security Alert]
Repository     : sample-nestjs-backend
Generated At   : 2026-12-14T09:45:37Z
Scanned PURLs  : 579
Actionable CVEs: 31 (CISA KEV Active Exploitation: 0)
========================================================================

#MEDIUM | CVE-2026-144303 (GHSA-mxfr-rg9v-vp3c)
  Package        : websocket-driver@0.8.0
  PURL           : pkg:npm/websocket-driver@0.8.0
  EPSS Risk      : 1.0% (30-day exploitation probability)
  CISA KEV       : No
  Fixed Version  : 0.8.3
  Summary        : websocket-driver: Server crash triggered by client sending message data in the same TCP chunk as request headers
  Advisory URL   : https://nvd.nist.gov/vuln/detail/CVE-2026-144303
  Code Locations :
    - Indirect / transitive dependency (no direct import found in .ts files)
------------------------------------------------------------------------

#MEDIUM | CVE-2026-12151 (GHSA-vxpw-j846-p89q)
  Package        : undici@6.20.1
  PURL           : pkg:npm/undici@6.20.1
  EPSS Risk      : 0.8% (30-day exploitation probability)
  CISA KEV       : No
  Fixed Version  : 6.27.0, 7.28.0, 8.5.0
  Summary        : undici WebSocket client vulnerable to denial of service via fragment count bypass
  Advisory URL   : https://nvd.nist.gov/vuln/detail/CVE-2026-12151
  Code Locations :
    - Indirect / transitive dependency (no direct import found in .ts files)
------------------------------------------------------------------------

#MEDIUM | CVE-2026-44705 (GHSA-ph9p-34f9-6g65)
  Package        : tmp@0.0.33
  PURL           : pkg:npm/tmp@0.0.33
  EPSS Risk      : 0.4% (30-day exploitation probability)
  CISA KEV       : No
  Fixed Version  : 0.2.6
  Summary        : tmp has Path Traversal via unsanitized prefix/postfix that enables directory escape
  Advisory URL   : https://nvd.nist.gov/vuln/detail/CVE-2026-44705
  Code Locations :
    - Indirect / transitive dependency (no direct import found in .ts files)
------------------------------------------------------------------------
```

---

### Case 2: ตัวอย่าง Email เมื่อพบช่องโหว่ระดับ `CRITICAL (CISA KEV)` หรือ `HIGH` ที่ถูก `import` ในโค้ดจริง

เมื่อพบแพ็กเกจที่ติด CISA KEV หรือมีค่า `EPSS >= 50%` ระบบจะนำผลลัพธ์มา JOIN กับตาราง Internal Mapping ภายในองค์กร เพื่อแนบพิกัด `Repo :: FilePath:Line` ที่เรียกใช้จริงลงในอีเมลโดยอัตโนมัติ (และขึ้นหัวข้อ `[CRITICAL - CISA KEV]` เมื่อมีรายการที่ถูกโจมตีจริง):

```text
From: security-bot@company.com
To: dev-team@company.com, security-team@company.com
Subject: [CRITICAL - CISA KEV] order-service: 2 actionable vulnerability alert(s)

[Zero-Code-Exposure Security Alert]
Repository     : order-service
Generated At   : 2026-12-14T09:00:00Z
Scanned PURLs  : 24
Actionable CVEs: 2 (CISA KEV Active Exploitation: 1)
========================================================================

#CRITICAL | CVE-2024-88888 (GHSA-prisma-kev)
  Package        : @prisma/client@5.15.0
  PURL           : pkg:npm/%40prisma/client@5.15.0
  EPSS Risk      : 40.0% (30-day exploitation probability)
  CISA KEV       : YES - ACTIVE EXPLOITATION (Due: 2026-12-31)
  Fixed Version  : 5.16.0
  Summary        : Critical issue in Prisma Client
  Advisory URL   : https://osv.dev/vulnerability/GHSA-prisma-kev
  Code Locations :
    - order-service :: src/orders/orders.service.ts:2
------------------------------------------------------------------------

#HIGH | CVE-2021-23337 (GHSA-lodash-high)
  Package        : lodash@4.17.20
  PURL           : pkg:npm/lodash@4.17.20
  EPSS Risk      : 86.0% (30-day exploitation probability)
  CISA KEV       : No
  Fixed Version  : 4.17.21
  Summary        : Command Injection in lodash
  Advisory URL   : https://osv.dev/vulnerability/GHSA-lodash-high
  Code Locations :
    - order-service :: src/orders/orders.service.ts:5
------------------------------------------------------------------------
```

> **หมายเหตุ:** ในเวอร์ชัน HTML ของอีเมลเดียวกัน แต่ละรายการจะถูกแสดงเป็นการ์ดพร้อมป้ายระดับความเสี่ยง (`CRITICAL` / `HIGH` / `MEDIUM`), ลิงก์ไปยัง Advisory, เวอร์ชันที่ต้องอัปเกรด และรายการพิกัดไฟล์/บรรทัดแบบ bullet list โดยไม่มีซอร์สโค้ดใดๆ ถูกส่งออกไปยังภายนอกองค์กร

