# โครงสร้างโปรเจกต์และหน้าที่ของแต่ละไฟล์/โฟลเดอร์ (`vuln-alert-scanner`)

เอกสารนี้อธิบายโครงสร้างโค้ดทั้งหมดของ **Zero-Code-Exposure Vulnerability Alerting System** เพื่อใช้เป็นคู่มือสำหรับทีมพัฒนาและทีม Security ในการทำความเข้าใจ แก้ไข และตรวจสอบขอบเขตความปลอดภัยของข้อมูล

---

## 1. โครงสร้างโฟลเดอร์ภาพรวม

```text
vuln-alert-scanner/
├── go.mod                          # ประกาศ Go Module (ใช้ standard library ล้วน)
├── Dockerfile                      # Multi-stage build สร้าง Single Binary + distroless image
├── .gitignore                      # กันไฟล์ binary, .env, และโฟลเดอร์ report/ ไม่ให้ขึ้น Git
├── README.md                       # คู่มือการใช้งาน Env Vars และตัวอย่างผลลัพธ์อีเมล
├── ARCHITECTURE.md                 # เอกสารฉบับนี้ (อธิบายหน้าที่ทุกไฟล์/โฟลเดอร์)
├── report/                         # (Local only, ไม่อยู่ใน Git) เก็บผลสแกนโหมด DRY_RUN
├── cmd/
│   └── scanner/
│       ├── main.go                 # Entrypoint หลัก คุมลำดับการทำงานทั้ง 4 ขั้นตอนและ Exit Code
│       └── main_test.go            # End-to-End test ยืนยันการทำงานครบวงจรและ Zero-Code Exposure
├── internal/
│   ├── config/
│   │   ├── config.go               # อ่านและตรวจสอบ Environment Variables / K8s Secrets
│   │   └── config_test.go          # Unit tests สำหรับการโหลดและ validate config
│   ├── extractor/
│   │   ├── filter.go               # กฎ Allowlist Ecosystem และตัด Internal Package Prefixes ออก
│   │   ├── npm_lock.go             # Parse package-lock.json -> สร้างมาตรฐาน npm PURL
│   │   ├── ts_mapper.go            # สแกนไฟล์ .ts หา import/require และกัน TS Path Alias
│   │   └── extractor_test.go       # Unit tests สำหรับ PURL, nested node_modules, filter, TS alias
│   ├── storage/
│   │   └── mapping_repo.go         # Interface & In-Memory Store เก็บพิกัด PURL <-> FilePath:Line
│   ├── feeds/
│   │   ├── cisa_kev.go             # ดึงฐานข้อมูลช่องโหว่ที่ถูกโจมตีจริง (CISA KEV JSON)
│   │   ├── first_epss.go           # สตรีมดึงเปอร์เซ็นต์ความเสี่ยง 30 วัน (FIRST EPSS .csv.gz)
│   │   ├── osv.go                  # ยิง OSV.dev แบบ Batch (PURL เท่านั้น) + Worker Pool
│   │   └── feeds_test.go           # Unit tests แบบ mock HTTP สำหรับทั้ง 3 feed
│   ├── risk/
│   │   ├── evaluator.go            # คัดกรอง noise (KEV / EPSS %) ดึง Fixed Version และจัดลำดับ
│   │   └── evaluator_test.go       # Unit tests สำหรับการคัดกรองและจัดลำดับความเสี่ยง
│   └── notifier/
│       ├── smtp.go                 # JOIN พิกัดโค้ดภายใน สร้าง MIME Text/HTML และส่ง SMTP
│       └── smtp_test.go            # Unit tests สำหรับการ JOIN และเรนเดอร์รายงาน
└── deploy/
    └── k8s/
        ├── secret.yaml             # Template K8s Secret สำหรับเก็บค่า SMTP
        ├── job.yaml                # K8s Job สำหรับรันสแกนครั้งเดียว (PoC / On-demand)
        └── cronjob.yaml            # K8s CronJob สำหรับรันสแกนอัตโนมัติตามรอบเวลา (ทุก 6 ชม.)
```

---

## 2. การไหลของข้อมูลระหว่างโมดูล (Execution Pipeline)

```text
[1. internal/config] โหลดค่า Config & Secrets
          │
          ▼
[2. internal/extractor + internal/storage]  ◄── โซนภายในองค์กร (Offline 100%)
    • npm_lock.go  : อ่าน package-lock.json + ผ่าน filter.go ตัดแพ็กเกจภายในออก
    • ts_mapper.go : สแกน .ts หา import/require + กัน TS Path Alias
    • mapping_repo : เก็บ map[PURL][]CodeLocation{Repo, FilePath, Line} ใน Memory
          │
          ▼ (ส่งออกเฉพาะ []string ของ PURL สาธารณะเท่านั้น)
[3. internal/feeds]                         ◄── โซนเชื่อมต่อภายนอก (Outbound HTTPS)
    • cisa_kev.go   : โหลด CISA KEV (ทำขนานกับ EPSS)
    • first_epss.go : สตรีมอ่าน FIRST EPSS .csv.gz
    • osv.go        : POST /v1/querybatch -> Worker Pool GET /v1/vulns/{id}
          │
          ▼
[4. internal/risk]                          ◄── คัดกรองความเสี่ยง
    • evaluator.go  : เก็บเฉพาะ CISA KEV หรือ EPSS >= Threshold + ดึง Fixed Version
          │
          ▼
[5. internal/notifier]                      ◄── โซนแจ้งเตือนภายใน
    • smtp.go       : JOIN ผลลัพธ์กับ mapping_repo -> เรนเดอร์อีเมล -> ส่ง Internal SMTP
                      (หรือพิมพ์ลง stdout เมื่อ DRY_RUN=true) แล้วปิด Pod (Exit 0)
```

---

## 3. รายละเอียดหน้าที่ของแต่ละโฟลเดอร์และไฟล์

### ระดับ Root (`vuln-alert-scanner/`)
| ไฟล์ / โฟลเดอร์ | หน้าที่ |
| :--- | :--- |
| `go.mod` | กำหนดชื่อโมดูล (`vuln-alert-scanner`) และเวอร์ชัน Go (`1.22+`) ไม่มี dependency ภายนอกเพื่อลดความเสี่ยงด้าน supply chain และได้ binary ขนาดเล็ก |
| `Dockerfile` | สร้าง Container Image แบบ 2 ขั้นตอน (Multi-stage): ขั้นแรกคอมไพล์เป็น Static Binary (`CGO_ENABLED=0`) ขั้นสองคัดลอกไปวางบน `gcr.io/distroless/static-debian12:nonroot` ที่มี CA certs และรันด้วยสิทธิ์ non-root |
| `.gitignore` | ป้องกันไม่ให้เผลอ commit ไฟล์ binary (`*.exe`), `.env`, private key, และโฟลเดอร์ `report/` ขึ้น Git |
| `README.md` | คู่มือรันใช้งานเบื้องต้น ตาราง Environment Variables ทั้งหมด และตัวอย่างหน้าตาอีเมลแจ้งเตือน |
| `ARCHITECTURE.md` | เอกสารอธิบายโครงสร้างและหน้าที่ของทุกไฟล์ในโปรเจกต์ |
| `report/` | โฟลเดอร์สำหรับเก็บไฟล์รายงานเวลาทดสอบรันในเครื่อง (เช่น `report.txt`) ถูกตั้ง ignore ใน `.gitignore` |

---

### `cmd/scanner/` — จุดเริ่มต้นของโปรแกรม
| ไฟล์ | หน้าที่ |
| :--- | :--- |
| `main.go` | Entrypoint ของ Binary ทำหน้าที่สร้าง JSON structured logger, ดักจับ OS signal (`SIGINT`/`SIGTERM`), โหลด config และเชื่อมทุกขั้นตอนตั้งแต่ Step 1–4 เข้าด้วยกัน คืนค่า `Exit Code 0` เมื่อสำเร็จ และ `Exit Code 1` เมื่อเกิด error เพื่อให้ Kubernetes Job ลองรันใหม่ตาม `backoffLimit` |
| `main_test.go` | **End-to-End Integration Test** จำลองโปรเจกต์ NestJS + Prisma จริงและ mock API ทั้ง 3 แหล่ง พร้อมตรวจยืนยัน (**Security Assertion**) ว่าไม่มีชื่อแพ็กเกจภายใน (`@mycompany/*`), TS Path Alias (`@app/*`), ชื่อไฟล์ หรือซอร์สโค้ดหลุดออกไปใน HTTP payload |

---

### `internal/config/` — จัดการการตั้งค่า
| ไฟล์ | หน้าที่ |
| :--- | :--- |
| `config.go` | อ่านค่า Environment Variables ทั้งหมด (เช่น `TARGET_REPO_DIR`, `INTERNAL_PKG_PREFIXES`, `ONLY_USED_IN_CODE`, `EPSS_THRESHOLD`, `OSV_CONCURRENCY`, ค่า SMTP และ `DRY_RUN`) พร้อมกำหนดค่า default และ `Validate()` ตรวจสอบช่วงค่าที่ถูกต้องก่อนเริ่มสแกน |
| `config_test.go` | ทดสอบการอ่านค่าเต็มรูปแบบ โหมด `DRY_RUN` และเคสที่ควร reject error เช่น `EPSS_THRESHOLD` เกิน `1.0` หรือไม่ใส่ `SMTP_HOST` ตอนไม่ได้เปิด `DRY_RUN` |

---

### `internal/extractor/` — สกัดแพ็กเกจและพิกัดโค้ดแบบ Offline
| ไฟล์ | หน้าที่ |
| :--- | :--- |
| `filter.go` | ด่านคัดกรองเพื่อรักษาหลัก Zero-Code Exposure ตรวจว่า ecosystem อยู่ใน allowlist (`npm`) และตัดแพ็กเกจภายในองค์กรที่ขึ้นต้นด้วย `INTERNAL_PKG_PREFIXES` ออกก่อนที่จะถูกนำไปใช้งานต่อ |
| `npm_lock.go` | อ่านและ parse `package-lock.json` (รองรับ lockfile v2/v3 และ fallback v1) ตัด prefix `node_modules/` ตัวสุดท้ายสำหรับ nested dependency, ข้าม workspace/symlink (`link: true`), และสร้าง **PURL** ตามมาตรฐานโดยแปลง `@` เป็น `%40` (เช่น `pkg:npm/%40nestjs/core@10.3.0`) |
| `ts_mapper.go` | เดินสำรวจไฟล์ `.ts` ในโปรเจกต์ (ข้ามโฟลเดอร์ `node_modules`, `dist`, `build`, `coverage`, `.git`, `.next` และไฟล์ `.spec.ts`, `.test.ts`, `.d.ts`) ลบ comment แล้วจับบรรทัด `import`/`export from`/`require`/`import()` แปลง subpath ให้เป็นชื่อแพ็กเกจหลัก และ**ตรวจสอบเทียบกับ map จาก `package-lock.json`** เพื่อตัด TS Path Alias (เช่น `@modules/auth`) ออกอัตโนมัติ |
| `extractor_test.go` | ทดสอบการสร้าง PURL, nested `node_modules`, การกันแพ็กเกจภายใน, การกัน TS Path Alias, comment, multi-line import และการข้ามไฟล์ test/dist |

---

### `internal/storage/` — จัดเก็บ Internal Mapping
| ไฟล์ | หน้าที่ |
| :--- | :--- |
| `mapping_repo.go` | นิยาม struct `CodeLocation` (`Repo`, `FilePath`, `Line`) และ interface `MappingRepository` พร้อมตัวจริงแบบ `InMemoryMappingRepo` (thread-safe + deduplicate อัตโนมัติ) ออกแบบเป็น interface ไว้เพื่อให้เฟส 2 สามารถเปลี่ยนไปต่อฐานข้อมูล (เช่น PostgreSQL/SQLite) ได้โดยไม่ต้องแก้โมดูลอื่น |

---

### `internal/feeds/` — เชื่อมต่อแหล่งข้อมูลภัยคุกคามภายนอก
| ไฟล์ | หน้าที่ |
| :--- | :--- |
| `cisa_kev.go` | ดาวน์โหลด JSON Feed จาก **CISA Known Exploited Vulnerabilities** แล้วแปลงเป็น `map[CVE_ID]KEVDetail` (เก็บชื่อช่องโหว่, Required Action, และ Due Date) |
| `first_epss.go` | ดาวน์โหลดไฟล์รายวัน `.csv.gz` จาก **FIRST EPSS** แล้วอ่านแบบ **Gzip Stream** ทีละบรรทัด (ประหยัด RAM) ข้ามบรรทัด comment ที่ขึ้นต้นด้วย `#` และแปลงเป็น `map[CVE_ID]float64` (`0.00–1.00`) |
| `osv.go` | ส่งเฉพาะรายการ PURL สาธารณะไปตรวจที่ `POST /v1/querybatch` (แบ่ง batch ละไม่เกิน 1,000 รายการ) จากนั้น deduplicate รหัสช่องโหว่ (`vuln.id`) และใช้ **Worker Pool** จำกัดจำนวน concurrency (`OSV_CONCURRENCY`) ยิง `GET /v1/vulns/{id}` เพื่อดึง aliases (CVE) และเวอร์ชันที่แก้ไขแล้ว |
| `feeds_test.go` | ทดสอบ client ทั้ง 3 ตัวผ่าน `httptest.NewServer` (จำลอง JSON, Gzip CSV ที่มีบรรทัด `#`, และ OSV batch + concurrent fetch พร้อมตรวจว่าไม่ยิงซ้ำเมื่อ ID เดิมปรากฏหลายแพ็กเกจ) |

---

### `internal/risk/` — ประเมินและจัดลำดับความเสี่ยง
| ไฟล์ | หน้าที่ |
| :--- | :--- |
| `evaluator.go` | นำช่องโหว่จาก OSV มาผสานกับ CISA KEV และ FIRST EPSS: สกัดเลข CVE จาก `aliases`, คัดกรองออกหากไม่ใช่ KEV และมี `EPSS < EPSS_THRESHOLD`, ดึง `FixedVersions` จาก `affected[].ranges[].events[].fixed`, จำแนก `RiskLevel` (`CRITICAL` / `HIGH` / `MEDIUM`) และเรียงลำดับเอา CISA KEV ขึ้นก่อนตามด้วย EPSS สูงสุด |
| `evaluator_test.go` | ทดสอบกรณี CISA KEV ที่แม้ EPSS ต่ำกว่าเกณฑ์ก็ยังต้องแจ้งเตือนเป็น `CRITICAL`, กรณี EPSS สูงแจ้งเป็น `HIGH`, และกรณีความเสี่ยงต่ำถูกกรองทิ้ง |

---

### `internal/notifier/` — JOIN พิกัดโค้ดและส่งอีเมลแจ้งเตือน
| ไฟล์ | หน้าที่ |
| :--- | :--- |
| `smtp.go` | ทำหน้าที่ `JoinFindingsWithMappings` เชื่อมผลช่องโหว่กับ `MappingRepository` เพื่อดึงพิกัดไฟล์/บรรทัดภายใน, เรนเดอร์รายงานอีเมลเป็น `MIME multipart/alternative` (ทั้ง Plain-Text และ HTML Card แยกสีตามระดับความเสี่ยง), ป้องกัน SMTP header injection, และส่งผ่าน `net/smtp` (รองรับทั้ง STARTTLS พอร์ต 587, Implicit TLS พอร์ต 465, และ plain internal relay) |
| `smtp_test.go` | ทดสอบการ JOIN พิกัดโค้ดและการเรนเดอร์ทั้ง Subject, Plain-Text และ HTML report |

---

### `deploy/k8s/` — ไฟล์สำหรับรันบน Kubernetes
| ไฟล์ | หน้าที่ |
| :--- | :--- |
| `secret.yaml` | ตัวอย่าง Kubernetes `Secret` สำหรับเก็บ `SMTP_HOST`, `SMTP_USER`, `SMTP_PASS`, และ `ALERT_RECIPIENTS` แยกออกจากโค้ด |
| `job.yaml` | Manifest ของ Kubernetes `Job` แบบ Ephemeral สำหรับรันทดสอบ PoC หรือรันสแกนแบบครั้งเดียว พร้อมตั้ง `readOnlyRootFilesystem`, `runAsNonRoot` และ mount โค้ดแบบ `readOnly: true` |
| `cronjob.yaml` | Manifest ของ Kubernetes `CronJob` สำหรับรันสแกนอัตโนมัติตามรอบเวลา (ตัวอย่างตั้งไว้ทุก 6 ชั่วโมง `0 */6 * * *`) และตั้ง `concurrencyPolicy: Forbid` เพื่อไม่ให้รันซ้อนกัน |

---

## 4. ขอบเขตความปลอดภัย (Security Audit Boundary)

เพื่อให้ตรวจสอบได้ง่ายว่าซอร์สโค้ดไม่มีทางหลุดออกนอกองค์กร โค้ดถูกแบ่งสิทธิ์การเข้าถึงอย่างชัดเจน:

| โซน / ความสามารถ | โมดูลที่เกี่ยวข้อง | สิ่งที่เข้าถึงได้ |
| :--- | :--- | :--- |
| **อ่านไฟล์โค้ดภายใน (Local FS เท่านั้น)** | `internal/extractor`, `internal/storage` | อ่าน `package-lock.json` และ `.ts` — **ไม่มีการ import `net/http` หรือเปิด network ใดๆ** |
| **เชื่อมต่ออินเทอร์เน็ตภายนอก (Outbound HTTPS)** | `internal/feeds` | รับ input เป็น `[]string` ของ PURL สาธารณะเท่านั้น — **ไม่มีสิทธิ์เข้าถึงไฟล์โค้ดหรือ `MappingRepository`** |
| **ส่งข้อมูลภายใน (Internal SMTP)** | `internal/notifier` | JOIN PURL กับ `CodeLocation` แล้วส่งเฉพาะไปยัง `SMTP_HOST` ภายในองค์กร |
