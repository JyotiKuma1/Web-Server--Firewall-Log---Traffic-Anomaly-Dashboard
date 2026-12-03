# PRD: Web Server & Firewall Log Anomaly Analytics Platform (Phases 2–5 MVP)

**Source Baseline:** Derived from [PROJECT (1).md](file:///d%3A/Projects/Web%20Server%20%20Firewall%20Log%20%26%20Traffic%20Anomaly%20Dashboard/PROJECT%20(1).md), [PROJECT_CREATION.md](file:///d%3A/Projects/Web%20Server%20%20Firewall%20Log%20%26%20Traffic%20Anomaly%20Dashboard/PROJECT_CREATION.md), and [01_SRS (1).md](file:///d%3A/Projects/Web%20Server%20%20Firewall%20Log%20%26%20Traffic%20Anomaly%20Dashboard/01_SRS%20(1).md) (`FR-01`–`FR-48`, `NFR-01`–`NFR-18`).  
**Scope Selection:** Full Platform MVP (Phases 2–5: repository scaffold, Docker/PostgreSQL warehouse, deterministic synthetic generator, chunked Python/Pandas ETL, 7 SQL anomaly views, ground-truth evaluation, and Streamlit visualization layer + Parquet/CSV star-schema export).

---

## 1. Introduction / Overview

Web servers (Apache/Nginx) and network firewalls emit hundreds of thousands to millions of unstructured text and CSV lines per day. SOC analysts, SREs, and operations managers struggle to detect brute-force attacks, directory scanners, post-deploy `5xx` outages, and bot bandwidth waste before incidents escalate.

This platform builds a local, reproducible, governed analytical warehouse on PostgreSQL 17 with a chunked Python 3.12+/Pandas 3.x ETL pipeline, a deterministic synthetic log generator with labeled ground-truth incidents, SQL statistical/window-based anomaly views, and a 3-page interactive Streamlit + Plotly dashboard (with Parquet/CSV star-schema export). Every anomaly flag is rule- and statistics-based (no black-box ML) so analysts can trace every recommendation back to raw evidence and evaluate precision/recall quantitatively.

---

## 2. Goals

- **Zero silent data loss:** Guarantee 100% line accounting on every ETL run via conservation assertions (`lines_read == parsed_ok + malformed_quarantined` and `parsed_ok == rows_loaded + duplicates_skipped`) and dead-letter quarantine files.
- **Idempotent ingestion:** Re-ingesting an unchanged file adds `0` rows; overlapping log-rotation slices deduplicate at row level without dropping legitimate identical requests.
- **High-Recall, Explainable Detection:** Detect **5 / 5** injected incident types (`INC-1` through `INC-5`) with overall precision `>= 0.90` and recall `>= 0.95` using SQL views driven by externalized YAML thresholds.
- **Laptop-Scale Performance:** Parse, validate, and transform at `>= 50,000` lines/sec (`>= 25,000` lines/sec end-to-end minimum fallback) with peak RSS `<= 512 MB` at default 50,000-line chunks.
- **Reviewer-Ready Experience:** Go from clean clone to populated PostgreSQL warehouse and live Streamlit dashboard in `<= 6` documented commands and `<= 10` minutes.
- **Strict Quality Gates:** Pass `ruff check`, `ruff format --check`, `mypy`/typecheck, and `pytest -W error::FutureWarning` with `>= 85%` coverage on `src/etl` and `src/generator`.

---

## 3. User Stories

Stories are dependency-ordered and scoped so each can be completed and verified in a single focused session.

### US-001: Repository Skeleton & Document Normalization
**Description:** As a developer, I want the canonical directory skeleton, environment templates, and normalized project documents in place so Phases 2–5 match the documented repository contract.

**Acceptance Criteria:**
- [ ] Create directories: `config/`, `data/raw/`, `data/processed/`, `data/quarantine/`, `docs/`, `sql/`, `src/generator/`, `src/etl/`, `src/app/`, `tests/`, `dashboard/assets/`, `reports/`
- [ ] Create `.gitkeep` files in `data/raw/`, `data/processed/`, `data/quarantine/`, and `dashboard/assets/`
- [ ] Copy `PROJECT (1).md` to `PROJECT.md` and `01_SRS (1).md` to `docs/01_SRS.md` without altering requirement IDs
- [ ] Create `.gitignore` ignoring `.venv/`, `__pycache__/`, `.env`, `data/raw/*`, `data/processed/*`, `data/quarantine/*` (keeping `.gitkeep`), and `reports/*`
- [ ] Create `.env.example` with dummy values for `POSTGRES_HOST`, `POSTGRES_PORT`, `POSTGRES_DB`, `POSTGRES_USER`, `POSTGRES_PASSWORD`, `POSTGRES_IMAGE_TAG`, `DB_SCHEMA`, `CHUNK_SIZE`, `MAX_QUARANTINE_RATE`, `ANON_HMAC_KEY`, `LOG_LEVEL`
- [ ] Create `pyproject.toml` requiring Python `>=3.12`, declaring Core (`pandas>=3.0`, `numpy`, `scipy`, `pyarrow`), Validation (`pandera`), Database (`sqlalchemy>=2.0`, `psycopg[binary]>=3.2`), Config (`python-dotenv`, `pyyaml`), Generator (`faker`), CLI (`typer`), App (`streamlit`, `plotly`), and Dev (`pytest`, `pytest-cov`, `ruff`, `mypy`) groups, plus ruff/pytest/mypy settings
- [ ] `ruff check .` passes on the initial package `__init__.py` files

---

### US-002: Docker Compose PostgreSQL 17 Setup & Configuration Loader
**Description:** As an operator, I want a containerized PostgreSQL 17 service and a validated YAML/`.env` configuration loader so database credentials and detection thresholds are cleanly separated.

**Acceptance Criteria:**
- [ ] Create `docker-compose.yml` running PostgreSQL 17 (`${POSTGRES_IMAGE_TAG:-17-alpine}`), healthcheck (`pg_isready`), persistent named volume, `.env` wiring, and optional `pgadmin` profile
- [ ] Create `config/thresholds.yaml` containing all detection thresholds and threat-score weights matching harmonized defaults (brute force `>= 15` 401/403 in 5 min, directory scan `>= 20` distinct 404s in 1 h, Z-score `> 2.5` over 24 h trailing baseline, outage `>= 5%` / `>= 15%` 5xx with `>= 50` requests, port scan `>= 10` distinct dropped ports in 10 min, score weights summing to `1.0`, action bands `>= 80`, `60–79`, `30–59`, `< 30`)
- [ ] Create `src/config.py` with `load_settings() -> Settings` returning frozen dataclasses from `.env` and `config/thresholds.yaml`
- [ ] Unknown YAML keys or threat-score weights not summing to `1.0 ± 1e-6` raise a configuration error (mapped to exit code `6` in CLI)
- [ ] Compute and expose deterministic `config_hash` (SHA-256 of canonical threshold config)
- [ ] Typecheck (`mypy`) and `ruff check` pass; unit tests verify valid/invalid YAML and `.env` loading

---

### US-003: PostgreSQL Warehouse Schema, Constraints & Indexes
**Description:** As a data engineer, I want an idempotent DDL script creating fact, dimension, audit, and threshold tables with appropriate constraints and indexes so queries scale cleanly to 500k+ rows.

**Acceptance Criteria:**
- [ ] Create `sql/01_schema.sql` creating `ingestion_batches`, `server_logs`, `firewall_logs`, `dim_endpoints`, `dim_ip_profiles`, and `config_thresholds` with `IF NOT EXISTS`
- [ ] Enforce `TIMESTAMPTZ` for all timestamps, `PRIMARY KEY`s, `FOREIGN KEY`s to `ingestion_batches(batch_id)`, `NOT NULL` constraints, and `CHECK` constraints (`status_code BETWEEN 100 AND 599`, `bytes_sent >= 0`, firewall `action IN ('ALLOW', 'DENY', 'DROP')`, `dst_port BETWEEN 0 AND 65535`)
- [ ] Create BRIN index on `server_logs(event_time)`, B-tree indexes on `server_logs(ip_address, event_time)` and `firewall_logs(src_ip, event_time)`, composite indexes on `(status_code, event_time)` and `(endpoint_path, status_code)`, and unique index on `dedup_key` (both log tables)
- [ ] Provision least-privilege roles `loader` (read/write) and `bi_reader` (`SELECT` on views and dimensions only)
- [ ] Running `sql/01_schema.sql` twice consecutively on PostgreSQL 17 succeeds with zero errors and no data loss
- [ ] Invalid constraint inserts are rejected by PostgreSQL in automated DB tests

---

### US-004: Deterministic Synthetic Web & Firewall Log Generator
**Description:** As a data scientist / QA engineer, I want a seeded synthetic log generator that outputs realistic Combined Log Format web logs, firewall CSV logs, benign noise, and 5 labeled incidents so detection accuracy is measurable.

**Acceptance Criteria:**
- [ ] Create `src/generator/generate_logs.py` supporting `--seed` (default `42`), `--days` (7–14, default `10`), `--target-lines` (200k–500k, default `300000`), `--start-date`, `--malformed-rate` (default `0.002`), and `--out-dir` (default `data/raw`)
- [ ] Two runs with identical flags produce byte-identical `access.log`, `firewall.csv`, and `ground_truth_incidents.json` (equal SHA-256)
- [ ] Clean baseline follows diurnal/weekday traffic shape (mean hourly volume 09:00–17:00 `>= 3x` mean 01:00–05:00) using Poisson arrivals and zero synthetic markers in log format
- [ ] Firewall CSV contains `event_time, src_ip, dst_ip, dst_port, protocol, action, rule_id, bytes_transferred` across `ALLOW`, `DENY`, `DROP` (~15–25% of web volume)
- [ ] Inject `INC-1` (brute force `> 15` 401/403 in 5 min), `INC-2` (dir scan `> 30` distinct 404s in 1 h), `INC-3` (volumetric spike `Z > 3.0`), `INC-4` (`/api/v1/checkout` `> 15%` 500/502/503 over 2 h), and `INC-5` (firewall `DROP` on `>= 10` distinct dst ports + web probe within 30 min)
- [ ] Inject benign heavy users, `Googlebot`-style crawlers (`expected_flagged: false`), and exact `malformed_rate` corrupt lines; self-check asserts all 5 incidents exceed injection thresholds
- [ ] Emit `ground_truth_incidents.json` validated against a versioned JSON Schema in `config/` or `src/generator/`
- [ ] Typecheck, `ruff check`, and generator unit tests pass

---

### US-005: CLF & Firewall Parsers, UA Classifier & Quarantine Writer
**Description:** As a data engineer, I want strict regex/CSV parsers, Pandera schema validation, user-agent classification, and a dead-letter quarantine writer so zero malformed lines are silently dropped.

**Acceptance Criteria:**
- [ ] Create `src/etl/parsers.py` with precompiled named-group regex parsing Apache/Nginx CLF (`ip, ident, user, timestamp, method, raw_target, protocol, status, bytes, referer, user_agent`), handling escaped quotes and `-` placeholders
- [ ] Parse explicit timezone offsets (`-0700`, `+0530`, `+0000`, DST boundaries) and normalize to UTC
- [ ] Validate firewall CSV rows (IPv4/IPv6 validity, `0 <= dst_port <= 65535`, `action` in `{ALLOW, DENY, DROP}`, ISO-8601 UTC timestamp)
- [ ] Validate parsed chunks via Pandera schema (status `100–599`, non-negative bytes, valid HTTP method, valid IP)
- [ ] Classify `client_type` into `{Browser, Known Bot, Script/CLI, Suspicious Scanner}` using ordered rules (empty/`-` -> `Script/CLI`, scanner signatures checked before bot/browser)
- [ ] Implement `--format {web,firewall,auto}` auto-detecting from first 100 non-empty lines (exit code `2` on ambiguous input)
- [ ] Write every rejected line to `data/quarantine/<batch_id>_<source>.jsonl` with `{line_number, raw_line, reason_code, reason_detail, batch_id}` using the documented reason code enumeration (`REGEX_NO_MATCH`, `BAD_TIMESTAMP`, `BAD_IP`, `BAD_STATUS`, `BAD_BYTES`, `BAD_METHOD`, `FIELD_TOO_LONG`, `ENCODING_ERROR`, `FW_BAD_ACTION`, `FW_BAD_PORT`, `FW_BAD_COLUMNS`)
- [ ] Typecheck, `ruff check`, and unit tests (`>= 25` CLF edge cases, `>= 100` UA fixture at `>= 95%` accuracy) pass

---

### US-006: Pandas 3.x CoW-Safe Transformers & IP Anonymization
**Description:** As a data engineer, I want Copy-on-Write–safe Pandas 3.x chunk transformations and optional IP anonymization so derived analytics columns and privacy guarantees are consistent.

**Acceptance Criteria:**
- [ ] Create `src/etl/transformers.py` using strictly Pandas 3.x CoW-safe operations (`.loc`, `.assign()`, explicit `string`/`category`/`datetime64[ns, UTC]` dtypes, `h`/`min` offset aliases, zero `FutureWarning`s)
- [ ] Derive `raw_endpoint` and normalized `endpoint_path` (query string stripped, percent-decoding normalized, empty path -> `/`), coerce `-` bytes to `0`, derive `status_category` (`2xx Success`, `3xx Redirect`, `4xx Client Error`, `5xx Server Error`, `Other`), `hour_bucket`, and `day_of_week`
- [ ] Compute ordinal-aware `dedup_key = SHA-256(normalized_raw_line || ordinal)` per occurrence index within a file so identical requests within the same second remain distinct while overlapping files deduplicate
- [ ] Support `--anonymize-ip` with `--anonymize-mode {hmac,truncate}`: `hmac` uses `ANON_HMAC_KEY` from `.env` preserving exact distinct-IP cardinality; `truncate` masks IPv4 to `/24` (and IPv6 `/48`); when active, no raw IP appears in DB rows, exports, or quarantine records
- [ ] Typecheck, `ruff check`, and golden-file + anonymization unit tests pass with `-W error::FutureWarning`

---

### US-007: Transactional Idempotent PostgreSQL Loader & Dimension Refresh
**Description:** As a data engineer, I want transactional `COPY`-based PostgreSQL loading with SHA-256 file idempotency and dimension updates so partial loads never corrupt the warehouse.

**Acceptance Criteria:**
- [ ] Create `src/etl/loader.py` using SQLAlchemy 2.x + `psycopg` v3 `COPY ... FROM STDIN` into a staging table, followed by parameterized `INSERT ... ON CONFLICT (dedup_key) DO NOTHING`
- [ ] Compute input file SHA-256 before loading; if a `SUCCESS` batch with matching `file_sha256` exists (and `--force` is not set), exit cleanly with status `SKIPPED_ALREADY_LOADED` and `rows_loaded = 0`
- [ ] Support `--force` to atomically delete existing rows by `batch_id` and re-insert within one transaction so final table counts remain identical
- [ ] Record every execution (including failed/skipped runs) in `ingestion_batches` with `total_lines_read`, `parsed_successfully`, `malformed_quarantined`, `duplicates_skipped`, `rows_loaded`, `execution_seconds`, `config_hash`, `status`, `started_at`, `finished_at`
- [ ] Roll back entire transaction on any mid-load failure and mark batch `FAILED` with error detail
- [ ] Refresh `dim_endpoints` (`sensitivity_class` classification), `dim_ip_profiles` (first/last seen, request/byte/error/drop totals, dominant `client_type`), and upsert `config_thresholds` after each load
- [ ] Typecheck, `ruff check`, and integration tests (idempotency, overlapping files, `--force`, mid-load failure rollback) pass

---

### US-008: Chunked ETL CLI Pipeline, Reconciliation & Star-Schema Export
**Description:** As an operator, I want a single CLI entry point that streams chunks, enforces reconciliation invariants, exports star-schema Parquet/CSV files, and returns deterministic exit codes.

**Acceptance Criteria:**
- [ ] Create `src/etl/run_pipeline.py` with Typer CLI exposing `--input` (repeatable), `--format`, `--chunk-size` (default `50000`), `--force`, `--anonymize-ip`, `--anonymize-mode`, `--export`, `--evaluate`, `--config`, `--dry-run`, `--log-level`
- [ ] Stream inputs in `--chunk-size` chunks without loading whole files into memory (peak RSS `<= 512 MB` on 500k lines)
- [ ] Assert `lines_read == parsed_ok + malformed_quarantined` and `parsed_ok == rows_loaded + duplicates_skipped`; on mismatch, roll back transaction, mark batch `FAILED_RECONCILIATION`, and exit with code `4`
- [ ] Abort and roll back with exit code `7` if quarantine rate exceeds `MAX_QUARANTINE_RATE` (default `0.05`)
- [ ] Implement documented exit codes `0`–`7` and structured `logging` (JSON-capable) carrying `run_id`/`batch_id` on every record (zero `print` calls in library modules)
- [ ] `--export` writes `data/processed/` Parquet + CSV star-schema tables (`fact_requests`, `fact_firewall_events`, `dim_ip`, `dim_endpoint`, `dim_date`, `dim_hour`, `dim_status`, `ip_threat_scorecard`) with explicit dtypes and row counts matching DB
- [ ] Typecheck, `ruff check`, and reconciliation/CLI exit-code tests pass

---

### US-009: Analytical Anomaly Detection Views & Validation Queries
**Description:** As a SOC analyst / SRE, I want SQL analytical views backed by `config_thresholds` and automated SQL reconciliation checks so anomaly detection logic is centralized, deterministic, and testable.

**Acceptance Criteria:**
- [ ] Create `sql/02_analytics_views.sql` fixing session timezone to UTC and defining all 7 views reading exclusively from `config_thresholds` (zero hardcoded detection thresholds):
  1. `vw_kpi_executive_summary` (1 row: total requests, unique IPs, 4xx %, 5xx %, overall error %, total GB, flagged high-risk IPs, firewall drop %)
  2. `vw_hourly_traffic_anomalies` (trailing 24 h excluding current hour, Z-score handling `sigma = 0`, `is_anomaly` when `z > threshold`)
  3. `vw_brute_force_suspects` (`RANGE BETWEEN INTERVAL '5 minutes' PRECEDING AND CURRENT ROW` flagging `>= 15` 401/403 responses with `first_seen`, `last_seen`, `peak_burst_count`, `target_endpoints[]`, `total_failures`)
  4. `vw_directory_scanners` (hourly `>= 20` distinct 404 paths, `scan_rate_per_min`, `ua_fingerprint`, `sensitive_path_hits`, distinguishing `Known Bot`)
  5. `vw_endpoint_reliability_health` (ranked `5xx` %, error count, bytes served, minimum volume filter `>= 50`)
  6. `vw_traffic_heatmap_matrix` (day-of-week x hour request volume & error rate, 168 cells on `>= 7` days)
  7. `vw_ip_threat_scorecard` (weighted 0–100 score combining brute force, 404 scan, volume share, firewall DROPs + `recommended_action` in `{Block IP Immediately, Apply Rate Limit, Monitor, Normal}`)
- [ ] Create `sql/03_validation_queries.sql` checking row-count conservation, NULL/constraint invariants, timezone consistency, and threshold alignment, returning zero violations
- [ ] Modifying a threshold in `config/thresholds.yaml` and running pipeline updates view output without editing SQL
- [ ] Each view executes in `<= 5s` on 500k rows; SQL validation and Pandas parity tests (`1e-9` tolerance) pass

---

### US-010: Ground-Truth Accuracy Evaluation & Mitigation Reporting CLI
**Description:** As a SOC lead / Ops Manager, I want automated precision/recall evaluation against ground truth plus weekly summary and mitigation list exports so detection effectiveness and immediate actions are ready without manual SQL.

**Acceptance Criteria:**
- [ ] Implement `--evaluate <ground_truth_incidents.json>` in `run_pipeline.py` matching detections by IP and overlapping time window, computing per-incident-type precision, recall, F1, and detection latency
- [ ] Write `reports/evaluation_<run>.json` and `reports/evaluation_<run>.md`; verify overall recall `>= 0.95` (5/5 incidents) and precision `>= 0.90` on default seed `42`
- [ ] Add `report` CLI subcommand generating:
  - Weekly anomaly summary Markdown + CSV reconciling 100% with `vw_*` views
  - Mitigation export CSV (`Block IP Immediately` and `Apply Rate Limit` entries with IP/CIDR, score, evidence, action), supporting optional `/24` CIDR aggregation when `>= 3` offending IPs share a `/24`
- [ ] Typecheck, `ruff check`, and evaluation + CIDR aggregation tests pass

---

### US-011: Comprehensive QA, Fault-Injection & Performance Test Suite
**Description:** As an engineer, I want automated unit, fault-injection, SQL accuracy, memory, and throughput tests so every functional and non-functional requirement is continuously verified.

**Acceptance Criteria:**
- [ ] Populate `tests/conftest.py`, `test_parsers.py`, `test_transformers.py`, `test_reconciliation.py`, and `test_sql_anomalies.py` using deterministic seeds and Arrange-Act-Assert structure
- [ ] Verify fault injection for reconciliation mismatch (exit code `4`, rolled back), mid-load DB failure (`FAILED` batch, zero partial rows), and quarantine threshold breach (exit code `7`)
- [ ] Verify Pandas 3.x CoW compliance via `pytest -W error::FutureWarning`
- [ ] Verify throughput benchmark (`>= 50k` lines/sec parse+transform; `<= 20s` end-to-end or `>= 25k` lines/sec fallback) and peak RSS (`<= 512 MB` on 500k lines)
- [ ] `pytest --cov=src --cov-report=term-missing` passes with `>= 85%` coverage on `src/etl` and `src/generator`, and `ruff check .` + `ruff format --check .` + `mypy src` pass cleanly

---

### US-012: Streamlit Executive Overview & Read-Only Data Layer
**Description:** As an Ops Manager or reviewer, I want a single-command Streamlit Executive Overview page backed by PostgreSQL with automatic Parquet fallback so key KPIs and traffic anomalies are immediately visible.

**Acceptance Criteria:**
- [ ] Create `src/app/dashboard.py` connecting via read-only SQL (`bi_reader` / parameterized `SELECT`) with automatic fallback to `data/processed/` Parquet files when PostgreSQL is unavailable
- [ ] Implement sidebar filters: date range, `client_type`, and risk band (`Block IP Immediately`, `Apply Rate Limit`, `Monitor`, `Normal`)
- [ ] Render Executive Overview KPI strip (Total Requests, Unique IPs, Overall Error Rate %, Flagged High-Risk IPs, Total Bandwidth GB, Firewall Drop Rate %) matching `vw_kpi_executive_summary`
- [ ] Render dual-axis hourly traffic-vs-error Plotly chart with anomaly markers, Top-10 threat IPs bar chart, 7x24 traffic heatmap, and HTTP status-category breakdown
- [ ] `streamlit run src/app/dashboard.py` launches cleanly; smoke test verifies zero runtime exceptions and exact KPI parity
- [ ] Typecheck, `ruff check`, and tests pass
- [ ] Verify in browser using `dev-browser` skill

---

### US-013: Streamlit Drill-Down Views & Accessible Incident Table
**Description:** As a SOC analyst or SRE, I want Threat Investigation and Endpoint Reliability drill-down pages plus a severity-ranked incident table so I can triage any flagged IP in under 2 minutes and isolate failing endpoints in under 1 minute.

**Acceptance Criteria:**
- [ ] Implement **Threat Investigation** page/tab: IP selector/cross-filter showing per-IP request timeline, targeted endpoints, user-agent patterns, firewall `DROP` events, and copyable block/rate-limit recommendation
- [ ] Implement **Endpoint Reliability** page/tab: endpoints ranked by `5xx` % (respecting minimum request threshold), hour-by-hour `5xx` error trend, and bandwidth impact
- [ ] Implement **Actionable Incident Table** displaying severity (`Critical`, `High`, `Medium`, `Low`), entity, window, evidence metric, and recommended mitigation ordered by severity then threat score
- [ ] Use a color-blind-safe palette (e.g., Okabe-Ito / Viridis), non-color encodings (icons/labels/text badges) for severity, labeled axes, and explicit units (WCAG-AA contrast)
- [ ] Typecheck, `ruff check`, and dashboard unit/smoke tests pass
- [ ] Verify in browser using `dev-browser` skill

---

### US-014: End-to-End README Runbook & Verification Smoke Sequence
**Description:** As a hiring reviewer or operator, I want a polished `README.md` with a quick-start guide and key findings summary verified end-to-end so the entire platform can be launched and tested in under 10 minutes.

**Acceptance Criteria:**
- [ ] Create `README.md` with architecture summary, ≤ 6-command quick-start guide (`docker compose up` -> generate -> ETL -> validate -> pytest -> streamlit), CLI reference, read-only `bi_reader` / Parquet export usage notes, and populated Key Findings section from default seed `42` run
- [ ] Execute full end-to-end smoke sequence on clean DB; confirm `ruff check`, `mypy`, `pytest`, and `sql/03_validation_queries.sql` all pass with zero violations

---

## 4. Functional Requirements

Requirements below consolidate `FR-01` through `FR-48` from [01_SRS (1).md](file:///d%3A/Projects/Web%20Server%20%20Firewall%20Log%20%26%20Traffic%20Anomaly%20Dashboard/01_SRS%20(1).md) into explicit implementation behaviors:

### Subsystem GEN — Synthetic Log Generation
- **FR-1:** `src/generator/generate_logs.py` must produce byte-identical outputs for identical `--seed`, `--days`, `--target-lines`, `--start-date`, `--malformed-rate`, and config (`FR-01`).
- **FR-2:** Support `200,000`–`500,000` web lines (default `300,000`) over `7`–`14` days (default `10`), within `±1%` of `--target-lines`, following diurnal/weekday Poisson arrivals (`09:00–17:00` mean `>= 3x` `01:00–05:00` mean) (`FR-02`, `FR-03`).
- **FR-3:** Emit firewall CSV with columns `event_time, src_ip, dst_ip, dst_port, protocol, action, rule_id, bytes_transferred` (`action` in `{ALLOW, DENY, DROP}`) (`FR-04`).
- **FR-4:** Inject all five labeled incidents (`INC-1` brute force, `INC-2` directory scan, `INC-3` volumetric spike, `INC-4` `/api/v1/checkout` outage, `INC-5` firewall port scan + web probe), benign heavy users, `Googlebot` negative controls (`expected_flagged: false`), and `malformed_rate` corrupt lines, writing schema-validated `ground_truth_incidents.json` (`FR-05`, `FR-06`, `FR-07`).
- **FR-5:** Emit standard Apache/Nginx CLF indistinguishable from real logs; ETL must contain zero synthetic-specific branches (`FR-08`).

### Subsystem PAR — Parsing, Validation & Quarantine
- **FR-6:** Parse CLF lines using compiled named-group regex handling escaped quotes and `-` fields (`>= 99.9%` well-formed accuracy); normalize offset timestamps to UTC `TIMESTAMPTZ` (`FR-09`, `FR-10`).
- **FR-7:** Parse firewall CSV rows and validate both web and firewall chunks via Pandera schema contracts (`FR-11`, `FR-13`).
- **FR-8:** Classify `user_agent` into `{Browser, Known Bot, Script/CLI, Suspicious Scanner}` with ordered rules (`empty/-` -> `Script/CLI`) (`FR-14`).
- **FR-9:** Support `--format {web,firewall,auto}`, sampling first 100 non-empty lines when `auto` and exiting with code `2` on ambiguous input (`FR-15`).
- **FR-10:** Write every failed/invalid line to `data/quarantine/<batch_id>_<source>.jsonl` with `line_number, raw_line, reason_code, reason_detail, batch_id`; never drop lines silently (`FR-12`).

### Subsystem ETL — Pipeline, Anonymization & Idempotency
- **FR-11:** Read input files in configurable `--chunk-size` chunks (default `50,000`) (`FR-16`).
- **FR-12:** Derive `raw_endpoint`, normalized `endpoint_path` (strip query string, percent-decode, empty -> `/`), integer bytes (`-` -> `0`), `status_category`, `hour_bucket`, and `day_of_week` (`FR-17`).
- **FR-13:** Support `--anonymize-ip` with `--anonymize-mode {hmac,truncate}` ensuring zero raw IPs appear in DB, exports, or quarantine when enabled (`FR-18`).
- **FR-14:** Compute `dedup_key = SHA-256(normalized_raw_line || ordinal)` per occurrence index within a file; load via staging `COPY` + `ON CONFLICT (dedup_key) DO NOTHING` (`FR-23`).
- **FR-15:** Enforce file-level SHA-256 idempotency (`SKIPPED_ALREADY_LOADED`), `--force` atomic delete-and-reload, single-transaction batch rollback on failure, and `ingestion_batches` audit rows for every run (`FR-19`, `FR-21`, `FR-22`, `FR-24`).
- **FR-16:** Assert `lines_read == parsed_ok + malformed_quarantined` and `parsed_ok == rows_loaded + duplicates_skipped`; abort with exit code `4` and rollback if violated (`FR-20`).
- **FR-17:** `--export` writes `data/processed/` Parquet and CSV star-schema tables with explicit dtypes (`FR-25`).

### Subsystem DB & SQL — Warehouse & Analytical Views
- **FR-18:** `sql/01_schema.sql` must be idempotent (`IF NOT EXISTS`), enforce constraints, create BRIN/B-tree/composite/unique indexes, and define `loader` and `bi_reader` roles (`FR-26`, `FR-27`, `FR-30`).
- **FR-19:** Refresh `dim_ip_profiles` and `dim_endpoints` (`sensitivity_class`) after each load and upsert `config/thresholds.yaml` into `config_thresholds` with `config_hash` (`FR-28`, `FR-29`, `FR-38`).
- **FR-20:** Define all 7 UTC-consistent analytical views (`vw_kpi_executive_summary`, `vw_hourly_traffic_anomalies`, `vw_brute_force_suspects`, `vw_directory_scanners`, `vw_endpoint_reliability_health`, `vw_traffic_heatmap_matrix`, `vw_ip_threat_scorecard`) reading thresholds from `config_thresholds` (`FR-31`–`FR-37`).

### Subsystem RPT & BI — Evaluation, Reporting & Dashboards
- **FR-21:** `--evaluate` must compare detections against `ground_truth_incidents.json` and output `reports/evaluation_<run>.json` and `.md` (`FR-39`).
- **FR-22:** `report` subcommand must generate a reconciled weekly Markdown/CSV summary and a `Block IP Immediately` / `Apply Rate Limit` mitigation CSV with optional `/24` CIDR aggregation (`>= 3` IPs in same `/24`) (`FR-46`, `FR-47`).
- **FR-23:** All modules must use structured `logging` with `batch_id`/`run_id` and no `print()` in library code (`FR-48`).
- **FR-24:** `src/app/dashboard.py` must deliver Executive Overview, Threat Investigation, Endpoint Reliability, and Actionable Incident Table via read-only `bi_reader` SQL with automatic Parquet fallback and WCAG-AA color-blind-safe visuals (`FR-41`–`FR-45`).

---

## 5. Non-Goals (Out of Scope)

- **No Phase 1 architecture/runbook authoring (`docs/02_ARCHITECTURE.md` through `docs/07_DEPLOYMENT_AND_RUNBOOK.md`)** in this MVP PRD (deferred unless separately requested).
- **No real-time streaming ingestion** (Kafka, Flink, live syslog listeners); batch ingestion only.
- **No automated firewall/WAF enforcement**; the platform outputs ranked mitigation recommendations only.
- **No machine-learning anomaly models** (e.g., Isolation Forest); detection remains deterministic and statistical.
- **No multi-tenant authentication or RBAC UI** beyond `loader`/`bi_reader` DB roles.
- **No GeoIP / external threat-intel feeds or distributed compute (PySpark)**.
- **No Power BI (`.pbix` / DAX) or Tableau (`.twbx`) deliverables**; visualization is delivered via the Streamlit + Plotly dashboard and Parquet/CSV star-schema exports.

---

## 6. Design Considerations

- **Dashboard Navigation:** Single Streamlit entry point (`src/app/dashboard.py`) with 3 clear views: **Executive Overview**, **Threat Investigation**, and **Endpoint Reliability**, plus shared sidebar filters (date range, `client_type`, risk band).
- **Visual Accessibility:** Color-blind-safe palette paired with non-color severity cues (text labels/icons like `Critical`, `High`, `Medium`, `Low`), explicit units on axes (`requests/hr`, `GB`, `%`), and readable tables for copying IP/CIDR lists.
- **Offline Portability:** Streamlit must seamlessly detect when PostgreSQL is unreachable and fall back to `data/processed/*.parquet` exports.

---

## 7. Technical Considerations

- **Stack:** Python `>=3.12`, Pandas `>=3.0` (strict CoW: no chained assignment, use `.loc`/`.assign()`, `h`/`min` offset aliases), NumPy, SciPy, Pandera, SQLAlchemy 2.x, `psycopg[binary]>=3.2`, Typer, Streamlit, Plotly, `python-dotenv`, PyYAML, Faker, `pytest`, `pytest-cov`, `ruff`, `mypy`.
- **Database:** PostgreSQL `17` via Docker Compose (`loader` write role, `bi_reader` read-only view/dimension role); all queries parameterized; DDL identifiers allow-listed.
- **CLI Exit Codes:** `0` success/skipped, `1` unexpected error, `2` usage/undetectable format, `3` missing/unreadable input, `4` reconciliation failure, `5` DB failure, `6` invalid thresholds/weights, `7` quarantine rate exceeded `MAX_QUARANTINE_RATE`.
- **Quarantine Reason Codes:** `REGEX_NO_MATCH`, `BAD_TIMESTAMP`, `BAD_IP`, `BAD_STATUS`, `BAD_BYTES`, `BAD_METHOD`, `FIELD_TOO_LONG`, `ENCODING_ERROR`, `FW_BAD_ACTION`, `FW_BAD_PORT`, `FW_BAD_COLUMNS`.
- **Throughput & Memory:** Streaming chunks of `50,000` lines; peak RSS `<= 512 MB` independent of total input size up to 5M lines.

---

## 8. Success Metrics

| ID | Metric | Target |
| :-- | :-- | :-- |
| SM-1 | Parse + transform throughput | `>= 50,000` lines/sec (`>= 25,000` lines/sec end-to-end minimum fallback) |
| SM-2 | Peak ETL memory | `<= 512 MB` RSS at 50k chunks |
| SM-3 | Row accounting reconciliation | `100%` pass rate (0 silent drops across all runs) |
| SM-4 | Idempotency | Re-load of unchanged file adds `0` rows; table checksums identical |
| SM-5 | Detection accuracy (seed 42) | Recall `5 / 5` (`>= 95%`), Precision `>= 0.90` |
| SM-6 | Reproducibility | Identical generator seed yields byte-identical SHA-256 outputs |
| SM-7 | Code quality & coverage | `pytest -W error::FutureWarning` green, `ruff` & `mypy` clean, `>= 85%` coverage on `src/etl` + `src/generator` |
| SM-8 | Query & UX latency | Views return `< 2s` (max `<= 5s`) on 500k rows; clone to dashboard `<= 10` minutes |

---

## 9. Open Questions

Because only Question `1A` was specified during scoping, the defaults below were adopted from [PROJECT (1).md](file:///d%3A/Projects/Web%20Server%20%20Firewall%20Log%20%26%20Traffic%20Anomaly%20Dashboard/PROJECT%20(1).md), [PROJECT_CREATION.md](file:///d%3A/Projects/Web%20Server%20%20Firewall%20Log%20%26%20Traffic%20Anomaly%20Dashboard/PROJECT_CREATION.md), and [01_SRS (1).md](file:///d%3A/Projects/Web%20Server%20%20Firewall%20Log%20%26%20Traffic%20Anomaly%20Dashboard/01_SRS%20(1).md) Appendix D — confirm if any should change before starting Phase 2:

1. **CLI Library:** PRD selects `typer` (matching `PROJECT.md` §10 and `PROJECT_CREATION.md` §6). Switch to zero-dependency `argparse` per `01_SRS.md` Appendix D?
2. **PostgreSQL Major Version:** PRD pins PostgreSQL `17` via Docker Compose (`POSTGRES_IMAGE_TAG` configurable). Upgrade to PostgreSQL `18`?
3. **Reporting `Should` Scope:** PRD includes `FR-25` (Parquet/CSV export), `FR-46` (weekly summary), and `FR-47` (`/24` CIDR mitigation export). Should `FR-46`/`FR-47` be deferred to post-MVP?
4. **Throughput Benchmark Threshold:** Confirm NFR-01 acceptance criterion (`>= 50k` lines/s stage-level parse+transform, with `>= 25k` lines/s end-to-end fallback).
