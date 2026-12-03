# Software Requirements Specification (SRS)
## Web Server / Firewall Log & Traffic Anomaly Analytics Platform

| Field | Value |
| :--- | :--- |
| **Document ID** | `docs/01_SRS.md` |
| **Standard** | ISO/IEC/IEEE 29148:2018 (requirements engineering) |
| **Version** | 1.0 (Phase 1 baseline) |
| **Status** | Draft for review |
| **Companion docs** | `PROJECT.md`, `02_ARCHITECTURE.md`, `03_DATA_DICTIONARY_AND_SCHEMA.md`, `04_ANOMALY_DETECTION_SPEC.md`, `05_DASHBOARD_SPEC.md`, `06_TEST_AND_QA_PLAN.md`, `07_DEPLOYMENT_AND_RUNBOOK.md` |

**Requirement language.** "Shall" = mandatory. "Should" = recommended. "May" = optional. Priorities use MoSCoW (**M**ust, **S**hould, **C**ould, **W**on't-this-release). Every requirement has a unique ID, a priority, and a measurable acceptance criterion (AC) that is verifiable by a test listed in Section 6.

---

## 1. Introduction

### 1.1 Purpose
This SRS defines the complete, testable requirements for the **Web Server / Firewall Log & Traffic Anomaly Analytics Platform** ("the Platform"). It is the single source of truth against which design (SDD), implementation, and verification are traced.

### 1.2 Scope
The Platform ingests Apache/Nginx Combined Log Format access logs and structured firewall event logs, validates and enriches them with a chunked Python/Pandas ETL, loads them idempotently into PostgreSQL via bulk `COPY`, detects anomalies using SQL window functions and statistical methods, and exposes results through analytical views, a Power BI/Tableau model, and a Streamlit companion app.

**In scope**
- Deterministic synthetic log generator with labeled ground-truth incidents.
- Parsing, validation, quarantine, transformation, enrichment, optional IP anonymization.
- Idempotent PostgreSQL loading with audit trail and reconciliation.
- Seven analytical views (Section 3.5), threshold configuration, accuracy evaluation against ground truth.
- Executive Overview plus two drill-down dashboards; star-schema CSV/Parquet export.
- Automated test suite, Docker Compose deployment, runbook.

**Out of scope (this release)**
- Real-time/streaming ingestion (Kafka, syslog listeners); the Platform is batch-oriented.
- Automated enforcement (pushing blocks to a WAF/firewall); output is *recommendation only*.
- GeoIP enrichment, threat-intel feed integration, ML-based anomaly models.
- Multi-tenant access control and BI row-level security.
- Log formats other than Combined Log Format and the defined firewall schema.

### 1.3 Definitions, Acronyms, Abbreviations

| Term | Definition |
| :--- | :--- |
| **CLF / Combined Log Format** | Apache/Nginx access-log format with referer and user-agent fields |
| **CoW** | Copy-on-Write semantics in Pandas 3.x |
| **COPY** | PostgreSQL bulk-load protocol (`COPY ... FROM STDIN`) |
| **DLQ / Quarantine** | Dead-letter file holding unparseable/invalid lines with failure reasons |
| **Ground truth** | Machine-readable manifest (`ground_truth_incidents.json`) of injected incidents |
| **Z-score** | `(x − μ) / σ` using a trailing rolling baseline (Section 4 of `04_ANOMALY_DETECTION_SPEC.md`) |
| **Burst** | ≥ N matching events inside a sliding time window |
| **WAF** | Web Application Firewall |
| **SOC / SRE** | Security Operations Center / Site Reliability Engineering |
| **BRIN** | Block Range Index (PostgreSQL), suited to append-ordered timestamps |
| **RTM** | Requirements Traceability Matrix |
| **Batch** | One execution of the pipeline on one input file, recorded in `ingestion_batches` |
| **Dedup key** | Deterministic identifier of a log record used to detect re-ingestion (FR-23) |

### 1.4 Stakeholders

| Stakeholder | Interest |
| :--- | :--- |
| SOC / Security Analyst | Accurate detection of malicious IPs, attack timelines, firewall correlation |
| SRE / DevOps Engineer | `5xx` spikes, endpoint reliability, post-deployment regressions |
| IT / Engineering Ops Manager | KPI summary, prioritized, severity-ranked mitigation list |
| Hiring reviewer / portfolio audience | Evidence of engineering rigor, reproducibility, one-command setup |
| Project owner (author) | Maintainability, traceability, demonstrable accuracy metrics |

### 1.5 Assumptions & Constraints

**Assumptions**
- A-01: Input logs are UTF-8 (or Latin-1 fallback) text, one record per line; log timestamps carry an explicit UTC offset.
- A-02: Docker Desktop/Engine and Compose v2 are available on the target machine.
- A-03: Reference hardware is a laptop with ≥ 4 cores, 8 GB RAM, SSD.
- A-04: The synthetic dataset is the primary evaluation corpus; real Kaggle/Apache logs are supported but have no ground truth.
- A-05: Log IPs may be IPv4 or IPv6.

**Constraints**
- C-01: Python 3.12+; Pandas 3.x; SQLAlchemy 2.x; `psycopg` v3; SciPy; Pandera *or* Pydantic (one chosen and recorded in an ADR).
- C-02: PostgreSQL **17 or 18** via Docker (the stack mandate lists 19; as of this baseline only released majors shall be pinned, and the image tag is configurable via `.env`).
- C-03: No hardcoded credentials; all secrets from `.env`.
- C-04: SQL access shall be parameterized exclusively.
- C-05: Pandas code shall be CoW-safe (no chained assignment, no deprecated offset aliases).
- C-06: Repository layout shall match `PROJECT.md` Section "Repository Structure".

---

## 2. Overall Description

### 2.1 Product Perspective
The Platform is a self-contained, locally deployable analytics pipeline. It depends on Docker for PostgreSQL and optionally on Power BI Desktop (Windows) or Tableau Desktop for the primary BI layer.

### 2.2 System Context Diagram

```mermaid
flowchart LR
    subgraph Actors
        SOC["SOC Analyst"]
        SRE["SRE / DevOps"]
        MGR["Ops Manager"]
        DEV["Developer / Operator"]
    end

    subgraph Sources
        RAW["Real logs<br/>(Apache/Nginx, Kaggle)"]
        GEN["Synthetic Generator<br/>(seeded)"]
        FWL["Firewall event logs<br/>(CSV/syslog)"]
    end

    subgraph Platform["Log Anomaly Analytics Platform"]
        ETL["Python ETL<br/>(parse, validate, transform)"]
        DLQ[("Quarantine files")]
        PG[("PostgreSQL<br/>tables + views")]
        EXP["Parquet/CSV<br/>star-schema export"]
        ST["Streamlit + Plotly app"]
    end

    BI["Power BI / Tableau"]
    GT[("ground_truth_incidents.json")]

    GEN --> RAW
    GEN --> FWL
    GEN --> GT
    RAW --> ETL
    FWL --> ETL
    ETL --> DLQ
    ETL --> PG
    PG --> EXP
    PG --> ST
    PG --> BI
    EXP --> BI
    GT -. "accuracy validation" .-> PG
    DEV --> ETL
    SOC --> ST
    SOC --> BI
    SRE --> BI
    MGR --> BI
```

### 2.3 Product Functions (summary)
1. Generate realistic labeled logs. 2. Parse and validate with zero silent loss. 3. Transform and enrich. 4. Load idempotently with audit. 5. Detect anomalies in SQL. 6. Score and rank IPs with recommended actions. 7. Visualize and export.

### 2.4 User Classes & Characteristics

| Class | Technical level | Primary interface | Key tasks |
| :--- | :--- | :--- | :--- |
| SOC Analyst | High (security, basic SQL) | Threat Investigation dashboard, Streamlit IP drill-down, SQL views | Triage flagged IPs, review attack timelines |
| SRE / DevOps | High | Endpoint Reliability dashboard | Find failing endpoints, correlate with deployments |
| Ops Manager | Low–medium | Executive Overview | Read KPIs, approve mitigations |
| Operator / Developer | High | CLI, Docker, pytest | Run pipeline, tune thresholds, extend |

### 2.5 Operating Environment
- OS: Windows 10/11, macOS, or Linux (Docker-capable).
- Runtime: Python ≥ 3.12; Docker Engine ≥ 24 with Compose v2.
- Database: PostgreSQL 17/18 container, persisted volume, default port `5432` (configurable).
- BI: Power BI Desktop (current release) or Tableau Desktop; Streamlit app runs on any OS.

### 2.6 Design & Implementation Constraints
See 1.5. Additionally: the ETL shall be runnable without any BI tool installed, and the Streamlit app shall run with either PostgreSQL or exported Parquet as its source.

### 2.7 Dependencies & Risks

| ID | Risk | Mitigation |
| :--- | :--- | :--- |
| R-01 | Pure-Python regex limits throughput vs. the 50k lines/s target | Compiled regex, `str.partition` fast-path, chunked vectorized transforms, benchmark test (NFR-01); target is defined per-stage, see NFR-01 |
| R-02 | Real logs deviate from CLF (escaped quotes, truncated lines) | Edge-case corpus in unit tests; everything unparseable is quarantined, never dropped |
| R-03 | Identical legitimate requests in the same second appear as duplicates | Ordinal-aware dedup key (FR-23) |
| R-04 | Detection thresholds tuned to synthetic data overfit | Thresholds externalized (FR-38); evaluation includes negative controls and benign noise (FR-07) |
| R-05 | Power BI is Windows-only | Streamlit companion + exported star schema (FR-25, FR-41) |

---

## 3. Functional Requirements

Format: **ID — Title** · Priority · Statement · *AC* (acceptance criterion).

### 3.1 Subsystem GEN — Log Generation

**FR-01 — Deterministic generation** · Must
The generator shall produce byte-identical output for identical `--seed`, `--days`, `--target-lines`, and config.
*AC:* Two runs with seed 42 yield equal SHA-256 for every output file.

**FR-02 — Configurable volume and span** · Must
The generator shall support 200,000–500,000 web lines over 7–14 days (CLI-configurable; defaults 300,000 lines / 10 days).
*AC:* Output line count is within ±1% of `--target-lines`; timestamp span equals `--days`.

**FR-03 — Diurnal and weekly traffic shape** · Must
Normal traffic shall follow a business-hours peak/overnight lull curve with a weekday/weekend modifier and Poisson-distributed arrivals.
*AC:* Mean hourly volume 09:00–17:00 is ≥ 3× mean volume 01:00–05:00 in the clean baseline; documented in the manifest.

**FR-04 — Firewall stream** · Must
The generator shall emit a firewall file with columns `event_time, src_ip, dst_ip, dst_port, protocol, action, rule_id, bytes_transferred` where `action ∈ {ALLOW, DENY, DROP}`.
*AC:* All rows validate against the firewall schema (FR-13); action mix includes all three values.

**FR-05 — Five labeled incident scenarios** · Must
The generator shall inject, with exact parameters recorded:
- **INC-1 Brute force:** one or more IPs, `POST /api/login`, `401`/`403`, ≥ 15 failures in any 5-minute window.
- **INC-2 Directory/vuln scan:** one IP, ≥ 30 distinct nonexistent sensitive paths returning `404` within 1 hour.
- **INC-3 Volumetric spike:** short-window surge producing hourly Z-score > 3.0 versus the trailing baseline.
- **INC-4 Reliability outage:** `/api/v1/checkout` with > 15% of responses in `{500, 502, 503}` over a 2-hour window.
- **INC-5 Firewall→web correlation:** one IP with `DROP` events across ≥ 10 distinct destination ports, followed within 30 minutes by web probing.

*AC:* Manifest contains ≥ 5 incidents, one of each type; a generator self-check recomputes each incident's defining metric from the emitted files and asserts it exceeds the stated threshold.

**FR-06 — Ground-truth manifest** · Must
The generator shall write `ground_truth_incidents.json` with, per incident: `incident_id`, `type`, `src_ips[]`, `start_utc`, `end_utc`, `target_endpoint(s)`, `expected_signal`, and `expected_recommended_action`. A JSON Schema for the manifest shall be versioned in the repository.
*AC:* Manifest validates against the schema; test TC-GEN-05 passes.

**FR-07 — Benign noise and negative controls** · Should
The generator shall inject (a) legitimate heavy users (high volume, normal status mix), (b) known good bots (`Googlebot`-style UAs) with high 404 rates, and (c) a configurable fraction of malformed lines (default 0.2%).
*AC:* Negative-control IPs are listed in the manifest as `expected_flagged: false`; malformed count in output equals manifest `malformed_injected`.

**FR-08 — Real-log compatibility** · Must
Generator output shall be indistinguishable in format from real CLF, such that the ETL needs no synthetic-specific code paths.
*AC:* The ETL contains zero references to generator internals (static check) and processes a sample of a public Apache log without code change.

### 3.2 Subsystem PAR — Parsing & Validation

**FR-09 — CLF parsing** · Must
The parser shall use precompiled named-group regex to extract `ip, ident, user, timestamp, method, raw_target, protocol, status, bytes, referer, user_agent`, handling escaped quotes in referer/UA and `-` placeholders.
*AC:* ≥ 99.9% of well-formed corpus lines parse; every edge case in the unit corpus (≥ 25 cases) behaves as specified.

**FR-10 — Timestamp normalization** · Must
Timestamps shall be parsed with their original offset and stored as UTC `TIMESTAMPTZ`.
*AC:* `10/Oct/2025:13:55:36 -0700` → `2025-10-10T20:55:36Z`; offsets `+0530`, `+0000`, and DST-boundary cases covered.

**FR-11 — Firewall parsing** · Must
The firewall parser shall accept CSV with header, validate IP/port/protocol/action domains, and normalize `event_time` to UTC.
*AC:* Invalid `action`, port outside 0–65535, or malformed IP → quarantined with reason code.

**FR-12 — Quarantine (dead-letter)** · Must
Every line failing parsing or validation shall be written to `data/quarantine/<batch_id>_<source>.jsonl` containing `line_number`, `raw_line`, `reason_code`, `reason_detail`, `batch_id`. No line shall be silently dropped.
*AC:* For any input, `quarantine_rows == malformed_quarantined` metric; reason codes belong to the documented enumeration.

**FR-13 — Schema validation** · Must
Parsed records shall be validated by one declared schema layer (Pandera or Pydantic) enforcing types, non-negative bytes, status in 100–599, valid HTTP method token, and IP validity.
*AC:* Property-style tests with deliberately invalid values show 100% routed to quarantine.

**FR-14 — User-agent classification** · Must
The classifier shall assign `client_type ∈ {Browser, Known Bot, Script/CLI, Suspicious Scanner}` using ordered, documented rules (scanner signatures such as `sqlmap`, `nikto`, `masscan`; CLI such as `curl`, `python-requests`; known bots such as `Googlebot`, `bingbot`; browser otherwise; empty/`-` UA → `Script/CLI`).
*AC:* ≥ 95% accuracy on a labeled UA fixture of ≥ 100 strings; rule order is unit-tested.

**FR-15 — Format selection** · Should
The pipeline shall accept `--format {web,firewall,auto}`; `auto` shall detect by sampling the first 100 non-empty lines.
*AC:* Mixed-format detection test passes; ambiguous input exits with code 2 and a clear message.

### 3.3 Subsystem ETL — Pipeline & Idempotency

**FR-16 — Chunked streaming** · Must
Input shall be read in configurable chunks (default 50,000 lines, `--chunk-size`) without loading the full file into memory.
*AC:* Peak RSS on a 500k-line file ≤ 512 MB (NFR-02).

**FR-17 — Transformations** · Must
The pipeline shall: derive `raw_endpoint` and `endpoint_path` (query string stripped, percent-decoding normalized, empty path → `/`); coerce `-` bytes to `0`; derive `status_category` (`2xx Success`, `3xx Redirect`, `4xx Client Error`, `5xx Server Error`, `1xx Informational` mapped to `Other`); derive `hour_bucket`, `day_of_week`.
*AC:* Golden-file test on a ≥ 50-row fixture matches expected output exactly.

**FR-18 — IP anonymization toggle** · Must
`--anonymize-ip` shall replace each IP with a keyed HMAC-SHA-256 pseudonym (key from `.env`), preserving per-IP cardinality and enabling consistent joins; IPv4 `/24` truncation shall be available via `--anonymize-mode truncate`.
*AC:* With the flag, no raw IP appears in any DB table, export, or quarantine file; distinct-IP count equals the non-anonymized run.

**FR-19 — Batch audit metrics** · Must
Each run shall record `total_lines_read, parsed_successfully, malformed_quarantined, duplicates_skipped, rows_loaded, execution_seconds` plus `batch_id, source_file, file_sha256, status, started_at, finished_at`.
*AC:* Row exists in `ingestion_batches` for every run including failed runs.

**FR-20 — Reconciliation assertions** · Must
Every run shall assert and log `lines_read == parsed_ok + malformed_quarantined` and `parsed_ok == rows_loaded + duplicates_skipped`; violation shall abort with exit code 4 and mark the batch `FAILED_RECONCILIATION` with the transaction rolled back.
*AC:* Fault-injection test forces a mismatch and observes rollback and exit code 4.

**FR-21 — Checksum idempotency** · Must
Before processing, the pipeline shall compute the file SHA-256; if a `SUCCESS` batch with the same checksum exists, the run shall exit 0 with status `SKIPPED_ALREADY_LOADED` and load nothing.
*AC:* Second run: `rows_loaded = 0` table counts unchanged, batch recorded as skipped.

**FR-22 — Force re-ingest** · Must
`--force` shall reprocess a previously loaded file; previously loaded rows from that file shall be replaced atomically (delete-by-`batch_id` then insert, in one transaction) so that table counts after `--force` equal counts after the first load.
*AC:* Row counts identical before/after `--force`.

**FR-23 — Record-level deduplication** · Must
Dedup key = `SHA-256(normalized_raw_line || ordinal)`, where `ordinal` is the occurrence index of identical normalized lines within the same file, so legitimate identical requests are preserved while overlapping log-rotation files do not double count. Insertion shall use a staging table with `ON CONFLICT (dedup_key) DO NOTHING`; conflicts increment `duplicates_skipped`.
*AC:* Loading two files with 1,000 overlapping lines yields `duplicates_skipped = 1000` on the second.

**FR-24 — Transactional load** · Must
Each batch shall load inside a single transaction; any failure shall leave tables unchanged and set batch status `FAILED` with an error message.
*AC:* Kill-mid-load test leaves no partial rows for the batch.

**FR-25 — Star-schema export** · Should
`--export` shall write `data/processed/` Parquet and CSV for `fact_requests`, `fact_firewall_events`, `dim_ip`, `dim_endpoint`, `dim_date`, `dim_hour`, `dim_status`, and the threat scorecard.
*AC:* Exported row counts match DB counts; Parquet dtypes are explicit (UTC datetime, `category`, `string`).

### 3.4 Subsystem DB — Database Storage

**FR-26 — Core schema** · Must
`sql/01_schema.sql` shall create `ingestion_batches`, `server_logs`, `firewall_logs`, `dim_endpoints`, `dim_ip_profiles`, and `config_thresholds`, with primary keys, foreign keys to `ingestion_batches`, `CHECK` constraints (status range, non-negative bytes, action domain), and `NOT NULL` where mandated.
*AC:* Schema applies cleanly on empty DB; constraint-violation tests are rejected by the DB.

**FR-27 — Indexing** · Must
The schema shall include: BRIN on `server_logs(event_time)`; B-tree on `(ip_address, event_time)`; composite on `(status_code, event_time)`, `(endpoint_path, status_code)`; B-tree on `firewall_logs(src_ip, event_time)`; unique index on `dedup_key`. Each index shall be justified in `03_DATA_DICTIONARY_AND_SCHEMA.md`.
*AC:* `EXPLAIN` for the brute-force and per-IP queries shows index use at 300k rows.

**FR-28 — IP profile maintenance** · Must
`dim_ip_profiles` shall be refreshed after each successful load with first/last seen, total requests, bytes, error counts, dominant client type, and firewall drop count.
*AC:* Aggregates equal an independent recomputation from `server_logs`.

**FR-29 — Endpoint dimension** · Should
`dim_endpoints` shall hold distinct normalized paths with a `sensitivity_class` (`public`, `auth`, `admin`, `api`, `static`, `sensitive_probe_target`).
*AC:* Every distinct `endpoint_path` in `server_logs` exists in `dim_endpoints`.

**FR-30 — Idempotent DDL** · Must
All DDL shall use `IF NOT EXISTS` / `CREATE OR REPLACE` so re-running does not error or lose data.
*AC:* Applying the script twice succeeds with no changes on the second run.

**FR-31 — Time-zone consistency** · Must
All timestamps shall be `TIMESTAMPTZ`; the session time zone for views shall be fixed to UTC.
*AC:* Hour bucketing test across a simulated non-UTC client session returns UTC buckets.

### 3.5 Subsystem SQL — Anomaly Detection Views

All views shall read thresholds from `config_thresholds` (FR-38), not literals.

**FR-32 — `vw_kpi_executive_summary`** · Must
One row: total requests, unique IPs, `4xx` rate, `5xx` rate, overall error rate, total bandwidth (GB), flagged malicious IP count, firewall drop rate.
*AC:* Each value equals an independent Pandas computation on the same data (tolerance 1e-9 for rates).

**FR-33 — `vw_hourly_traffic_anomalies`** · Must
Hourly request and error counts, trailing rolling mean and standard deviation (default 24-hour window excluding the current hour), Z-score, and `is_anomaly` where `z > 2.5` (σ = 0 handled without division error).
*AC:* INC-3 hour(s) flagged; clean-baseline false-flag rate ≤ 1.0% of hours.

**FR-34 — `vw_brute_force_suspects`** · Must
Using `RANGE BETWEEN INTERVAL '5 minutes' PRECEDING AND CURRENT ROW`, flag IPs with ≥ 15 `401`/`403` responses in a window; output `first_seen`, `last_seen`, `peak_burst_count`, `target_endpoints[]`, `total_failures`.
*AC:* Recall of INC-1 IPs = 100%; precision ≥ 90% against ground truth including negative controls.

**FR-35 — `vw_directory_scanners`** · Must
Hourly per-IP aggregation flagging ≥ 20 distinct `404` endpoint paths; output `distinct_404_paths`, `scan_rate_per_min`, `ua_fingerprint`, `sensitive_path_hits`.
*AC:* INC-2 IP flagged; known-good bot negative control not flagged as malicious (it may appear with `Known Bot` and lower score).

**FR-36 — `vw_endpoint_reliability_health` and `vw_traffic_heatmap_matrix`** · Must
(a) Endpoints ranked by `5xx` %, error count, bytes served, with a minimum-volume filter (default ≥ 50 requests) to avoid small-n distortion. (b) Day-of-week × hour matrix of request volume and error rate.
*AC:* `/api/v1/checkout` is rank 1 by `5xx` % in the outage window analysis; matrix has exactly 168 cells for a ≥ 7-day dataset.

**FR-37 — `vw_ip_threat_scorecard`** · Must
Composite risk score 0–100 combining brute-force burst, `404` scan breadth, volumetric share, and firewall `DROP` count (weights in `config_thresholds`, sum to 1.0) and a `recommended_action ∈ {Block IP Immediately, Apply Rate Limit, Monitor, Normal}` with documented score bands (defaults: ≥ 80, 60–79, 30–59, < 30).
*AC:* Every INC-1, INC-2, INC-5 IP scores ≥ 60; scores are within [0, 100]; weights validation rejects sums ≠ 1.0 ± 1e-6.

**FR-38 — Externalized thresholds** · Must
`config/thresholds.yaml` shall be the single source for thresholds and weights; the pipeline shall validate it and upsert it into `config_thresholds` each run, recording a `config_hash` in the batch.
*AC:* Changing a threshold in YAML changes view output after the next pipeline run without editing SQL.

**FR-39 — Accuracy evaluation** · Must
An evaluation routine shall compare detected entities/windows to `ground_truth_incidents.json` and report per-incident-type precision, recall, F1, and detection latency, writing `reports/evaluation_<run>.json` and `.md`. A detection matches when the IP matches and the detected window overlaps the incident window.
*AC:* Overall recall ≥ 95% and precision ≥ 90% on the default seed (pytest gate).

### 3.6 Subsystem BI — Dashboarding

**FR-40 — BI connectivity** · Must
Power BI/Tableau shall connect to the views through documented read-only credentials; an offline path via exported star-schema files shall be provided.
*AC:* Runbook steps reproduce the model from scratch; refresh succeeds against the Docker database.

**FR-41 — Streamlit companion** · Must
`streamlit run src/app/dashboard.py` shall present KPI strip, hourly traffic-vs-error chart with anomaly markers, top-10 threat IPs, heatmap, status breakdown, and IP drill-down, sourced from PostgreSQL or Parquet (auto-fallback).
*AC:* App starts with one command; each visual renders on the default dataset; smoke test passes.

**FR-42 — Executive Overview** · Must
KPI strip: Total Requests, Unique IPs, Overall Error Rate (%), Flagged High-Risk IPs, Total Bandwidth (GB), Firewall Drop Rate (%), plus dual-axis time series, top-10 bar, heatmap, status donut/bar, incident table.
*AC:* KPI values equal `vw_kpi_executive_summary`.

**FR-43 — Drill-down views** · Must
Threat Investigation (IP timeline, UA patterns, firewall drops, correlated web probes) and Endpoint Reliability (5xx trend, ranked endpoints, bandwidth impact).
*AC:* Cross-filtering by date range and IP works as specified in `05_DASHBOARD_SPEC.md`.

**FR-44 — Actionable incident table** · Must
Table of incidents with severity (`Critical/High/Medium/Low`), entity, window, evidence metric, and recommended mitigation, ordered by severity then score.
*AC:* Every ground-truth incident appears with the correct severity band.

**FR-45 — Accessibility** · Should
Color-blind-safe palette, non-color encodings for severity, labeled axes and units.
*AC:* Checklist in `05_DASHBOARD_SPEC.md` is fully satisfied.

### 3.7 Subsystem RPT — Reporting & Export

**FR-46 — Weekly anomaly summary** · Should
A CLI command shall generate a Markdown/CSV summary of the period's top incidents, ranked IPs, endpoints with reliability issues, and recommended actions.
*AC:* Report numbers reconcile with the views.

**FR-47 — Mitigation list export** · Should
Export of `Block IP Immediately` and `Apply Rate Limit` entries as CSV (IP/CIDR, score, evidence, action), with optional `/24` aggregation for CIDR suggestions when ≥ 3 offending IPs share a `/24`.
*AC:* CSV schema validated; CIDR aggregation test passes.

**FR-48 — Structured logging** · Must
All modules shall use structured `logging` (JSON-capable) with per-batch correlation ID; no `print` in library code.
*AC:* Static check (ruff) plus log-capture test shows `batch_id` on every pipeline record.

---

## 4. Non-Functional Requirements

| ID | Category | Priority | Requirement | Acceptance criterion |
| :--- | :--- | :--- | :--- | :--- |
| **NFR-01** | Performance | M | Parse + transform + validate throughput ≥ **50,000 lines/s** on reference hardware (A-03). Bulk load via `COPY` shall add ≤ 40% to total wall time. | Benchmark on 500k lines: parse/transform stage ≥ 50k lines/s; end-to-end ≤ 20 s. (If R-01 is realized, a documented fallback target of ≥ 25k lines/s end-to-end is the minimum.) |
| **NFR-02** | Memory | M | Peak RSS ≤ **512 MB** at default chunk size for inputs up to 500k lines; memory shall be independent of file size beyond chunk size. | Memory-profile test on 500k and on a 5M-line replicated file shows no growth above ceiling. |
| **NFR-03** | Accuracy / reconciliation | M | 100% row accounting: both conservation laws in FR-20 hold for every run. | Zero reconciliation failures across the full test matrix. |
| **NFR-04** | Idempotency | M | Re-running any ingestion yields identical table state (FR-21/22/23). | Repeat-run test: table checksums identical. |
| **NFR-05** | Reliability | M | A failed run shall leave the DB consistent and be safely restartable. | Fault-injection tests (FR-24) pass. |
| **NFR-06** | Security – secrets | M | No credentials, keys, or hostnames committed; `.env.example` only; `.env` gitignored. | Secret-scan (e.g., `gitleaks` or regex check) passes in CI. |
| **NFR-07** | Security – SQL | M | All SQL is parameterized; no string-formatted user input in SQL. DDL identifiers constructed only from allow-lists. | Static grep test + review; injection-style inputs in CLI args do not alter queries. |
| **NFR-08** | Privacy | M | IP anonymization (FR-18) is available and leaves no raw IPs in any artifact; DB roles: `loader` (write) and `bi_reader` (read-only views). | Anonymization test (FR-18); role-permission test. |
| **NFR-09** | Maintainability | M | `ruff` clean (lint + format); full type hints; `mypy`/pyright optional but should pass; ≥ **85%** line coverage on `src/etl` and `src/generator`. | CI-style `pytest --cov` and `ruff check` gates. |
| **NFR-10** | Portability | M | Runs on Windows/macOS/Linux; `pathlib` only; no OS-specific shell dependencies in code; DB via Docker. | Documented smoke run on at least two OSes (one may be CI). |
| **NFR-11** | Usability | M | From a clean clone to populated dashboard in ≤ 6 documented commands and ≤ 10 minutes. | Runbook dry-run timed. |
| **NFR-12** | Determinism & reproducibility | M | Seeded generation; pinned dependency versions (`pyproject.toml` with lock/constraints); pinned Postgres image tag. | Two clean-environment runs produce identical evaluation reports. |
| **NFR-13** | Scalability | S | Design shall support 100M+ rows via monthly range partitioning of `server_logs`, BRIN, and incremental materialized views, documented with migration notes. | Design review; 5M-row load test completes with views answering in ≤ 30 s. |
| **NFR-14** | Query performance | S | Each analytical view returns in ≤ 5 s at 500k rows on reference hardware (materialized views allowed for the heavy views). | Timed test in `test_sql_anomalies.py`. |
| **NFR-15** | Observability | S | Each run emits a summary line and a machine-readable JSON summary; failures include actionable error codes. | Log/summary content test. |
| **NFR-16** | Documentation quality | M | Every FR/NFR traces to a module and a test; all Mermaid diagrams render; no placeholder text. | RTM completeness check (Section 6) and Mermaid lint. |
| **NFR-17** | Pandas 3.x compliance | M | No chained assignment, no deprecated offset aliases (`H`, `M`), explicit `string`/`category`/`datetime64[ns, UTC]` dtypes; test suite runs with warnings-as-errors for Pandas deprecations. | `pytest -W error::FutureWarning` passes. |
| **NFR-18** | Accessibility | S | Dashboards meet WCAG-AA-style contrast and do not rely on color alone. | Checklist in `05_DASHBOARD_SPEC.md`. |

---

## 5. External Interface Requirements

### 5.1 Command-Line Interface

**Generator:** `python -m src.generator.generate_logs`

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--seed INT` | `42` | RNG seed |
| `--days INT` | `10` | Span (7–14) |
| `--target-lines INT` | `300000` | Web line count (200k–500k) |
| `--start-date YYYY-MM-DD` | derived | First day, UTC |
| `--malformed-rate FLOAT` | `0.002` | Fraction of corrupt lines |
| `--out-dir PATH` | `data/raw` | Output directory (web log, firewall log, manifest) |

**Pipeline:** `python -m src.etl.run_pipeline`

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--input PATH` (repeatable) | required | File(s) to ingest |
| `--format {web,firewall,auto}` | `auto` | Input format |
| `--chunk-size INT` | `50000` | Lines per chunk |
| `--force` | off | Reprocess already-loaded file (FR-22) |
| `--anonymize-ip` | off | Pseudonymize IPs (FR-18) |
| `--anonymize-mode {hmac,truncate}` | `hmac` | Anonymization method |
| `--export` | off | Write star-schema files (FR-25) |
| `--evaluate PATH` | none | Run accuracy evaluation against a manifest (FR-39) |
| `--config PATH` | `config/thresholds.yaml` | Threshold file |
| `--dry-run` | off | Parse/validate/reconcile without DB writes |
| `--log-level` | `INFO` | Logging level |

**Exit codes**

| Code | Meaning |
| :--- | :--- |
| 0 | Success, or skipped as already loaded |
| 1 | Unexpected internal error |
| 2 | Usage/argument error or undetectable format |
| 3 | Input file missing/unreadable |
| 4 | Reconciliation failure (rolled back) |
| 5 | Database connection/authorization/load failure |
| 6 | Invalid configuration (thresholds/weights) |
| 7 | Quarantine rate exceeded `max_malformed_rate` (default 5%); batch rolled back |

### 5.2 File Interfaces

| Interface | Format | Contract |
| :--- | :--- | :--- |
| Web log input | Text, CLF | Per FR-09 |
| Firewall input | CSV with header | Columns per FR-04; UTC or offset-bearing timestamps |
| Quarantine output | JSON Lines | Fields per FR-12 |
| Ground-truth manifest | JSON | Versioned JSON Schema (FR-06) |
| Threshold config | YAML | Validated keys; unknown keys rejected |
| Export | Parquet (+ CSV) | Star schema, explicit dtypes (FR-25) |
| Evaluation report | JSON + Markdown | Per-incident precision/recall/F1 (FR-39) |

### 5.3 PostgreSQL Interface
- Schema `public` (or `loganalytics` via `DB_SCHEMA`), created by `sql/01_schema.sql`; views by `sql/02_analytics_views.sql`; checks by `sql/03_validation_queries.sql`.
- Roles: `loader` (DDL/DML), `bi_reader` (`SELECT` on views and dimensions only).
- Connection settings from `.env`: `POSTGRES_HOST, POSTGRES_PORT, POSTGRES_DB, POSTGRES_USER, POSTGRES_PASSWORD, POSTGRES_IMAGE_TAG, ANON_HMAC_KEY`.
- Bulk load: `psycopg` `COPY ... FROM STDIN` into a staging table, then set-based insert with `ON CONFLICT DO NOTHING`.

### 5.4 BI Connector Interface
- Power BI: PostgreSQL connector (Import mode default; DirectQuery optional) to views `vw_*`; or Parquet/CSV folder connector for offline use.
- Tableau: PostgreSQL connector or text/Parquet source.
- Views shall expose stable column names/types (versioned in the data dictionary); breaking changes require a version note.

### 5.5 User Interface (Streamlit)
Sidebar filters (date range, client type, risk band); pages mirror dashboard specification; no write operations to the database.

---

## 6. Requirements Traceability Matrix (RTM)

Test IDs: `TC-<AREA>-nn`. Full case descriptions in `06_TEST_AND_QA_PLAN.md`. Modules refer to the repository structure (`src/...`, `sql/...`).

| Req ID | Implementing module(s) | Verification test ID(s) |
| :--- | :--- | :--- |
| FR-01 | `src/generator/generate_logs.py` | TC-GEN-01 |
| FR-02 | `src/generator/generate_logs.py` | TC-GEN-02 |
| FR-03 | `src/generator/generate_logs.py` | TC-GEN-03 |
| FR-04 | `src/generator/generate_logs.py` | TC-GEN-04 |
| FR-05 | `src/generator/generate_logs.py` | TC-GEN-05, TC-GEN-06 |
| FR-06 | `src/generator/generate_logs.py` | TC-GEN-07 |
| FR-07 | `src/generator/generate_logs.py` | TC-GEN-08 |
| FR-08 | `src/etl/parsers.py` | TC-GEN-09, TC-PAR-10 |
| FR-09 | `src/etl/parsers.py` | TC-PAR-01…TC-PAR-05 |
| FR-10 | `src/etl/parsers.py` | TC-PAR-06 |
| FR-11 | `src/etl/parsers.py` | TC-PAR-07 |
| FR-12 | `src/etl/parsers.py`, `src/etl/run_pipeline.py` | TC-PAR-08, TC-REC-04 |
| FR-13 | `src/etl/parsers.py`, `src/etl/transformers.py` | TC-PAR-09 |
| FR-14 | `src/etl/parsers.py` | TC-PAR-11 |
| FR-15 | `src/etl/run_pipeline.py` | TC-ETL-01 |
| FR-16 | `src/etl/run_pipeline.py` | TC-ETL-02, TC-NFR-02 |
| FR-17 | `src/etl/transformers.py` | TC-TRN-01…TC-TRN-05 |
| FR-18 | `src/etl/transformers.py` | TC-TRN-06 |
| FR-19 | `src/etl/loader.py`, `src/etl/run_pipeline.py` | TC-REC-01 |
| FR-20 | `src/etl/run_pipeline.py` | TC-REC-02, TC-REC-03 |
| FR-21 | `src/etl/loader.py` | TC-ETL-03 |
| FR-22 | `src/etl/loader.py` | TC-ETL-04 |
| FR-23 | `src/etl/loader.py` | TC-ETL-05 |
| FR-24 | `src/etl/loader.py` | TC-ETL-06 |
| FR-25 | `src/etl/run_pipeline.py` | TC-ETL-07 |
| FR-26 | `sql/01_schema.sql` | TC-DB-01 |
| FR-27 | `sql/01_schema.sql` | TC-DB-02 |
| FR-28 | `sql/01_schema.sql`, `src/etl/loader.py` | TC-DB-03 |
| FR-29 | `sql/01_schema.sql`, `src/etl/loader.py` | TC-DB-04 |
| FR-30 | `sql/01_schema.sql` | TC-DB-05 |
| FR-31 | `sql/01_schema.sql`, `sql/02_analytics_views.sql` | TC-DB-06 |
| FR-32 | `sql/02_analytics_views.sql` | TC-SQL-01 |
| FR-33 | `sql/02_analytics_views.sql` | TC-SQL-02 |
| FR-34 | `sql/02_analytics_views.sql` | TC-SQL-03 |
| FR-35 | `sql/02_analytics_views.sql` | TC-SQL-04 |
| FR-36 | `sql/02_analytics_views.sql` | TC-SQL-05, TC-SQL-06 |
| FR-37 | `sql/02_analytics_views.sql` | TC-SQL-07 |
| FR-38 | `src/config.py`, `config/thresholds.yaml` | TC-SQL-08, TC-CFG-01 |
| FR-39 | `tests/test_sql_anomalies.py`, `src/etl/run_pipeline.py` | TC-SQL-09 |
| FR-40 | `dashboard/assets/`, `docs/05_DASHBOARD_SPEC.md` | TC-BI-01 (manual) |
| FR-41 | `src/app/dashboard.py` | TC-BI-02 |
| FR-42 | `src/app/dashboard.py`, Power BI model | TC-BI-03 |
| FR-43 | `src/app/dashboard.py`, Power BI model | TC-BI-04 |
| FR-44 | `src/app/dashboard.py`, Power BI model | TC-BI-05 |
| FR-45 | `docs/05_DASHBOARD_SPEC.md` | TC-BI-06 (checklist) |
| FR-46 | `src/etl/run_pipeline.py` (report subcommand) | TC-RPT-01 |
| FR-47 | `src/etl/run_pipeline.py` (report subcommand) | TC-RPT-02 |
| FR-48 | all `src/` modules | TC-OBS-01 |
| NFR-01 | `src/etl/*` | TC-NFR-01 |
| NFR-02 | `src/etl/*` | TC-NFR-02 |
| NFR-03 | `src/etl/run_pipeline.py` | TC-REC-02, TC-REC-05 |
| NFR-04 | `src/etl/loader.py` | TC-ETL-03, TC-ETL-04, TC-ETL-05 |
| NFR-05 | `src/etl/loader.py` | TC-ETL-06 |
| NFR-06 | repo config (`.gitignore`, `.env.example`) | TC-NFR-03 |
| NFR-07 | `src/etl/loader.py`, `src/app/dashboard.py` | TC-NFR-04 |
| NFR-08 | `src/etl/transformers.py`, `sql/01_schema.sql` | TC-TRN-06, TC-NFR-05 |
| NFR-09 | all `src/`, `pyproject.toml` | TC-NFR-06 |
| NFR-10 | all `src/` | TC-NFR-07 |
| NFR-11 | `docs/07_DEPLOYMENT_AND_RUNBOOK.md` | TC-NFR-08 (manual) |
| NFR-12 | `pyproject.toml`, `docker-compose.yml`, generator | TC-GEN-01, TC-NFR-09 |
| NFR-13 | `sql/01_schema.sql`, `docs/03_*` | TC-NFR-10 |
| NFR-14 | `sql/02_analytics_views.sql` | TC-NFR-11 |
| NFR-15 | `src/etl/run_pipeline.py` | TC-OBS-02 |
| NFR-16 | `docs/*` | TC-NFR-12 |
| NFR-17 | `src/etl/transformers.py` | TC-NFR-13 |
| NFR-18 | `docs/05_DASHBOARD_SPEC.md` | TC-BI-06 |

**Coverage rule:** a requirement is *verified* only when every listed test passes; the QA plan shall report any requirement without a passing test as an open gap.

---

## 7. Appendices

### Appendix A — Harmonized Threshold Defaults
The source brief used slightly different numbers for generation and detection. This SRS resolves them as follows so detection cannot miss by a boundary effect.

| Signal | Injection guarantee (generator) | Detection threshold (view) |
| :--- | :--- | :--- |
| Brute force | > 15 failures / 5 min (target 25+) | ≥ 15 `401`/`403` / 5-min window |
| Directory scan | > 30 distinct `404` paths / 1 h (target 45+) | ≥ 20 distinct `404` paths / 1 h |
| Volumetric spike | Z > 3.0 (target ≥ 4) | Z > 2.5 |
| Outage | `5xx` rate > 15% over 2 h (target 25%) | `5xx` rate ≥ 5% with ≥ 50 requests (endpoint flagged); incident severity High at ≥ 15% |
| Port scan | ≥ 10 distinct ports `DROP`ped | ≥ 10 distinct dst ports `DROP`ped in 10 min (config) |

Detection thresholds are deliberately *looser* than injection guarantees; the gap is the margin evaluated by the precision/recall analysis.

### Appendix B — Quarantine Reason Codes
`REGEX_NO_MATCH`, `BAD_TIMESTAMP`, `BAD_IP`, `BAD_STATUS`, `BAD_BYTES`, `BAD_METHOD`, `FIELD_TOO_LONG`, `ENCODING_ERROR`, `FW_BAD_ACTION`, `FW_BAD_PORT`, `FW_BAD_COLUMNS`.

### Appendix C — Status Mapping

| Status | `status_category` |
| :--- | :--- |
| 100–199 | `Other` |
| 200–299 | `2xx Success` |
| 300–399 | `3xx Redirect` |
| 400–499 | `4xx Client Error` |
| 500–599 | `5xx Server Error` |

### Appendix D — Open Decisions (to confirm before Phase 2)
1. **Validation library:** Pandera (DataFrame-level, fits chunked Pandas) vs. Pydantic (row-level, slower). *Recommendation: Pandera for chunk validation, regex for row-level parse.*
2. **PostgreSQL version:** pin 17 or 18 (19 is not a released major at this baseline).
3. **BI primary:** Power BI (Windows-only authoring) vs. Tableau; the spec covers both, but only one `.pbix`/`.twbx` will be delivered.
4. **Throughput target:** confirm NFR-01 interpretation (stage-level 50k lines/s, with 25k/s end-to-end fallback).
5. **CLI framework:** `argparse` (zero deps) vs. `typer`. *Recommendation: `argparse`.*
