# PROJECT.md — Master Engineering Blueprint

**Project:** Web Server / Firewall Log & Traffic Anomaly Analytics Platform
**Version:** 1.1 (Phase 1, refined)
**Owner:** Anshul
**Positioning:** Portfolio project bridging a cybersecurity background and an enterprise Data Analyst / Data Engineer role.
**Companion documents:** `PROJECT_CREATION.md` (setup), `docs/01_SRS.md` … `docs/07_DEPLOYMENT_AND_RUNBOOK.md`, `README.md`

---

## Table of Contents
1. Vision and problem statement
2. Business questions and how each is answered
3. Personas and user journeys
4. Scope (in / out) and boundaries
5. Tech stack and rationale
6. Design principles
7. Data volumes and sizing
8. Synthetic incident catalogue
9. KPI and metric definitions
10. Repository structure
11. Engineering standards and conventions
12. Success criteria
13. Phased implementation checklist with verification gates
14. Estimated effort and timeline
15. Risks and mitigations
16. Portfolio narrative (resume bullets, interview talking points)
17. Key findings template
18. Future work
19. Glossary

---

## 1. Vision and Problem Statement

Web servers (Apache/Nginx) and network firewalls emit millions of unstructured text lines per day. SOC teams, SREs and operations managers struggle to turn that stream into timely decisions. The consequences are concrete: brute-force attacks go unnoticed, silent directory scanners map the application, `5xx` regressions persist after deployments, and bandwidth is spent on bot traffic.

This project builds a governed analytical warehouse on PostgreSQL that converts raw logs into ranked, explainable, actionable findings. It is intentionally **rule- and statistics-based** (Z-scores, rolling windows, cardinality scans, composite scoring) so every flag can be explained to an analyst or auditor, and so accuracy can be measured against labelled ground truth.

**What the project demonstrates to an employer**

| Competency | Evidence in the project |
| :-- | :-- |
| Data engineering | Chunked ETL, idempotent loads, audit table, dead-letter quarantine, `COPY` ingestion |
| SQL depth | Window functions with `RANGE` interval frames, CTEs, materialized views, indexing strategy |
| Statistics | Z-score baselines, IQR/percentile outliers, precision/recall evaluation |
| Data quality | Row-count conservation law, validation queries, schema contracts |
| Security domain | Brute force, scanning, DDoS, port-scan correlation, mitigation tiers |
| BI and storytelling | Three-page dashboard, DAX measures, executive narrative |
| Software craft | Typed Python, pytest, ruff, Docker, ADRs, traceable requirements |

---

## 2. Business Questions and How Each Is Answered

| # | Executive question | Primary analytical object | Detection / metric method | Consumer |
| :-- | :-- | :-- | :-- | :-- |
| Q1 | What are normal traffic baselines, peaks and bandwidth trends? | `vw_hourly_traffic_anomalies`, `vw_traffic_heatmap_matrix` | Hourly counts, rolling mean/σ, day×hour matrix | Ops Manager, SRE |
| Q2 | Which endpoints and time windows have the most `4xx`/`5xx`? | `vw_endpoint_reliability_health` | Error % per endpoint, rank by rate and bandwidth impact | SRE |
| Q3 | Which IPs show brute force, scanning, floods or firewall-blocked patterns? | `vw_brute_force_suspects`, `vw_directory_scanners`, `vw_hourly_traffic_anomalies` | 5-min sliding window, distinct-404 cardinality, Z-score, firewall DROP counts | SOC |
| Q4 | What must be blocked, rate-limited or investigated first? | `vw_ip_threat_scorecard` | Composite 0–100 score → `recommended_action` | SOC, Ops Manager |

---

## 3. Personas and User Journeys

| Persona | Goal | Journey through the platform | Success looks like |
| :-- | :-- | :-- | :-- |
| **SOC / Security Analyst** | Triage malicious IPs quickly | Executive page → click a high-risk IP → Threat Investigation page → timeline of requests, targeted endpoints, user-agent, firewall DROPs → copy IP/CIDR into a block list | Triage time per IP under 2 minutes; every flag has visible evidence |
| **SRE / DevOps Engineer** | Detect regressions after a release | Executive anomaly marker → Endpoint Reliability page → endpoint ranked by 5xx % → hour-by-hour error timeline → correlate with deploy time | Failing endpoint identified in under 1 minute |
| **IT / Engineering Ops Manager** | Weekly health and priorities | KPI strip → incident table with severity and recommended mitigation → export weekly summary | Can state top 3 actions without opening SQL |

---

## 4. Scope

### 4.1 In scope
- Apache/Nginx Combined Log Format ingestion and firewall CSV ingestion.
- Seeded synthetic generator (200k–500k lines, 7–14 days) with five labelled incidents and benign noise; ETL fully compatible with real Kaggle/Apache logs.
- Chunked Pandas 3.x ETL with validation, quarantine, audit batches, SHA-256 idempotency, optional IP anonymisation.
- PostgreSQL warehouse (Docker Compose), `COPY` bulk loading, indexes, views and materialized views.
- Statistical detection in SQL with YAML-configurable thresholds.
- Power BI/Tableau specification (DAX, calculated fields), Streamlit + Plotly companion app, Parquet/CSV star-schema export.
- `pytest` + `ruff` gates including detection accuracy against ground truth.

### 4.2 Out of scope (and why)

| Excluded | Reason |
| :-- | :-- |
| Real-time streaming (Kafka/Flink) | Batch demonstrates the analytics; streaming adds infrastructure without analytical value here |
| Automated blocking / WAF integration | Platform recommends; humans decide. Avoids safety risk |
| Machine-learning detectors | Explainability and measurable thresholds are the point; listed in future work |
| Multi-tenant auth / RBAC | Not needed for a local portfolio deployment |
| GeoIP and threat-intel feeds | Requires licensed data; listed in future work |
| PySpark / distributed compute | Unjustified below ~100M rows; documented in an ADR |
| Hosted production deployment | Local reproducibility is the deliverable |

### 4.3 Boundary assumptions
- Logs are UTF-8, one event per line; web logs follow Combined Log Format.
- Firewall logs are CSV with a fixed header; timestamps are ISO-8601 UTC.
- A single node with 8 GB RAM and 4 cores is the reference machine.

---

## 5. Tech Stack and Rationale

| Layer | Choice | Why chosen | Alternative considered |
| :-- | :-- | :-- | :-- |
| Language | Python 3.12+ | Strict typing, mature data libraries | Go (weaker analytics ecosystem) |
| ETL | Pandas 3.x, NumPy, SciPy | Copy-on-Write semantics remove a class of bugs; chunked reads fit laptop scale | PySpark (overkill), Polars (less recognised by employers) |
| Parsing | Compiled `re` with named groups | Fast, explicit, testable | Grok patterns (extra dependency) |
| Validation | Pandera (or Pydantic) | Declarative schema contracts per chunk | Hand-written checks |
| Synthetic data | `faker`, seeded `numpy.random` | Reproducible with known labels | Static sample files (no ground truth) |
| Warehouse | PostgreSQL 17+ | `RANGE INTERVAL` windows, BRIN, materialized views, ubiquitous in industry | SQLite/DuckDB (weaker window/interval support or less standard) |
| Connectivity | SQLAlchemy 2.x + psycopg 3 | Native `COPY`, typed API | psycopg2 (older) |
| BI | Power BI / Tableau | Employer-standard | Metabase/Superset |
| Companion app | Streamlit + Plotly | One-command reviewer experience | Dash (more boilerplate) |
| Quality | pytest, ruff | Fast, single-tool linting/formatting | flake8 + black |
| Config | python-dotenv + YAML | Secrets separated from thresholds | Hardcoded constants |

---

## 6. Design Principles

1. **Reconciliation first.** Every line is accounted for: `lines_read = parsed_ok + malformed_quarantined` and `parsed_ok = rows_loaded + duplicates_skipped`.
2. **Never silently drop.** Malformed lines are quarantined with reason codes.
3. **Idempotent by default.** File SHA-256 plus row hash; `--force` is explicit.
4. **Logic lives in SQL views.** BI stays thin so detection is testable without a dashboard.
5. **Measure the detector.** Thresholds are configuration; accuracy is computed against ground truth.
6. **Explainable outputs.** Every flag carries the evidence that triggered it (counts, window, endpoints).
7. **Privacy aware.** Optional salted IP hashing; secrets only in `.env`.
8. **Reproducible.** Same seed, same data, same results.
9. **Fail loudly, roll back cleanly.** A batch either fully loads or leaves no rows.

---

## 7. Data Volumes and Sizing (reference estimates)

| Item | Estimate |
| :-- | :-- |
| Web log lines | 200k–500k (default 300k) over 10 days |
| Firewall events | ~15–25% of web volume (≈ 50k–100k) |
| Average raw web line | ~190 bytes → ~57 MB for 300k lines |
| `server_logs` table | ~100–150 MB with indexes |
| Distinct IPs | ~2,000–6,000 (benign) plus incident actors |
| Hourly buckets | ~240 (10 days × 24 h) |
| ETL chunk | 50,000 lines ≈ 10 MB raw, ≈ 60–120 MB in Pandas |
| Scale-out path | Monthly range partitioning of `server_logs` by `event_time` beyond ~50M rows |

---

## 8. Synthetic Incident Catalogue (ground truth)

Written to `ground_truth_incidents.json`. Each incident is detectable by a named view.

| ID | Type | Actor / target | Signature | Window | Expected detector | Expected action |
| :-- | :-- | :-- | :-- | :-- | :-- | :-- |
| INC-1 | Brute-force credential stuffing | 1–3 IPs → `/api/login` | > 15 `401/403` in 5 min | Day 3, ~10 min | `vw_brute_force_suspects` | Apply Rate Limit / Block |
| INC-2 | Directory & vulnerability scan | 1 IP → `/wp-admin`, `/.env`, `/phpmyadmin`, `/admin.bak`, … | > 30 distinct `404` paths in 1 h, scanner UA | Day 5, ~40 min | `vw_directory_scanners` | Block IP Immediately |
| INC-3 | Volumetric / DDoS spike | Many IPs or a botnet cluster | Hourly requests with Z > 3.0 | Day 7, ~15 min | `vw_hourly_traffic_anomalies` | Apply Rate Limit (CIDR) |
| INC-4 | Post-deploy outage | `/api/v1/checkout` | > 15% `500/502/503` over 2 h | Day 8, 2 h | `vw_endpoint_reliability_health` | Engineering investigation |
| INC-5 | Firewall port scan + web probe | 1 IP | ≥ 10 distinct `dst_port` `DROP`s, then web probing | Day 9, ~30 min | `vw_ip_threat_scorecard` (firewall + web) | Block IP Immediately |

Benign noise included to avoid trivial detection: heavy but legitimate users, good bots (search crawlers), health-check monitors, small natural `404`/`5xx` baseline, and 0.1%–1% malformed lines.

Z-score note: INC-3 is generated to exceed Z = 3.0 so it clears the view's flag threshold of 2.5 with margin.

---

## 9. KPI and Metric Definitions

| KPI | Definition | Source |
| :-- | :-- | :-- |
| Total Requests | `COUNT(*)` of `server_logs` | `vw_kpi_executive_summary` |
| Unique IPs | `COUNT(DISTINCT src_ip)` | same |
| Overall Error Rate % | `100 × (4xx + 5xx) / total` | same |
| 4xx Rate % / 5xx Rate % | status-class counts ÷ total | same |
| Total Bandwidth (GB) | `SUM(bytes) / 1024³` | same |
| Flagged High-Risk IPs | IPs with `recommended_action IN ('Block IP Immediately','Apply Rate Limit')` | `vw_ip_threat_scorecard` |
| Firewall Drop Rate % | `100 × DROP events / total firewall events` | `firewall_logs` |
| Hourly Z-score | `(hourly_requests − rolling_mean) / rolling_std` | `vw_hourly_traffic_anomalies` |
| Endpoint 5xx % | `100 × 5xx / requests` per `endpoint_path` | `vw_endpoint_reliability_health` |
| Threat Score | Weighted composite, 0–100 | `vw_ip_threat_scorecard` |

Full formulas and weights are in `docs/04_ANOMALY_DETECTION_SPEC.md`; thresholds live in `config/thresholds.yaml`.

---

## 10. Repository Structure

```text
web-log-anomaly-analytics/
├── config/
│   └── thresholds.yaml               # detection thresholds and score weights
├── data/
│   ├── raw/                          # input logs (gitignored)
│   ├── processed/                    # Parquet/CSV star schema (gitignored)
│   └── quarantine/                   # malformed lines + reason codes (gitignored)
├── docs/
│   ├── 01_SRS.md
│   ├── 02_ARCHITECTURE.md
│   ├── 03_DATA_DICTIONARY_AND_SCHEMA.md
│   ├── 04_ANOMALY_DETECTION_SPEC.md
│   ├── 05_DASHBOARD_SPEC.md
│   ├── 06_TEST_AND_QA_PLAN.md
│   └── 07_DEPLOYMENT_AND_RUNBOOK.md
├── sql/
│   ├── 01_schema.sql
│   ├── 02_analytics_views.sql
│   └── 03_validation_queries.sql
├── src/
│   ├── __init__.py
│   ├── config.py
│   ├── generator/generate_logs.py
│   ├── etl/{parsers,transformers,loader,run_pipeline}.py
│   └── app/dashboard.py
├── tests/{conftest,test_parsers,test_transformers,test_sql_anomalies,test_reconciliation}.py
├── dashboard/assets/
├── docker-compose.yml  .env.example  .gitignore  pyproject.toml
└── PROJECT.md  PROJECT_CREATION.md  README.md
```

### Module responsibilities

| Module | Responsibility | Key public interface |
| :-- | :-- | :-- |
| `config.py` | Load `.env` + `thresholds.yaml` into frozen dataclasses | `load_settings() -> Settings` |
| `generate_logs.py` | Deterministic web/firewall generation and manifest | `main(seed, days, lines, out)` |
| `parsers.py` | Regex parsing, UA classification, error reason codes | `parse_line() -> ParsedLine \| ParseError` |
| `transformers.py` | Pandas 3.x cleaning, derived columns, anonymisation | `transform_chunk(df) -> df` |
| `loader.py` | Batch audit, checksum idempotency, `COPY`, dimension refresh | `load_batch(...) -> BatchResult` |
| `run_pipeline.py` | CLI, chunk loop, reconciliation, exit codes | `app()` (Typer) |
| `dashboard.py` | Streamlit KPIs, anomaly timeline, IP drill-down | `streamlit run` |

---

## 11. Engineering Standards and Conventions

| Area | Standard |
| :-- | :-- |
| Typing | Full annotations; `from __future__ import annotations`; no untyped public functions |
| Style | `ruff check` and `ruff format`; line length 100 |
| Logging | Standard `logging`, structured fields: `run_id`, `chunk`, `elapsed_ms` |
| Pandas 3.x | No chained assignment; use `.loc`, `.assign()`; explicit dtypes (`string`/`category`, `datetime64[ns, UTC]`); offset aliases `h`, `min` (not `H`, `T`) |
| SQL | Lowercase snake_case identifiers; `vw_` prefix for views; parameterised queries only; every view commented with purpose and thresholds |
| Naming | Tables singular-plural consistent with spec (`server_logs`, `firewall_logs`); dimensions prefixed `dim_` |
| Errors | Custom exception hierarchy; CLI maps to documented exit codes |
| Secrets | `.env` only; `.env.example` contains dummy values |
| Tests | Arrange-Act-Assert; fixtures in `conftest.py`; deterministic seeds |
| Docs | Every document has a version, status and traceable IDs |

---

## 12. Success Criteria

| ID | Criterion | Target | Verified by |
| :-- | :-- | :-- | :-- |
| SC-1 | ETL throughput | ≥ 50,000 lines/sec parse+transform | T-PERF-01 |
| SC-2 | Peak memory | ≤ 512 MB at 50k-line chunks | T-PERF-03 |
| SC-3 | Row accounting | 100% reconciliation every run | T-REC-01 |
| SC-4 | Idempotency | Re-run of unchanged file adds 0 rows | T-ETL-03 |
| SC-5 | Detection recall | 5 / 5 incidents detected | T-ACC-01 |
| SC-6 | Detection precision | ≥ 0.90 at default thresholds | T-ACC-01 |
| SC-7 | Reproducibility | Same seed ⇒ byte-identical outputs | T-GEN-02 |
| SC-8 | Quality gates | `pytest` green, `ruff` clean, coverage ≥ 85% on ETL | T-QA-01/02 |
| SC-9 | Reviewer experience | Clone → dashboard in ≤ 10 minutes | T-OPS-01 |
| SC-10 | Query latency | Executive views < 2 s on 500k rows | T-PERF-04 |

---

## 13. Phased Implementation Checklist with Verification Gates

### Phase 1 — Planning and Documentation
- [x] `PROJECT.md`
- [x] `docs/01_SRS.md`
- [ ] `docs/02_ARCHITECTURE.md` — Mermaid data flow + ETL state machine, ≥ 5 ADRs, error handling and recovery
- [ ] `docs/03_DATA_DICTIONARY_AND_SCHEMA.md` — ERD, column dictionary, index rationale, partitioning notes
- [ ] `docs/04_ANOMALY_DETECTION_SPEC.md` — formulas, thresholds, precision/recall method
- [ ] `docs/05_DASHBOARD_SPEC.md` — wireframes, DAX, Tableau, accessibility, narration script
- [ ] `docs/06_TEST_AND_QA_PLAN.md` — pyramid, test case table mapped to IDs
- [ ] `docs/07_DEPLOYMENT_AND_RUNBOOK.md` — setup, operations, troubleshooting
- **Gate:** all requirement IDs unique; every Mermaid block renders; RTM covers 100% of FR/NFR.

### Phase 2 — Infrastructure and Database Layer
- [ ] `docker-compose.yml` (PostgreSQL 17+, healthcheck, named volume, optional pgAdmin profile)
- [ ] `.env.example`, `.gitignore`, `pyproject.toml`, `config/thresholds.yaml`
- [ ] `sql/01_schema.sql` (tables, constraints, B-tree/composite/BRIN indexes)
- **Gate:** `docker compose up -d` healthy; schema applies twice without error; `pip install -e ".[dev]"` succeeds.

### Phase 3 — Generator and ETL
- [ ] `generate_logs.py` + `ground_truth_incidents.json`
- [ ] `parsers.py`, `transformers.py`, `loader.py`, `run_pipeline.py`
- **Gate:** generate → load → reload adds 0 rows; reconciliation passes; memory ≤ 512 MB.

### Phase 4 — Analytical SQL and QA
- [ ] `sql/02_analytics_views.sql` (7 views)
- [ ] `sql/03_validation_queries.sql`
- [ ] pytest suite incl. precision/recall and reconciliation
- **Gate:** 5/5 incidents detected; precision ≥ 0.90; validation queries return zero violations.

### Phase 5 — Visualisation and Packaging
- [ ] `src/app/dashboard.py`
- [ ] Power BI/Tableau guide with tested DAX
- [ ] Final `README.md`
- **Gate:** Streamlit launches in one command; DAX KPIs match SQL KPIs.

---

## 14. Estimated Effort and Timeline

| Phase | Effort (focused hours) | Calendar suggestion |
| :-- | :-- | :-- |
| 1 Documentation | 6–8 | Day 1–2 |
| 2 Infrastructure/DB | 3–4 | Day 2 |
| 3 Generator + ETL | 10–14 | Day 3–5 |
| 4 SQL + QA | 8–12 | Day 6–8 |
| 5 Visualisation + packaging | 8–10 | Day 9–11 |
| **Total** | **35–48** | **~2 weeks part-time** |

---

## 15. Risks and Mitigations

| Risk | Likelihood | Impact | Mitigation |
| :-- | :-- | :-- | :-- |
| Synthetic data too clean → inflated accuracy | Medium | High | Benign bursty users, good bots, noise, malformed lines; sanity-run on a public real log |
| Window-function cost at scale | Medium | Medium | Composite/BRIN indexes, materialized views, hourly pre-aggregation |
| Timezone/offset bugs | Medium | High | Parse offsets explicitly, store UTC `TIMESTAMPTZ`, tests for `±ZZZZ` and DST-free UTC |
| Real-log format drift | Medium | Medium | Quarantine with reason codes; add regex cases test-first |
| Pandas 3 behaviour changes | Low | Medium | CoW-safe patterns, dtype assertions, pinned version range |
| Threshold overfitting to synthetic data | Medium | Medium | Thresholds in config; documented false-positive/negative trade-offs |
| Partial loads on failure | Low | High | Transactional batch load; rollback on reconciliation failure |
| Scope creep (ML, streaming) | Medium | Medium | Out-of-scope list enforced; future-work section |
| Docker/Postgres port conflicts | High | Low | Configurable port; runbook troubleshooting |
| PII exposure through IPs | Low | Medium | `--anonymize-ip`; gitignored data directories |

---

## 16. Portfolio Narrative

### Resume bullets (edit numbers after you run it)
- Engineered an idempotent, chunked Python/Pandas 3.x ETL pipeline ingesting Apache/Nginx and firewall logs into PostgreSQL via `COPY` at 50k+ lines/sec with 100% row reconciliation and dead-letter quarantine.
- Designed a PostgreSQL analytical layer using window functions, rolling Z-scores and distinct-cardinality scans to detect brute force, directory scanning, DDoS-style spikes and post-deploy outages with recall 5/5 and precision ≥ 0.90 against injected ground truth.
- Built a composite IP threat scorecard (0–100) with explicit mitigation tiers and delivered Power BI and Streamlit dashboards for SOC, SRE and management audiences.
- Authored an ISO 29148 SRS, architecture decision records and traceable test plan for the full system.

### Interview talking points
1. **Why SQL views for detection?** Testable, reusable by every BI tool, no logic drift.
2. **How do you prove idempotency?** File checksum, row hash, test that second load adds 0 rows.
3. **How do you avoid hiding bad data?** Conservation equations and quarantine files.
4. **How would you scale to 100M rows?** Partition by month, BRIN indexes, pre-aggregated materialized views, COPY in parallel streams.
5. **What are the false-positive risks?** NAT/shared IPs, legitimate load tests; mitigated by threshold tuning and benign-actor noise in tests.

---

## 17. Key Findings Template (fill after Phase 5)

| Finding | Evidence | Business impact | Recommendation |
| :-- | :-- | :-- | :-- |
| Peak traffic window is `<days/hours>` | Heatmap | Capacity planning | Scale before `<window>` |
| `<IP>` performed `<n>` failed logins in `<m>` min | Brute-force view | Account takeover risk | Rate-limit `/api/login`; add lockout |
| `<IP>` probed `<n>` sensitive paths | Scanner view | Reconnaissance | WAF block; alert |
| `/api/v1/checkout` 5xx `<x>%` for 2 h | Reliability view | Revenue loss | Roll back / investigate release |
| `<n>` of `<N>` bandwidth GB came from bots | Client-type split | Cost | Cache/bot rules |

---

## 18. Future Work
GeoIP/ASN enrichment, threat-intel IOC matching, monthly partitioning, alert export (Slack/email), orchestration (Airflow/Prefect), dbt-style lineage, optional ML baseline (Isolation Forest) compared against rule-based detection.

---

## 19. Glossary

| Term | Meaning |
| :-- | :-- |
| CLF | Common/Combined Log Format |
| Quarantine | Dead-letter storage for lines failing validation |
| Z-score | Standard deviations from the rolling mean |
| IQR | Q3 − Q1, used for outlier fences |
| BRIN | Block Range Index, compact index for time-ordered data |
| CoW | Copy-on-Write in Pandas 3.x |
| Ground truth | Labelled injected incidents used to score detection |
| RTM | Requirements Traceability Matrix |
