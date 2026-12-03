# PROJECT_CREATION.md — Bootstrapping Guide

**Project:** Web Server / Firewall Log & Traffic Anomaly Analytics Platform
**Purpose:** Take you from an empty folder to a verified, version-controlled repository skeleton that is ready for Phases 2–5. Follow it top to bottom once.
**Time required:** about 20–30 minutes including Docker image pull.

---

## Table of Contents
1. Prerequisites and version checks
2. Folder purpose reference
3. Create the skeleton (Python script, Bash, PowerShell)
4. Verify the skeleton
5. Git initialisation and conventions
6. Python environment
7. Environment variables
8. Start PostgreSQL
9. Phase-by-phase build guide (with AI-assistant prompts)
10. Smoke-test sequence
11. Command cheat sheet
12. `.gitignore` contents
13. Troubleshooting
14. Working agreement and definition of done

---

## 1. Prerequisites and Version Checks

| Tool | Minimum | Check command | Notes |
| :-- | :-- | :-- | :-- |
| Python | 3.12 | `python --version` | Pandas 3.x requires a recent Python; use 3.12 or 3.13 |
| pip | 24+ | `python -m pip --version` | Upgraded inside the venv |
| Docker Engine + Compose v2 | 24+ | `docker compose version` | Docker Desktop on Windows/macOS is fine |
| Git | 2.40+ | `git --version` | |
| psql client (optional) | 16+ | `psql --version` | Or run SQL through `docker compose exec` |
| Power BI Desktop / Tableau | latest | n/a | Phase 5 only; Power BI is Windows-only |
| Disk space | 5 GB free | n/a | Postgres image, data volume, generated logs |
| RAM | 8 GB | n/a | ETL is capped at 512 MB; Docker needs ~1 GB |

Run all checks now. Fix anything missing before continuing.

```bash
python --version && docker compose version && git --version
```

---

## 2. Folder Purpose Reference

| Path | Purpose | Tracked in Git? |
| :-- | :-- | :-- |
| `config/` | Detection thresholds and scoring weights (`thresholds.yaml`) | Yes |
| `data/raw/` | Input `.log` / `.csv` files and generated logs | No (`.gitkeep` only) |
| `data/processed/` | Exported Parquet/CSV star-schema tables | No |
| `data/quarantine/` | Malformed lines with reason codes (JSONL) | No |
| `docs/` | The seven specification documents | Yes |
| `sql/` | Schema, analytical views, validation queries | Yes |
| `src/generator/` | Deterministic synthetic log generator | Yes |
| `src/etl/` | Parsers, transformers, loader, CLI | Yes |
| `src/app/` | Streamlit + Plotly companion dashboard | Yes |
| `src/config.py` | Loads `.env` and `thresholds.yaml` into typed objects | Yes |
| `tests/` | Unit, integration, SQL-accuracy and reconciliation tests | Yes |
| `dashboard/assets/` | Power BI/Tableau screenshots and exported specs | Yes |
| `docker-compose.yml` | PostgreSQL (+ optional pgAdmin) | Yes |
| `.env` | Real credentials (local only) | **Never** |
| `.env.example` | Template with dummy values | Yes |

---

## 3. Create the Skeleton

Pick **one** method. The Python script works identically on every OS and is the recommended option.

### 3.1 Recommended: cross-platform Python script

Save as `bootstrap.py` in an empty parent directory, then run `python bootstrap.py`.

```python
#!/usr/bin/env python3
"""Create the web-log-anomaly-analytics repository skeleton."""
from pathlib import Path

ROOT = Path("web-log-anomaly-analytics")

DIRS = [
    "config", "data/raw", "data/processed", "data/quarantine",
    "docs", "sql", "src/generator", "src/etl", "src/app",
    "tests", "dashboard/assets",
]

FILES = [
    "config/thresholds.yaml",
    "docs/01_SRS.md", "docs/02_ARCHITECTURE.md",
    "docs/03_DATA_DICTIONARY_AND_SCHEMA.md", "docs/04_ANOMALY_DETECTION_SPEC.md",
    "docs/05_DASHBOARD_SPEC.md", "docs/06_TEST_AND_QA_PLAN.md",
    "docs/07_DEPLOYMENT_AND_RUNBOOK.md",
    "sql/01_schema.sql", "sql/02_analytics_views.sql", "sql/03_validation_queries.sql",
    "src/__init__.py", "src/config.py",
    "src/generator/__init__.py", "src/generator/generate_logs.py",
    "src/etl/__init__.py", "src/etl/parsers.py", "src/etl/transformers.py",
    "src/etl/loader.py", "src/etl/run_pipeline.py",
    "src/app/__init__.py", "src/app/dashboard.py",
    "tests/__init__.py", "tests/conftest.py", "tests/test_parsers.py",
    "tests/test_transformers.py", "tests/test_sql_anomalies.py",
    "tests/test_reconciliation.py",
    "docker-compose.yml", ".env.example", ".gitignore", "pyproject.toml",
    "PROJECT.md", "PROJECT_CREATION.md", "README.md",
    "data/raw/.gitkeep", "data/processed/.gitkeep",
    "data/quarantine/.gitkeep", "dashboard/assets/.gitkeep",
]

def main() -> None:
    for d in DIRS:
        (ROOT / d).mkdir(parents=True, exist_ok=True)
    created = 0
    for f in FILES:
        p = ROOT / f
        if not p.exists():
            p.touch()
            created += 1
    print(f"Skeleton ready at ./{ROOT}  ({len(DIRS)} dirs, {created} new files)")

if __name__ == "__main__":
    main()
```

### 3.2 Alternative: Bash (Linux / macOS / WSL / Git Bash)

```bash
mkdir -p web-log-anomaly-analytics && cd web-log-anomaly-analytics
mkdir -p config data/{raw,processed,quarantine} docs sql \
         src/{generator,etl,app} tests dashboard/assets

touch config/thresholds.yaml \
      docs/0{1_SRS,2_ARCHITECTURE,3_DATA_DICTIONARY_AND_SCHEMA,4_ANOMALY_DETECTION_SPEC,5_DASHBOARD_SPEC,6_TEST_AND_QA_PLAN,7_DEPLOYMENT_AND_RUNBOOK}.md \
      sql/0{1_schema,2_analytics_views,3_validation_queries}.sql \
      src/__init__.py src/config.py \
      src/generator/{__init__,generate_logs}.py \
      src/etl/{__init__,parsers,transformers,loader,run_pipeline}.py \
      src/app/{__init__,dashboard}.py \
      tests/{__init__,conftest,test_parsers,test_transformers,test_sql_anomalies,test_reconciliation}.py \
      docker-compose.yml .env.example .gitignore pyproject.toml \
      PROJECT.md PROJECT_CREATION.md README.md \
      data/{raw,processed,quarantine}/.gitkeep dashboard/assets/.gitkeep
```

### 3.3 Alternative: Windows PowerShell

```powershell
$root = "web-log-anomaly-analytics"
$dirs = "config","data/raw","data/processed","data/quarantine","docs","sql",
        "src/generator","src/etl","src/app","tests","dashboard/assets"
$dirs | ForEach-Object { New-Item -ItemType Directory -Force -Path "$root/$_" | Out-Null }

$files = @(
 "config/thresholds.yaml",
 "docs/01_SRS.md","docs/02_ARCHITECTURE.md","docs/03_DATA_DICTIONARY_AND_SCHEMA.md",
 "docs/04_ANOMALY_DETECTION_SPEC.md","docs/05_DASHBOARD_SPEC.md",
 "docs/06_TEST_AND_QA_PLAN.md","docs/07_DEPLOYMENT_AND_RUNBOOK.md",
 "sql/01_schema.sql","sql/02_analytics_views.sql","sql/03_validation_queries.sql",
 "src/__init__.py","src/config.py","src/generator/__init__.py","src/generator/generate_logs.py",
 "src/etl/__init__.py","src/etl/parsers.py","src/etl/transformers.py","src/etl/loader.py",
 "src/etl/run_pipeline.py","src/app/__init__.py","src/app/dashboard.py",
 "tests/__init__.py","tests/conftest.py","tests/test_parsers.py","tests/test_transformers.py",
 "tests/test_sql_anomalies.py","tests/test_reconciliation.py",
 "docker-compose.yml",".env.example",".gitignore","pyproject.toml",
 "PROJECT.md","PROJECT_CREATION.md","README.md",
 "data/raw/.gitkeep","data/processed/.gitkeep","data/quarantine/.gitkeep","dashboard/assets/.gitkeep"
)
$files | ForEach-Object { New-Item -ItemType File -Force -Path "$root/$_" | Out-Null }
cd $root
```

---

## 4. Verify the Skeleton

```bash
cd web-log-anomaly-analytics
find . -type f -not -path "./.git/*" | sort | wc -l     # expect 43 files
ls docs sql config src/etl tests
```

Windows: `Get-ChildItem -Recurse -File | Measure-Object`.

**Checklist**

- [ ] 11 directories exist (including nested `src/*` and `data/*`)
- [ ] 7 files in `docs/`, 3 in `sql/`, 4 in `src/etl/` plus `__init__.py`
- [ ] `PROJECT.md`, `PROJECT_CREATION.md`, `README.md` at repo root
- [ ] `.gitkeep` files present in all `data/*` folders and `dashboard/assets/`

Now copy the Phase 1 documents delivered earlier (`PROJECT.md`, `docs/01_SRS.md`) over the empty placeholders.

---

## 5. Git Initialisation and Conventions

```bash
git init -b main
git config core.autocrlf input        # Windows users: keeps LF endings
git add .
git commit -m "chore: scaffold repository structure"
```

### 5.1 Branching
- `main` is always runnable and documented.
- One branch per phase: `phase-1-docs`, `phase-2-infra`, `phase-3-etl`, `phase-4-sql-qa`, `phase-5-viz`.
- Merge with a squash commit after the phase's verification steps pass.

### 5.2 Commit message format (Conventional Commits)

| Prefix | Use for |
| :-- | :-- |
| `docs:` | Anything inside `docs/`, README, PROJECT files |
| `feat:` | New functionality (generator, parser, view) |
| `fix:` | Bug fixes |
| `test:` | Tests only |
| `chore:` | Config, tooling, scaffolding |
| `perf:` | Throughput/memory improvements |
| `refactor:` | Behaviour-preserving restructuring |

Example: `feat(etl): add SHA-256 idempotency check to loader`.

### 5.3 Tagging
Tag the end of each phase: `git tag v0.1-phase1`, `v0.2-phase2`, … `v1.0` after Phase 5.

---

## 6. Python Environment

```bash
python -m venv .venv
source .venv/bin/activate            # Windows PowerShell: .venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
```

Dependencies are declared in `pyproject.toml` (Phase 2) and installed with:

```bash
pip install -e ".[dev]"
```

| Group | Packages | Purpose |
| :-- | :-- | :-- |
| Core | `pandas>=3.0`, `numpy`, `scipy`, `pyarrow` | ETL, statistics, Parquet |
| Validation | `pandera` (or `pydantic>=2`) | Schema contracts |
| Database | `sqlalchemy>=2.0`, `psycopg[binary]>=3.2` | Connectivity and `COPY` |
| Config | `python-dotenv`, `pyyaml` | `.env` and thresholds |
| Generator | `faker` | Realistic user agents, paths, IPs |
| CLI | `typer` | Argument parsing |
| App | `streamlit`, `plotly` | Companion dashboard |
| Dev | `pytest`, `pytest-cov`, `ruff` | Quality gates |

---

## 7. Environment Variables

Created in Phase 2 as `.env.example`; copy and edit locally.

```bash
cp .env.example .env
```

| Variable | Example | Meaning |
| :-- | :-- | :-- |
| `POSTGRES_HOST` | `localhost` | DB host |
| `POSTGRES_PORT` | `5432` | Host port mapped by Compose |
| `POSTGRES_DB` | `weblogs` | Database name |
| `POSTGRES_USER` | `analyst` | App user |
| `POSTGRES_PASSWORD` | *(choose a strong value)* | Never commit |
| `CHUNK_SIZE` | `50000` | Lines per ETL chunk |
| `MAX_QUARANTINE_RATE` | `0.05` | Abort if malformed ratio exceeds this |
| `ANONYMIZE_IP_SALT` | *(random string)* | Salt for `--anonymize-ip` |
| `LOG_LEVEL` | `INFO` | Structured log verbosity |

---

## 8. Start PostgreSQL (after Phase 2 files exist)

```bash
docker compose up -d postgres
docker compose ps                      # STATUS should show "healthy"
docker compose logs --tail=20 postgres
```

Apply the schema:

```bash
docker compose exec -T postgres psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" < sql/01_schema.sql
```

Quick connection test:

```bash
docker compose exec postgres psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -c "\dt"
```

---

## 9. Phase-by-Phase Build Guide

| Phase | Deliverables | Verification gate |
| :-- | :-- | :-- |
| 1 | `PROJECT.md`, `docs/01`–`07` | IDs unique; Mermaid renders; RTM complete |
| 2 | `docker-compose.yml`, `.env.example`, `.gitignore`, `pyproject.toml`, `config/thresholds.yaml`, `sql/01_schema.sql` | Container healthy; schema applies twice without error; `pip install -e ".[dev]"` succeeds |
| 3 | `generate_logs.py`, `parsers.py`, `transformers.py`, `loader.py`, `run_pipeline.py` | Generate → load → reload = 0 new rows; reconciliation logged; memory ≤ 512 MB |
| 4 | `sql/02_analytics_views.sql`, `sql/03_validation_queries.sql`, `tests/*` | 5/5 incidents detected; precision ≥ 0.90; all validation queries return 0 violations |
| 5 | `dashboard.py`, BI guide, final `README.md` | Streamlit launches; DAX measures reproduce SQL KPIs |

### 9.1 Reusable prompts for your AI coding assistant

Use these at the start of each phase so the assistant stays inside the spec.

**Phase 2**
> Read `PROJECT.md` and `docs/01_SRS.md`. Generate `docker-compose.yml` (PostgreSQL 17 with healthcheck, named volume, optional pgAdmin profile), `.env.example`, `.gitignore`, `pyproject.toml` (Python ≥3.12, ruff and pytest config, dependency groups), `config/thresholds.yaml`, and `sql/01_schema.sql` with all tables, constraints and B-tree/composite/BRIN indexes. No TODOs. Explain how to verify each file.

**Phase 3**
> Implement the generator and ETL per FR-01 to FR-19. Use Pandas 3.x Copy-on-Write–safe code, compiled named-group regex, a quarantine JSONL writer, SHA-256 batch idempotency, psycopg 3 `COPY`, and the two reconciliation assertions. Fully typed, `ruff` clean.

**Phase 4**
> Write the seven views in `sql/02_analytics_views.sql` with thresholds matching `config/thresholds.yaml`, validation queries in `sql/03_validation_queries.sql`, and pytest tests that compute precision/recall against `ground_truth_incidents.json`.

**Phase 5**
> Build `src/app/dashboard.py` (Streamlit + Plotly) and the Power BI/Tableau build guide with tested DAX that matches the SQL view outputs, then finalise `README.md` with findings template and quick start.

---

## 10. Smoke-Test Sequence (available after Phase 3)

```bash
# 1. Generate deterministic data
python -m src.generator.generate_logs --seed 42 --days 10 --lines 300000 --out data/raw

# 2. Load web logs and firewall logs
python -m src.etl.run_pipeline --input data/raw/access.log --type web
python -m src.etl.run_pipeline --input data/raw/firewall.csv --type firewall

# 3. Idempotency: must report "already loaded" and add 0 rows
python -m src.etl.run_pipeline --input data/raw/access.log --type web

# 4. Reconciliation SQL
docker compose exec -T postgres psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" < sql/03_validation_queries.sql

# 5. Quality gates
ruff check . && pytest -q --cov=src

# 6. Dashboard
streamlit run src/app/dashboard.py
```

**Expected outcome:** exit code 0 on every command, `lines_read = parsed_ok + malformed_quarantined`, zero rows added on the second load, 5 of 5 incidents reported.

---

## 11. Command Cheat Sheet

| Task | Command |
| :-- | :-- |
| Activate venv | `source .venv/bin/activate` |
| Start DB | `docker compose up -d postgres` |
| Stop DB (keep data) | `docker compose stop` |
| Wipe DB completely | `docker compose down -v` |
| Open SQL shell | `docker compose exec postgres psql -U $POSTGRES_USER -d $POSTGRES_DB` |
| Force reload a file | `python -m src.etl.run_pipeline --input FILE --type web --force` |
| Anonymise IPs | add `--anonymize-ip` |
| Lint / format | `ruff check .` / `ruff format .` |
| Tests with coverage | `pytest --cov=src --cov-report=term-missing` |
| Single test | `pytest tests/test_parsers.py -k timezone -q` |
| Refresh materialized views | `REFRESH MATERIALIZED VIEW CONCURRENTLY <name>;` |

---

## 12. `.gitignore` Contents

```gitignore
# Python
.venv/
__pycache__/
*.pyc
.pytest_cache/
.ruff_cache/
.coverage
htmlcov/
*.egg-info/

# Secrets
.env

# Data (keep folders, ignore contents)
data/raw/*
data/processed/*
data/quarantine/*
!data/raw/.gitkeep
!data/processed/.gitkeep
!data/quarantine/.gitkeep

# BI temp files
*.pbix.bak
*.tmp
~$*

# OS / editor
.DS_Store
Thumbs.db
.vscode/
.idea/
```

---

## 13. Troubleshooting

| Symptom | Likely cause | Fix |
| :-- | :-- | :-- |
| `python --version` shows 3.10/3.11 | Old interpreter on PATH | Install 3.12+, recreate the venv with `python3.12 -m venv .venv` |
| `docker compose` not found | Compose v1 installed | Upgrade Docker or use `docker-compose` temporarily |
| Port 5432 already in use | Local Postgres running | Change `POSTGRES_PORT` in `.env` (e.g. 5433) |
| Container never becomes healthy | Bad env values or old volume | `docker compose down -v` then start again |
| `psycopg` build errors | Missing binary wheel | Use `psycopg[binary]`; upgrade pip |
| `permission denied` on `.venv/bin/activate` | Windows policy | `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned` |
| CRLF warnings in Git | Windows line endings | `git config core.autocrlf input` |
| Power BI cannot reach Postgres | Missing Npgsql/driver or port | Install the Npgsql provider, use `localhost,5433` as configured |

---

## 14. Working Agreement and Definition of Done

1. Finish and verify one phase before starting the next.
2. No `TODO` stubs, placeholders or hand-waving in committed deliverables.
3. Credentials only in `.env`; SQL always parameterised.
4. Every ETL run asserts both reconciliation equations.
5. Pandas 3.x rules: no chained assignment, explicit dtypes, `h`/`min` offset aliases.
6. A phase is **done** when its verification gate passes, the work is committed and tagged, and a short summary is written in `PROJECT.md` section 7.
