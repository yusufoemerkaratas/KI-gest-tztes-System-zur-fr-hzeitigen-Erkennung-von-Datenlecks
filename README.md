# Darknet Leak Detection

AI-assisted leak monitoring system for collecting, analyzing, scoring, and reviewing darknet and data-leak findings.

The project combines collectors, deterministic analysis, optional LLM explanations, a FastAPI backend, PostgreSQL storage, and React dashboards. It is developed as a university software project and is intended for local/demo operation, not production deployment.

---

## What the System Does

- Collects leak signals from configured sources such as ransomware leak sites, paste sources, and forum-like targets.
- Extracts individual ransomware leak/victim cards when the site markup allows it, with page-dump fallback for non-standard pages.
- Normalizes and stores collected records in PostgreSQL.
- Detects credential patterns, leak terminology, companies, domains, evidence signals, and severity indicators.
- Scores findings with deterministic risk logic.
- Generates alerts for qualifying suspicious/high-risk findings while suppressing recent duplicates.
- Exposes findings, alerts, sources, companies, stats, and dashboard data through a FastAPI API.
- Shows findings in a dashboard for analyst review.
- Supports optional on-demand LLM explanations for selected findings.
- Keeps deterministic fallback explanations available when LLM access is disabled, rate-limited, or unavailable.

---

## Architecture Overview

```text
Collectors
  -> raw/processed/failed storage
  -> parsing, card extraction, and deduplication
  -> deterministic analysis
  -> alert generation
  -> PostgreSQL
  -> FastAPI backend
  -> React dashboard
```

Main services in Docker Compose:

| Service | Container | Host Port | Purpose |
|---|---:|---:|---|
| Frontend | `datenleck_frontend` | `62000` | React/Vite dashboard (`frontend-v2`) |
| Backend | `datenleck_backend` | `62001` | FastAPI API |
| PostgreSQL | `datenleck_postgres` | `5433` | Application database |
| Tor | `datenleck_tor` | `9052`, `9053` | SOCKS/control proxy for collectors |
| Collector | `datenleck_collector` | - | Scheduled collection pipeline |

Useful local URLs:

- Frontend: <http://localhost:62000>
- Backend: <http://localhost:62001>
- Swagger/OpenAPI: <http://localhost:62001/docs>

---

## Repository Structure

```text
analysis/              Deterministic analysis engine, detectors, scoring, LLM enrichment helpers
backend/               FastAPI app, routers, schemas, models, Alembic migrations, scripts
collectors/            Source collectors, parser, ingestion pipeline, scheduler, Tor/CAPTCHA helpers
frontend/              Legacy React/Vite dashboard
frontend-v2/           Docker Compose default TypeScript dashboard and PDF/reporting UI work
tor/                   Tor container configuration
docs/                  Demo, architecture, sprint, analysis, and project documentation
docker-compose.yml     Local full-stack orchestration
requirements.txt       Python runtime dependencies
requirements-dev.txt   Lightweight dev/release-check dependencies
```

---

## Quick Start

1. Create a local environment file:

```bash
cp .env.example .env
```

2. Start the stack:

```bash
docker compose up --build -d
```

3. Check the services:

```bash
docker compose ps
curl http://localhost:62001/health
curl http://localhost:62001/stats
```

4. Open the dashboard:

```text
http://localhost:62000
```

Expected health response:

```json
{"status":"ok"}
```

---

## Common Commands

```bash
# Show running services
docker compose ps

# Follow backend logs
docker compose logs -f backend

# Follow collector logs
docker compose logs -f collector


# Apply database migrations inside the backend container
docker compose exec backend alembic upgrade head

# Stop services without deleting data
docker compose down
```

Avoid `docker compose down -v` unless you intentionally want to remove local database volumes.

---

## Analysis Pipeline

The collector and analysis pipeline is primarily deterministic and rule-based.

Collection flow:

1. Scheduled collectors fetch configured sources through Tor or clearnet as appropriate.
2. Raw JSON documents are written under `raw_storage`.
3. The ingestion pipeline parses raw documents, writes `LeakRecord` rows, stores `AnalysisResult` rows, and generates alerts when findings qualify.
4. Successfully processed files move to `processed_storage`; parser/validation failures move to `failed_storage`.

Ransomware collection uses two levels of extraction:

- If victim/leak cards can be identified in the fetched page, each card is saved as its own raw document and later becomes its own finding.
- If no reliable cards are found, the collector falls back to saving the page as one site dump document.

This keeps non-standard ransomware sites ingestible while allowing card-level tracking for sites with parseable leak listings.

Important parts:

- `analysis/detectors/company_detector.py`
- `analysis/config/company_profiles.yaml`
- `analysis/config/company_profiles_generated.yaml`
- `analysis/config/patterns.yaml`
- `analysis/config/terminology.yaml`
- `analysis/scorer.py`
- `analysis/classifier.py`
- `analysis/llm_enrichment.py`
- `collectors/ransomware_collector.py`
- `collectors/ingestion_pipeline.py`

The deterministic layer detects and scores:

- company and domain matches
- known aliases and monitored company profiles
- credential-like patterns
- database dump indicators
- private/API key indicators
- darknet/leak terminology
- severity and risk-score contributors

LLM enrichment is optional. It is used as an explanation layer, not as the source of truth. If LLM access fails, the dashboard continues to show deterministic fallback explanations.

---

## Backend API Summary

Base URL:

```text
http://localhost:62001
```

Core endpoints:

| Method | Endpoint | Purpose |
|---|---|---|
| `GET` | `/health` | Backend health check |
| `GET` | `/stats` | Collection and analysis summary |
| `GET` | `/stats/overview` | Finding and alert summary |
| `GET` | `/stats/findings-by-day` | Daily finding counts |
| `GET` | `/stats/alerts-by-severity` | Alert severity counts |
| `GET` | `/dashboard/overview` | Dashboard summary, findings, alerts, timeline, sources |
| `GET` | `/dashboard/findings/{id}` | Finding detail |
| `PATCH` | `/dashboard/findings/{id}/status` | Update analyst review status |
| `POST` | `/dashboard/findings/{id}/llm-analysis` | Run on-demand LLM analysis for one finding |
| `GET` | `/sources` | List configured sources |
| `POST` | `/sources` | Create source |
| `PATCH` | `/sources/{id}` | Update source fields |
| `PATCH` | `/sources/{id}/toggle` | Enable or disable source |
| `POST` | `/sources/{id}/test-crawl` | Trigger source test crawl |
| `GET` | `/sources/{id}/health` | Source health summary |
| `GET` | `/sources/{id}/metrics` | Source metrics |
| `GET` | `/companies` | List monitored companies |
| `GET` | `/crawl-jobs` | List crawl job history |
| `GET` | `/findings` | Findings API |
| `GET` | `/alerts` | Alerts API |

See Swagger for the complete live contract:

```text
http://localhost:62001/docs
```

---

## Frontend Notes

There are currently two frontend folders:

- `frontend-v2/` is the Docker Compose default dashboard served on port `62000`.
- `frontend/` is the older React/Vite dashboard kept in the repository.

Run the default Docker dashboard through:

```bash
docker compose up --build -d frontend
```

Run the legacy frontend manually only if needed:

```bash
cd frontend
npm run dev
```

Do not install dependencies during normal README or documentation work. Use the existing lock files when a frontend install is intentionally needed.

---

## Environment Variables

Start from:

```bash
cp .env.example .env
```

Common variables:

| Variable | Purpose |
|---|---|
| `DATABASE_URL` | PostgreSQL connection string |
| `FRONTEND_PORT` | Local frontend port, usually `62000` |
| `BACKEND_PORT` | Local backend port, usually `62001` |
| `TOR_CONTROL_PASSWORD` | Tor control password used by the collector |
| `OLLAMA_URL` | Host-side Ollama or compatible endpoint for CAPTCHA/AI integrations |
| `LLM_ANALYSIS_ENABLED` | Enables optional LLM enrichment |
| `LLM_ANALYSIS_PROVIDER` | `ollama`, `github-models`, or OpenAI-compatible provider |
| `LLM_ANALYSIS_URL` | LLM endpoint URL |
| `LLM_ANALYSIS_MODEL` | LLM model name |
| `LLM_ANALYSIS_API_KEY` | Optional token for hosted LLM providers |

Never commit real API keys, passwords, SSH keys, or private endpoint values.

---

## LLM Behavior

The system should not automatically run LLM analysis for every finding.

Reason:

- the database can contain thousands of findings,
- hosted model providers can rate-limit requests,
- deterministic analysis is already enough for scoring and filtering,
- analysts usually need AI explanation only for selected records.

Current behavior:

1. Deterministic analysis produces the finding, score, severity, and fallback explanation.
2. The analyst opens a finding.
3. The analyst can trigger on-demand AI analysis.
4. If the LLM call succeeds, the explanation is stored and returned.
5. If it fails, the fallback explanation remains available.

---

## Testing and Validation

Useful checks:

```bash
# Backend health
curl http://localhost:62001/health

# System stats
curl http://localhost:62001/stats
curl http://localhost:62001/stats/overview

# Dashboard API
curl http://localhost:62001/dashboard/overview
```

Sprint 4 integration/performance work is documented in:

```text
docs/demo/system-integration-performance-report.md
backend/scripts/run_system_integration_tests.py
```

The integration script validates database connectivity, bulk insert throughput, API latency, and cleanup behavior for test data.

---

## Demo References

Demo material lives under:

```text
docs/demo/
```

Relevant files:

| File | Purpose |
|---|---|
| `docs/demo/FINAL-DEMO.md` | Internal demo runbook |
| `docs/demo/FINDINGS-EXAMPLES.md` | Curated finding examples for presentation |
| `docs/demo/system-integration-performance-report.md` | Sprint 4 integration/performance report |

Use live API/dashboard values during a presentation because local data changes over time.

---

## Development Workflow

The project is organized around GitLab issues and merge requests.

Typical workflow:

1. Work on an issue branch.
2. Keep commits small and meaningful.
3. Reference the issue number in commits and merge requests.
4. Run focused checks before merge.
5. Do not commit secrets or local `.env` values.

Observed commit style is mostly Conventional Commits:

```text
feat(api): add dashboard endpoint (#31)
fix(analysis): prevent short alias false positives (#44)
test(testing): add system integration script (#32)
docs(demo): document final demo flow (#33)
```

---

## Current Project Scope

This repository demonstrates a local, Docker-based leak detection workflow:

- collection through configured sources,
- deterministic analysis and risk scoring,
- source/company/finding APIs,
- analyst dashboard,
- optional on-demand AI explanation,
- integration and performance validation.

It is not a hardened production deployment. Production use would require additional security review, secret management, authentication, monitoring, deployment hardening, and legal/compliance validation.
