# Ransomware Readiness Assessment Tool

A production-oriented portfolio build for assessing ransomware readiness across Prevent, Detect, Respond, and Recover controls. It includes a FastAPI backend, React dashboard, local-first scan agent, scoring engine, PDF reports, tests, CI, Docker, and security documentation.

## Architecture

```mermaid
flowchart LR
  UI["React dashboard"] --> API["FastAPI /api/v1"]
  API --> DB["PostgreSQL or SQLite"]
  Agent["Consent-gated scan agent"] --> JSON["Local scan JSON"]
  JSON --> API
  API --> Score["Weighted scoring engine"]
  Score --> Report["PDF report"]
```

Production choices:

- The backend never performs remote scanning. The scan agent is run by the user and saves JSON locally by default.
- All API input uses strict Pydantic schemas with unknown fields rejected.
- Scoring runs server-side and merges questionnaire answers with determinable scan facts.
- Rubric definitions are versioned so historical assessments remain explainable.
- Auth uses hashed passwords and JWT access tokens; org access is enforced on assessment reads and writes.

## Quick Start

Backend:

```bash
cd backend
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
alembic upgrade head
uvicorn app.main:app --reload
```

Frontend:

```bash
cd frontend
npm install
npm run dev
```

Scan agent:

```bash
cd scan-agent
pip install -r requirements.txt
python -m ransomware_readiness_agent.cli run --confirm --output scan-result.json
```

Docker:

```bash
docker compose up --build
```

The frontend runs at `http://localhost:5173` in Vite dev mode or `http://localhost:8080` through Docker Compose. The backend API docs are at `http://localhost:8000/docs`.

## Verification

```bash
$env:PYTHONPATH="backend"; pytest backend/tests --cov=app --cov-report=term-missing
$env:PYTHONPATH="scan-agent"; pytest scan-agent/tests
cd frontend; npm install; npm run test -- --run
```

## Production Readiness Checklist

- [x] Versioned FastAPI API under `/api/v1`
- [x] Strict request/response schemas and structured error responses
- [x] SQLAlchemy models and Alembic migration
- [x] Weighted scoring tests for edge cases and maturity boundaries
- [x] Integration tests for happy path, bad scan JSON, and org isolation
- [x] Consent-gated read-only scan agent with local JSON output
- [x] Rate limiting on scan upload ingress
- [x] PDF report generation
- [x] Dockerfiles and Docker Compose
- [x] CI pipeline for tests, audits, and Docker builds
- [x] `SECURITY.md`, `ARCHITECTURE.md`, `CONTROLS.md`, and `CHANGELOG.md`

## Repository Layout

```text
backend/      FastAPI service, SQLAlchemy models, Alembic, tests
frontend/     Vite React dashboard, component tests, Playwright smoke test
scan-agent/   User-run Python CLI agent
```

