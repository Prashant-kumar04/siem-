# Architecture

## System Flow

1. A user registers an organization and receives a JWT access token.
2. The dashboard creates an assessment for that user's organization.
3. The user answers rubric controls across Prevent, Detect, Respond, and Recover.
4. Optionally, the user runs the scan agent locally with explicit consent.
5. The agent writes a JSON file; upload is a separate action.
6. The backend validates scan JSON, maps determinable facts to controls, and stores responses.
7. The scoring service computes category scores and an overall maturity level.
8. The report endpoint generates a PDF with scores and remediation items.
9. Trend data shows completed assessments over time.

## Backend

FastAPI exposes the versioned API under `/api/v1`. Every endpoint uses Pydantic models with `extra="forbid"` so unexpected fields are rejected rather than silently accepted.

SQLAlchemy owns persistence. Alembic tracks the schema. `AUTO_CREATE_TABLES=true` exists only for local development convenience; Compose and production flows run `alembic upgrade head`.

## Data Ownership

Each user belongs to one organization. Assessment reads and writes are filtered by `user.org_id`. Cross-organization access returns a 404 for assessments to avoid leaking identifiers.

## Scoring

Scoring is weighted by control. Status values are:

- `met`: 1.0
- `partial`: 0.5
- `not_met`: 0.0

Scan responses override questionnaire answers only when the scan can determine a value. `null` scan values are ignored and questionnaire answers remain authoritative.

Maturity levels:

- 0-20: Initial
- 21-40: Developing
- 41-60: Defined
- 61-80: Managed
- 81-100: Optimized

## Scan Agent Safety

The scan agent runs locally, requires consent, and collects only posture metadata. It never modifies system state and never reads credentials, browser data, email, documents, or user content.

