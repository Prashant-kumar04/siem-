# Security Policy

## Reporting a Vulnerability

Open a private issue or email the maintainer listed in the repository profile. Include affected version, impact, reproduction steps, and suggested remediation when possible.

## Data Collection

The application stores organization profile data, assessment answers, scan metadata, and generated scores. It does not need secrets, credentials, user documents, browser data, or file contents.

The scan agent collects only:

- process names for endpoint protection and backup software indicators
- patch metadata age where the operating system exposes it
- host firewall state through read-only vendor commands
- MFA policy status only when a supported platform exposes it safely

Unknown or unsupported checks are recorded as `null`. The backend does not treat `null` as failure; it falls back to questionnaire answers.

## Security Controls

- Passwords are hashed with bcrypt through Passlib.
- API access uses signed JWT bearer tokens.
- Pydantic schemas reject unknown fields.
- Scan upload is rate limited.
- CORS is configured through an explicit origin allow-list.
- Security-relevant events are logged without full scan payloads or secrets.
- Database schema changes are tracked through Alembic.
- Dependency audits run in CI through `pip-audit` and `npm audit`.

## Deployment Notes

Use HTTPS, HSTS, a strong `SECRET_KEY`, managed database encryption, restricted database credentials, and environment-specific secrets. Do not use the default development secret outside local development.

## Security Incidents & Case Studies

- **Hardcoded Demo Credential (Caught in Review):** During the implementation of the `demo_seed.py` script for portfolio demonstration, a hardcoded default password was initially committed. This anti-pattern was caught during code review and refactored to pull from an environment variable (`DEMO_ADMIN_PASSWORD`) with a safely marked fallback (`CHANGE_ME_DEMO_ONLY`). This demonstrates our commitment to secure-by-default development practices and treating dev scripts with security rigor.

