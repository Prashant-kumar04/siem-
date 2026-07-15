# Ransomware Readiness Scan Agent

The agent is intentionally local-first and read-only. `run` writes a JSON result file. It does not upload anything unless `upload` is invoked separately with an API token and assessment ID.

```bash
python -m ransomware_readiness_agent.cli run --confirm --output scan-result.json
python -m ransomware_readiness_agent.cli upload --file scan-result.json --api-url http://localhost:8000 --assessment-id <id> --token <jwt>
```

The checks are limited to security posture metadata: EDR-like process presence, OS patch age when determinable, host firewall state, backup software indicators, and MFA policy when a supported platform can expose it. The agent does not inspect credentials, browser data, documents, or user files.

