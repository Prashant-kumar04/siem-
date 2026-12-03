# Ransomware Readiness Scan Agent

Use this optional agent to attach a small amount of host-observed evidence to an assessment. It runs on the computer being assessed, reads posture metadata, and writes a JSON file. It does not run ransomware, change system settings, or upload data by itself.

## Run a scan and upload it in the dashboard

1. Sign in to the dashboard and create or select an assessment.
2. On the computer you are assessing, open a terminal in this `scan-agent` folder.
3. Install the agent dependencies once with `python -m pip install -r requirements.txt`.
4. Run `python -m ransomware_readiness_agent.cli run --confirm --output scan-result.json`.
5. Return to the dashboard, choose `scan-result.json` in the Host scan panel, then select **Upload scan to assessment**.
6. Answer and save the remaining questionnaire controls. The scan covers only checks the agent can determine; it cannot verify policies, monitoring ownership, incident plans, or restore testing.
7. When the progress bar says all controls are answered, choose **Score**, then **Download PDF report**.

The dashboard upload uses your signed-in session. The separate CLI `upload` command is also available for API integrations and requires an API URL, assessment ID, and token.

## What is collected

The current checks are limited to EDR-like process presence, OS patch age when determinable, host firewall state, and backup software indicators. MFA policy is not implemented by the agent and remains unknown. The agent does not inspect credentials, browser data, documents, email, or user files. Some platforms may return unknown when a check is unsupported or cannot be read.

The result is a point-in-time observation, not proof that a security product is configured correctly or that a ransomware defense will succeed. Process names can provide hints but do not prove coverage, monitoring, immutability, or recovery capability.

