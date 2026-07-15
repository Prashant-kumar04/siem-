from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

import requests

from ransomware_readiness_agent import __version__
from ransomware_readiness_agent.checks import collect_checks
from ransomware_readiness_agent.schema import ScanChecks, ScanResult


CONSENT_TEXT = """This agent will read:
- process names to infer EDR and backup software presence
- OS firewall state using vendor read-only commands when available
- patch metadata timestamps when available

It will not read credentials, browser data, documents, email, or user files.
"""


def build_result() -> ScanResult:
    return ScanResult(
        agent_version=__version__,
        scanned_at=datetime.now(timezone.utc),
        checks=ScanChecks(**collect_checks()),
    )


def _confirm_or_exit(args) -> None:
    print(CONSENT_TEXT)
    if args.confirm:
        return
    if not sys.stdin.isatty():
        raise SystemExit("--confirm is required in non-interactive mode.")
    answer = input("Run these read-only checks? Type yes to continue: ").strip().lower()
    if answer != "yes":
        raise SystemExit("Scan cancelled.")


def run_scan(args) -> int:
    _confirm_or_exit(args)
    result = build_result()
    output_path = Path(args.output).expanduser().resolve()
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(result.model_dump_json(indent=2), encoding="utf-8")
    print(f"Scan result written to {output_path}")
    return 0


def upload_scan(args) -> int:
    payload = json.loads(Path(args.file).read_text(encoding="utf-8"))
    result = ScanResult.model_validate(payload)
    base_url = args.api_url.rstrip("/")
    response = requests.post(
        f"{base_url}/api/v1/assessments/{args.assessment_id}/scan-upload",
        headers={"Authorization": f"Bearer {args.token}", "Content-Type": "application/json"},
        data=result.model_dump_json(),
        timeout=20,
    )
    if response.status_code >= 400:
        print(response.text, file=sys.stderr)
        return 1
    print("Scan uploaded.")
    return 0


def parse_args(argv: list[str] | None = None):
    parser = argparse.ArgumentParser(prog="rrat-agent")
    subparsers = parser.add_subparsers(dest="command", required=True)

    run_parser = subparsers.add_parser("run")
    run_parser.add_argument("--confirm", action="store_true", help="Confirm consent for read-only local checks.")
    run_parser.add_argument("--output", default="scan-result.json", help="Local JSON output path.")
    run_parser.set_defaults(func=run_scan)

    upload_parser = subparsers.add_parser("upload")
    upload_parser.add_argument("--file", required=True, help="Scan result JSON file.")
    upload_parser.add_argument("--api-url", required=True, help="Backend base URL, for example http://localhost:8000.")
    upload_parser.add_argument("--assessment-id", required=True)
    upload_parser.add_argument("--token", required=True)
    upload_parser.set_defaults(func=upload_scan)

    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())

