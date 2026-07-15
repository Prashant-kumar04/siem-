from datetime import datetime

import pytest

from ransomware_readiness_agent import cli
from ransomware_readiness_agent.schema import ScanResult


def test_build_result_validates_schema(monkeypatch):
    monkeypatch.setattr(
        cli,
        "collect_checks",
        lambda: {
            "edr_process_running": True,
            "os_patch_age_days": 5,
            "firewall_enabled": True,
            "backup_software_detected": False,
            "mfa_policy_detected": None,
        },
    )
    result = cli.build_result()
    assert isinstance(result, ScanResult)
    assert result.checks.os_patch_age_days == 5
    assert isinstance(result.scanned_at, datetime)


def test_non_interactive_requires_confirm(monkeypatch):
    class NonInteractive:
        @staticmethod
        def isatty():
            return False

    args = cli.parse_args(["run", "--output", "unused.json"])
    monkeypatch.setattr(cli.sys, "stdin", NonInteractive())
    with pytest.raises(SystemExit, match="--confirm"):
        cli._confirm_or_exit(args)

