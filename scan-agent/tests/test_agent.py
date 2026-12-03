from datetime import datetime

import pytest

from ransomware_readiness_agent import cli
from ransomware_readiness_agent import checks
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


@pytest.mark.parametrize("check", [checks.edr_process_running, checks.backup_software_detected])
def test_process_hints_are_unknown_on_unsupported_platform(monkeypatch, check):
    monkeypatch.setattr(checks.platform, "system", lambda: "Linux")
    monkeypatch.setattr(checks, "_process_names", lambda: {"some-process"})
    assert check() is None


def test_windows_firewall_garbage_output_is_unknown(monkeypatch):
    monkeypatch.setattr(checks.platform, "system", lambda: "Windows")
    monkeypatch.setattr(checks, "_run_readonly_command", lambda _command: "Profile state could not be read")
    assert checks.firewall_enabled() is None


def test_windows_firewall_disabled_profile_is_not_met(monkeypatch):
    monkeypatch.setattr(checks.platform, "system", lambda: "Windows")
    monkeypatch.setattr(checks, "_run_readonly_command", lambda _command: "State ON\nState OFF\nState ON")
    assert checks.firewall_enabled() is False


def test_firewall_cmd_does_not_treat_not_running_as_running(monkeypatch):
    monkeypatch.setattr(checks.platform, "system", lambda: "Linux")
    monkeypatch.setattr(checks.shutil, "which", lambda name: "/usr/bin/firewall-cmd" if name == "firewall-cmd" else None)
    monkeypatch.setattr(checks, "_run_readonly_command", lambda _command: "not running")
    assert checks.firewall_enabled() is False

