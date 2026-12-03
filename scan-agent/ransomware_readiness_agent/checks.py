from __future__ import annotations

import os
import platform
import shutil
import subprocess
from datetime import datetime, timezone
from pathlib import Path

import psutil


EDR_PROCESS_HINTS = {
    "msmpeng.exe",
    "senseir.exe",
    "csfalconservice.exe",
    "carbonblack.exe",
    "cb.exe",
    "sentinelagent.exe",
    "xagt.exe",
    "sophosui.exe",
    "savservice.exe",
    "tmccsf.exe",
}

BACKUP_PROCESS_HINTS = {
    "veeam",
    "acronis",
    "wbengine",
    "duplicati",
    "restic",
    "borg",
    "rubrik",
    "commvault",
}


def _process_names() -> set[str]:
    names: set[str] = set()
    for process in psutil.process_iter(["name"]):
        try:
            name = process.info.get("name")
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue
        if name:
            names.add(name.lower())
    return names


def _run_readonly_command(command: list[str]) -> str | None:
    try:
        completed = subprocess.run(command, capture_output=True, text=True, timeout=8, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return None
    if completed.returncode not in (0, 1):
        return None
    return f"{completed.stdout}\n{completed.stderr}".strip()


def edr_process_running() -> bool | None:
    if platform.system().lower() != "windows":
        return None
    names = _process_names()
    if not names:
        return None
    return any(name in names for name in EDR_PROCESS_HINTS)


def backup_software_detected() -> bool | None:
    if platform.system().lower() != "windows":
        return None
    names = _process_names()
    if not names:
        return None
    return any(any(hint in name for hint in BACKUP_PROCESS_HINTS) for name in names)


def firewall_enabled() -> bool | None:
    system = platform.system().lower()
    if system == "windows":
        output = _run_readonly_command(["netsh", "advfirewall", "show", "allprofiles", "state"])
        if output is None:
            return None
        states = []
        for line in output.lower().splitlines():
            fields = line.split()
            if fields and fields[0] == "state" and fields[-1] in {"on", "off"}:
                states.append(fields[-1])
        if not states:
            return None
        return all(state == "on" for state in states)
    if system == "linux":
        if shutil.which("ufw"):
            output = _run_readonly_command(["ufw", "status"])
            if output:
                lowered = output.lower()
                if "status: active" in lowered:
                    return True
                if "status: inactive" in lowered:
                    return False
        if shutil.which("firewall-cmd"):
            output = _run_readonly_command(["firewall-cmd", "--state"])
            if output:
                state = output.strip().lower()
                if state == "running":
                    return True
                if state == "not running":
                    return False
    if system == "darwin":
        output = _run_readonly_command(["/usr/libexec/ApplicationFirewall/socketfilterfw", "--getglobalstate"])
        if output:
            lowered = output.lower()
            if "enabled" in lowered:
                return True
            if "disabled" in lowered:
                return False
    return None


def os_patch_age_days() -> int | None:
    system = platform.system().lower()
    if system == "windows":
        output = _run_readonly_command(
            [
                "powershell",
                "-NoProfile",
                "-Command",
                "Get-HotFix | Sort-Object InstalledOn -Descending | Select-Object -First 1 -ExpandProperty InstalledOn | ForEach-Object { $_.ToString('yyyy-MM-dd') }",
            ]
        )
        if not output:
            return None
        for line in output.splitlines():
            try:
                installed = datetime.strptime(line.strip(), "%Y-%m-%d")
                return max((datetime.now() - installed).days, 0)
            except ValueError:
                continue
        return None
    if system == "linux":
        candidates = [
            Path("/var/lib/apt/periodic/update-success-stamp"),
            Path("/var/lib/dnf/history.sqlite"),
            Path("/var/lib/pacman/local"),
        ]
        existing = [path for path in candidates if path.exists()]
        if not existing:
            return None
        latest = max(path.stat().st_mtime for path in existing)
        return max(int((datetime.now(timezone.utc).timestamp() - latest) / 86400), 0)
    if system == "darwin":
        output = _run_readonly_command(["softwareupdate", "--history"])
        if not output:
            return None
        dates: list[datetime] = []
        for line in output.splitlines():
            parts = line.split()
            for part in parts:
                try:
                    dates.append(datetime.strptime(part, "%m/%d/%Y"))
                except ValueError:
                    continue
        if dates:
            return max((datetime.now() - max(dates)).days, 0)
    return None


def mfa_policy_detected() -> bool | None:
    return None


def collect_checks() -> dict[str, bool | int | None]:
    return {
        "edr_process_running": edr_process_running(),
        "os_patch_age_days": os_patch_age_days(),
        "firewall_enabled": firewall_enabled(),
        "backup_software_detected": backup_software_detected(),
        "mfa_policy_detected": mfa_policy_detected(),
    }

