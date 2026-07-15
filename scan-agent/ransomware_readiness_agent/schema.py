from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class ScanChecks(StrictModel):
    edr_process_running: bool | None = None
    os_patch_age_days: int | None = Field(default=None, ge=0, le=3650)
    firewall_enabled: bool | None = None
    backup_software_detected: bool | None = None
    mfa_policy_detected: bool | None = None


class ScanResult(StrictModel):
    agent_version: str
    scanned_at: datetime
    checks: ScanChecks

