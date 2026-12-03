from dataclasses import dataclass
from datetime import datetime, timezone

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from app.models import Assessment, ControlDefinition, ControlResponse, ScoreResult
from app.schemas import ScanUpload


STATUS_VALUES = {"met": 1.0, "partial": 0.5, "not_met": 0.0}
CATEGORIES = ("prevent", "detect", "respond", "recover")
HEURISTIC_SCAN_KEYS = {"edr_process_running", "backup_software_detected"}


@dataclass(frozen=True)
class WeightedResponse:
    weight: float
    status: float
    category: str = "overall"


def compute_weighted_score(responses: list[WeightedResponse]) -> float:
    total_weight = sum(max(response.weight, 0) for response in responses)
    if total_weight == 0:
        return 0.0
    earned = sum(max(response.weight, 0) * min(max(response.status, 0), 1) for response in responses)
    return round((earned / total_weight) * 100, 2)


def maturity_level(score: float) -> str:
    if score <= 20:
        return "Initial"
    if score <= 40:
        return "Developing"
    if score <= 60:
        return "Defined"
    if score <= 80:
        return "Managed"
    return "Optimized"


def _response_value(status: str | None) -> float:
    if status is None:
        return 0.0
    return STATUS_VALUES.get(status, 0.0)


def effective_response(control: ControlDefinition, by_source: dict[str, ControlResponse]):
    """Select the response used for scoring and report source disclosure."""
    questionnaire = by_source.get("questionnaire")
    scan = by_source.get("scan")
    if scan and control.scan_key not in HEURISTIC_SCAN_KEYS:
        return scan, "scan", bool(questionnaire and questionnaire.status != scan.status)
    if scan and control.scan_key in HEURISTIC_SCAN_KEYS:
        return (
            questionnaire or scan,
            "questionnaire" if questionnaire else "scan",
            bool(questionnaire and questionnaire.status != scan.status),
        )
    return questionnaire, "questionnaire" if questionnaire else None, False


def _scan_status(control: ControlDefinition, scan: ScanUpload) -> tuple[str, dict] | None:
    checks = scan.checks
    if control.scan_key == "edr_process_running":
        if checks.edr_process_running is None:
            return None
        return ("met" if checks.edr_process_running else "not_met", {"edr_process_running": checks.edr_process_running})
    if control.scan_key == "firewall_enabled":
        if checks.firewall_enabled is None:
            return None
        return ("met" if checks.firewall_enabled else "not_met", {"firewall_enabled": checks.firewall_enabled})
    if control.scan_key == "backup_software_detected":
        if checks.backup_software_detected is None:
            return None
        status = "partial" if checks.backup_software_detected else "not_met"
        return (status, {"backup_software_detected": checks.backup_software_detected})
    if control.scan_key == "mfa_policy_detected":
        return None
    if control.scan_key == "os_patch_age_days":
        if checks.os_patch_age_days is None:
            return None
        if checks.os_patch_age_days <= 30:
            status = "met"
        elif checks.os_patch_age_days <= 60:
            status = "partial"
        else:
            status = "not_met"
        return (status, {"os_patch_age_days": checks.os_patch_age_days})
    return None


def upsert_response(
    db: Session,
    assessment: Assessment,
    control: ControlDefinition,
    source: str,
    status: str,
    raw_value,
) -> ControlResponse:
    existing = db.execute(
        select(ControlResponse).where(
            ControlResponse.assessment_id == assessment.id,
            ControlResponse.control_id == control.id,
            ControlResponse.source == source,
        )
    ).scalar_one_or_none()
    if existing:
        existing.status = status
        existing.raw_value = raw_value
        return existing
    response = ControlResponse(
        assessment_id=assessment.id,
        control_id=control.id,
        source=source,
        status=status,
        raw_value=raw_value,
    )
    db.add(response)
    db.flush()
    return response


def apply_scan_results(db: Session, assessment: Assessment, scan: ScanUpload) -> int:
    controls = db.execute(
        select(ControlDefinition).where(ControlDefinition.rubric_version == assessment.rubric_version)
    ).scalars()
    written = 0
    for control in controls:
        status = _scan_status(control, scan)
        if status is None:
            continue
        response_status, raw_value = status
        raw_value.update({"agent_version": scan.agent_version, "scanned_at": scan.scanned_at.isoformat()})
        upsert_response(db, assessment, control, "scan", response_status, raw_value)
        written += 1
    return written


def compute_assessment_scores(db: Session, assessment: Assessment) -> list[ScoreResult]:
    controls = list(
        db.execute(
            select(ControlDefinition).where(ControlDefinition.rubric_version == assessment.rubric_version)
        ).scalars()
    )
    responses = list(
        db.execute(select(ControlResponse).where(ControlResponse.assessment_id == assessment.id)).scalars()
    )
    by_control_source: dict[str, dict[str, ControlResponse]] = {}
    for response in responses:
        by_control_source.setdefault(response.control_id, {})[response.source] = response

    weighted: list[WeightedResponse] = []
    for control in controls:
        chosen, _, _ = effective_response(control, by_control_source.get(control.id, {}))
        weighted.append(
            WeightedResponse(
                weight=control.weight,
                status=_response_value(chosen.status if chosen else None),
                category=control.category,
            )
        )

    overall = compute_weighted_score(weighted)
    maturity = maturity_level(overall)

    db.execute(delete(ScoreResult).where(ScoreResult.assessment_id == assessment.id))
    score_rows: list[ScoreResult] = []
    for category in CATEGORIES:
        category_score = compute_weighted_score([item for item in weighted if item.category == category])
        row = ScoreResult(
            assessment_id=assessment.id,
            category=category,
            score=category_score,
            overall_score=overall,
            maturity_level=maturity,
        )
        db.add(row)
        score_rows.append(row)

    assessment.status = "complete"
    assessment.completed_at = datetime.now(timezone.utc)
    db.flush()
    return score_rows

