from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import Response
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from prometheus_client import CONTENT_TYPE_LATEST, Counter, generate_latest
from sqlalchemy import delete, desc, select
from sqlalchemy.orm import Session

from app.api.errors import api_error
from app.core.rate_limit import enforce_scan_upload_rate_limit
from app.core.security import create_access_token, decode_access_token, hash_password, verify_password
from app.db.seed import RUBRIC_VERSION
from app.db.session import get_db
from app.models import Assessment, ControlDefinition, ControlResponse, Organization, ScoreResult, User
from app.schemas import (
    AssessmentCreate,
    AssessmentCreated,
    AssessmentListItem,
    AssessmentProgress,
    AssessmentRead,
    ControlDefinitionRead,
    LoginRequest,
    OrganizationCreate,
    OrganizationRead,
    QuestionnaireUpdate,
    ScanUpload,
    ScoreResultRead,
    ScoreSummary,
    TokenResponse,
    TrendPoint,
    RegisterRequest,
)
from app.services.reporting import build_assessment_report_pdf
from app.services.scoring import apply_scan_results, compute_assessment_scores, effective_response, upsert_response


router = APIRouter(prefix="/api/v1")
security = HTTPBearer(auto_error=False)

ASSESSMENTS_CREATED = Counter("rrat_assessments_created_total", "Assessments created")
SCAN_UPLOADS = Counter("rrat_scan_uploads_total", "Scan uploads accepted")
SCAN_UPLOAD_FAILURES = Counter("rrat_scan_upload_failures_total", "Scan upload failures")
SCORES_COMPUTED = Counter("rrat_scores_computed_total", "Assessment scores computed")


def _token_response(user: User) -> TokenResponse:
    token = create_access_token(user.id, {"org_id": user.org_id, "role": user.role})
    return TokenResponse(access_token=token, user=user, organization=user.organization)


def current_user(
    credentials: HTTPAuthorizationCredentials | None = Depends(security),
    db: Session = Depends(get_db),
) -> User:
    if credentials is None:
        raise api_error(401, "AUTH_REQUIRED", "Authentication is required.")
    payload = decode_access_token(credentials.credentials)
    if not payload or not payload.get("sub"):
        raise api_error(401, "INVALID_TOKEN", "The access token is invalid or expired.")
    user = db.get(User, payload["sub"])
    if user is None:
        raise api_error(401, "INVALID_TOKEN", "The access token is invalid or expired.")
    return user


def require_admin(user: User = Depends(current_user)) -> User:
    if user.role != "admin":
        raise api_error(403, "ADMIN_REQUIRED", "Only administrators can perform this action.")
    return user


def _assessment_for_user(db: Session, assessment_id: str, user: User) -> Assessment:
    assessment = db.get(Assessment, assessment_id)
    if assessment is None or assessment.org_id != user.org_id:
        raise api_error(404, "ASSESSMENT_NOT_FOUND", "Assessment not found.")
    return assessment


@router.post("/auth/register", response_model=TokenResponse, status_code=201)
def register(payload: RegisterRequest, db: Session = Depends(get_db)) -> TokenResponse:
    existing = db.execute(select(User).where(User.email == payload.email.lower())).scalar_one_or_none()
    if existing:
        raise api_error(409, "EMAIL_ALREADY_REGISTERED", "A user with this email already exists.")
    org = Organization(**payload.organization.model_dump())
    user = User(email=payload.email.lower(), password_hash=hash_password(payload.password), role="admin", organization=org)
    db.add_all([org, user])
    db.commit()
    db.refresh(user)
    return _token_response(user)


@router.post("/auth/login", response_model=TokenResponse)
def login(payload: LoginRequest, db: Session = Depends(get_db)) -> TokenResponse:
    user = db.execute(select(User).where(User.email == payload.email.lower())).scalar_one_or_none()
    if user is None or not verify_password(payload.password, user.password_hash):
        raise api_error(401, "INVALID_CREDENTIALS", "Email or password is incorrect.")
    return _token_response(user)


@router.post("/organizations", response_model=OrganizationRead, status_code=201)
def create_organization(payload: OrganizationCreate, _: User = Depends(require_admin), db: Session = Depends(get_db)):
    org = Organization(**payload.model_dump())
    db.add(org)
    db.commit()
    db.refresh(org)
    return org


@router.get("/controls", response_model=list[ControlDefinitionRead])
def list_controls(
    rubric_version: str = RUBRIC_VERSION,
    db: Session = Depends(get_db),
    _: User = Depends(current_user),
):
    return list(
        db.execute(
            select(ControlDefinition)
            .where(ControlDefinition.rubric_version == rubric_version)
            .order_by(ControlDefinition.category, ControlDefinition.code)
        ).scalars()
    )


@router.post("/assessments", response_model=AssessmentCreated, status_code=201)
def create_assessment(
    payload: AssessmentCreate,
    user: User = Depends(current_user),
    db: Session = Depends(get_db),
) -> Assessment:
    if payload.organization_id and payload.organization_id != user.org_id:
        raise api_error(403, "ORG_ACCESS_DENIED", "You can only create assessments for your organization.")
    assessment = Assessment(org_id=user.org_id, created_by_id=user.id, rubric_version=RUBRIC_VERSION)
    db.add(assessment)
    db.commit()
    db.refresh(assessment)
    ASSESSMENTS_CREATED.inc()
    return assessment


@router.get("/assessments", response_model=list[AssessmentListItem])
def list_assessments(user: User = Depends(current_user), db: Session = Depends(get_db)):
    return list(
        db.execute(
            select(Assessment)
            .where(Assessment.org_id == user.org_id)
            .order_by(desc(Assessment.created_at))
        ).scalars()
    )


@router.put("/assessments/{assessment_id}/questionnaire", response_model=AssessmentRead)
def update_questionnaire(
    assessment_id: str,
    payload: QuestionnaireUpdate,
    user: User = Depends(current_user),
    db: Session = Depends(get_db),
) -> Assessment:
    assessment = _assessment_for_user(db, assessment_id, user)
    controls = {
        control.id: control
        for control in db.execute(
            select(ControlDefinition).where(ControlDefinition.rubric_version == assessment.rubric_version)
        ).scalars()
    }
    for answer in payload.answers:
        control = controls.get(answer.control_id)
        if control is None:
            raise api_error(422, "UNKNOWN_CONTROL", f"Control {answer.control_id} is not part of this rubric.")
        upsert_response(
            db,
            assessment,
            control,
            "questionnaire",
            answer.status,
            {"evidence": answer.evidence},
        )
    db.execute(delete(ScoreResult).where(ScoreResult.assessment_id == assessment.id))
    assessment.status = "draft"
    assessment.completed_at = None
    db.commit()
    db.refresh(assessment)
    return assessment


@router.post("/assessments/{assessment_id}/scan-upload", response_model=AssessmentRead)
def upload_scan(
    assessment_id: str,
    payload: ScanUpload,
    request: Request,
    user: User = Depends(current_user),
    db: Session = Depends(get_db),
) -> Assessment:
    enforce_scan_upload_rate_limit(request)
    assessment = _assessment_for_user(db, assessment_id, user)
    try:
        written = apply_scan_results(db, assessment, payload)
        if written == 0:
            raise api_error(422, "SCAN_NO_USABLE_CHECKS", "The scan did not include any determinable checks.")
        db.execute(delete(ScoreResult).where(ScoreResult.assessment_id == assessment.id))
        assessment.status = "scanned"
        assessment.completed_at = None
        db.commit()
        db.refresh(assessment)
        SCAN_UPLOADS.inc()
        return assessment
    except Exception:
        db.rollback()
        SCAN_UPLOAD_FAILURES.inc()
        raise


@router.post("/assessments/{assessment_id}/score", response_model=ScoreSummary)
def score_assessment(
    assessment_id: str,
    user: User = Depends(current_user),
    db: Session = Depends(get_db),
) -> ScoreSummary:
    assessment = _assessment_for_user(db, assessment_id, user)
    progress = assessment_progress(assessment_id, user, db)
    if progress.missing_codes:
        raise HTTPException(
            status_code=422,
            detail={
                "error_code": "ASSESSMENT_INCOMPLETE",
                "message": "Answer every control before scoring this assessment.",
                "missing": progress.missing_codes,
            },
        )
    scores = compute_assessment_scores(db, assessment)
    db.commit()
    for score in scores:
        db.refresh(score)
    SCORES_COMPUTED.inc()
    return ScoreSummary(
        assessment_id=assessment.id,
        overall_score=scores[0].overall_score if scores else 0,
        maturity_level=scores[0].maturity_level if scores else "Initial",
        categories=[ScoreResultRead.model_validate(score) for score in scores],
    )


@router.get("/assessments/{assessment_id}/progress", response_model=AssessmentProgress)
def assessment_progress(
    assessment_id: str,
    user: User = Depends(current_user),
    db: Session = Depends(get_db),
) -> AssessmentProgress:
    assessment = _assessment_for_user(db, assessment_id, user)
    controls = list(
        db.execute(
            select(ControlDefinition)
            .where(ControlDefinition.rubric_version == assessment.rubric_version)
            .order_by(ControlDefinition.code)
        ).scalars()
    )
    responses = list(
        db.execute(select(ControlResponse).where(ControlResponse.assessment_id == assessment.id)).scalars()
    )
    by_control_source: dict[str, dict[str, ControlResponse]] = {}
    for response in responses:
        by_control_source.setdefault(response.control_id, {})[response.source] = response
    missing = [
        control.code
        for control in controls
        if effective_response(control, by_control_source.get(control.id, {}))[0] is None
    ]
    return AssessmentProgress(answered=len(controls) - len(missing), total=len(controls), missing_codes=missing)


@router.get("/assessments/{assessment_id}/evidence")
def assessment_evidence(
    assessment_id: str,
    user: User = Depends(current_user),
    db: Session = Depends(get_db),
) -> list[dict]:
    assessment = _assessment_for_user(db, assessment_id, user)
    controls = list(
        db.execute(
            select(ControlDefinition)
            .where(ControlDefinition.rubric_version == assessment.rubric_version)
            .order_by(ControlDefinition.code)
        ).scalars()
    )
    responses = list(
        db.execute(select(ControlResponse).where(ControlResponse.assessment_id == assessment.id)).scalars()
    )
    by_control_source: dict[str, dict[str, ControlResponse]] = {}
    for response in responses:
        by_control_source.setdefault(response.control_id, {})[response.source] = response
    result = []
    for control in controls:
        sources = by_control_source.get(control.id, {})
        effective, source, conflict = effective_response(control, sources)
        result.append(
            {
                "control_id": control.id,
                "code": control.code,
                "effective_status": effective.status if effective else None,
                "effective_source": source,
                "conflict": conflict,
                "sources": {
                    key: {
                        "status": response.status,
                        "raw_value": response.raw_value,
                    }
                    for key, response in sources.items()
                },
            }
        )
    return result


@router.get("/assessments/{assessment_id}", response_model=AssessmentRead)
def get_assessment(
    assessment_id: str,
    user: User = Depends(current_user),
    db: Session = Depends(get_db),
) -> Assessment:
    return _assessment_for_user(db, assessment_id, user)


@router.get("/assessments/{assessment_id}/report")
def download_report(
    assessment_id: str,
    user: User = Depends(current_user),
    db: Session = Depends(get_db),
) -> Response:
    assessment = _assessment_for_user(db, assessment_id, user)
    scores = list(db.execute(select(ScoreResult).where(ScoreResult.assessment_id == assessment.id)).scalars())
    if not scores:
        raise api_error(409, "ASSESSMENT_NOT_SCORED", "Score this assessment before downloading its report.")
    controls = list(
        db.execute(
            select(ControlDefinition)
            .where(ControlDefinition.rubric_version == assessment.rubric_version)
            .order_by(ControlDefinition.category, ControlDefinition.code)
        ).scalars()
    )
    responses = list(db.execute(select(ControlResponse).where(ControlResponse.assessment_id == assessment.id)).scalars())
    pdf = build_assessment_report_pdf(assessment.organization, assessment, scores, controls, responses)
    return Response(
        pdf,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="assessment-{assessment.id}.pdf"'},
    )


@router.get("/organizations/{organization_id}/trend", response_model=list[TrendPoint])
def organization_trend(
    organization_id: str,
    user: User = Depends(current_user),
    db: Session = Depends(get_db),
) -> list[TrendPoint]:
    if organization_id != user.org_id:
        raise api_error(403, "ORG_ACCESS_DENIED", "You can only view your organization's trend.")
    assessments = list(
        db.execute(
            select(Assessment)
            .where(Assessment.org_id == organization_id, Assessment.status == "complete")
            .order_by(Assessment.completed_at, Assessment.created_at)
        ).scalars()
    )
    trend: list[TrendPoint] = []
    for assessment in assessments:
        score = db.execute(
            select(ScoreResult).where(ScoreResult.assessment_id == assessment.id).limit(1)
        ).scalar_one_or_none()
        
        if not score:
            continue
            
        trend.append(
            TrendPoint(
                assessment_id=assessment.id,
                completed_at=assessment.completed_at,
                created_at=assessment.created_at,
                overall_score=score.overall_score,
                maturity_level=score.maturity_level,
            )
        )
    return trend


@router.get("/metrics")
def metrics() -> Response:
    return Response(generate_latest(), media_type=CONTENT_TYPE_LATEST)

