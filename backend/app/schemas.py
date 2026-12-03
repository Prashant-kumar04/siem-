from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, EmailStr, Field, model_validator


StatusLiteral = Literal["met", "partial", "not_met"]
SourceLiteral = Literal["questionnaire", "scan"]
CategoryLiteral = Literal["prevent", "detect", "respond", "recover"]


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class APIError(StrictModel):
    error_code: str
    message: str


class OrganizationCreate(StrictModel):
    name: str = Field(min_length=2, max_length=160)
    industry: str = Field(min_length=2, max_length=120)
    size: str = Field(min_length=1, max_length=80)


class OrganizationRead(StrictModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    name: str
    industry: str
    size: str
    created_at: datetime


class RegisterRequest(StrictModel):
    organization: OrganizationCreate
    email: EmailStr
    password: str = Field(min_length=12, max_length=128)


class LoginRequest(StrictModel):
    email: EmailStr
    password: str = Field(min_length=1, max_length=128)


class UserRead(StrictModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    org_id: str
    email: EmailStr
    role: str
    created_at: datetime


class TokenResponse(StrictModel):
    access_token: str
    token_type: str = "bearer"
    user: UserRead
    organization: OrganizationRead


class AssessmentCreate(StrictModel):
    organization_id: str | None = None


class AssessmentCreated(StrictModel):
    id: str
    org_id: str
    status: str
    rubric_version: str
    created_at: datetime


class AssessmentListItem(StrictModel):
    id: str
    status: str
    rubric_version: str
    created_at: datetime
    completed_at: datetime | None


class AssessmentProgress(StrictModel):
    answered: int
    total: int
    missing_codes: list[str]


class ControlDefinitionRead(StrictModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    code: str
    rubric_version: str
    category: CategoryLiteral
    name: str
    description: str
    remediation: str
    weight: float
    check_method: str
    questionnaire_prompt: str
    scan_key: str | None


class QuestionnaireAnswer(StrictModel):
    control_id: str
    status: StatusLiteral
    evidence: str | None = Field(default=None, max_length=2000)


class QuestionnaireUpdate(StrictModel):
    answers: list[QuestionnaireAnswer] = Field(min_length=1, max_length=40)

    @model_validator(mode="after")
    def reject_duplicate_controls(self):
        control_ids = [answer.control_id for answer in self.answers]
        if len(control_ids) != len(set(control_ids)):
            raise ValueError("duplicate control_id in answers")
        return self


class ScanChecks(StrictModel):
    edr_process_running: bool | None = None
    os_patch_age_days: int | None = Field(default=None, ge=0, le=3650)
    firewall_enabled: bool | None = None
    backup_software_detected: bool | None = None
    mfa_policy_detected: bool | None = None


class ScanUpload(StrictModel):
    agent_version: str = Field(min_length=1, max_length=40)
    scanned_at: datetime
    checks: ScanChecks


class ControlResponseRead(StrictModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    assessment_id: str
    control_id: str
    source: SourceLiteral
    status: StatusLiteral
    raw_value: Any
    updated_at: datetime


class ScoreResultRead(StrictModel):
    model_config = ConfigDict(from_attributes=True)

    category: CategoryLiteral
    score: float
    overall_score: float
    maturity_level: str
    computed_at: datetime


class ScoreSummary(StrictModel):
    assessment_id: str
    overall_score: float
    maturity_level: str
    categories: list[ScoreResultRead]


class AssessmentRead(StrictModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    org_id: str
    status: str
    rubric_version: str
    created_at: datetime
    completed_at: datetime | None
    responses: list[ControlResponseRead]
    scores: list[ScoreResultRead]


class TrendPoint(StrictModel):
    assessment_id: str
    completed_at: datetime | None
    created_at: datetime
    overall_score: float
    maturity_level: str

