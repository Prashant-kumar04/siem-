import { randomUUID } from "node:crypto";
import { NextFunction, Request, Response, Router } from "express";
import { RUBRIC_VERSION } from "./controls.js";
import { buildAssessmentReportPdf } from "./reporting.js";
import { applyScanResults, computeAssessmentScores, effectiveResponse, upsertResponse } from "./scoring.js";
import {
  ApiError,
  createAccessToken,
  decodeAccessToken,
  enforceLoginRateLimit,
  enforceRegisterRateLimit,
  enforceScanUploadRateLimit,
  enforceSiemSyncRateLimit,
  hashPassword,
  verifyPassword,
} from "./security.js";
import {
  buildVerificationContext,
  evaluateAgentCoverage,
  evaluateRansomwareDetections,
  getSiemConfig,
  getSiemConnector,
  loadSiemRules,
  runControlVerificationTask,
  runLocalHostChecks,
  setMockScenario,
  testCommandAgainstRules,
} from "./siem.js";
import { store } from "./store.js";
import {
  Assessment,
  ControlResponse,
  MockSiemScenario,
  Organization,
  ScanUpload,
  SourceLiteral,
  StatusLiteral,
  User,
} from "./types.js";

export const apiRouter = Router();

const VALID_STATUSES = new Set<StatusLiteral>(["met", "partial", "not_met"]);
const VALID_SCENARIOS = new Set<MockSiemScenario>(["healthy", "partial", "empty", "down"]);
const EMAIL_REGEX = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const SEMVER_REGEX = /^\d+\.\d+\.\d+$/;

interface AuthedRequest extends Request {
  user?: User;
}

function getCurrentUser(req: AuthedRequest): User {
  const authHeader = req.headers.authorization;
  if (!authHeader || !authHeader.toLowerCase().startsWith("bearer ")) {
    throw new ApiError(401, "AUTH_REQUIRED", "Authentication is required.");
  }
  const token = authHeader.slice(7).trim();
  const payload = decodeAccessToken(token);
  if (!payload || typeof payload.sub !== "string") {
    throw new ApiError(401, "INVALID_TOKEN", "The access token is invalid or expired.");
  }
  const user = store.users.get(payload.sub);
  if (!user) {
    throw new ApiError(401, "INVALID_TOKEN", "The access token is invalid or expired.");
  }
  return user;
}

function requireAuth(req: AuthedRequest, _res: Response, next: NextFunction): void {
  req.user = getCurrentUser(req);
  next();
}

function assessmentForUser(assessmentId: string, user: User): Assessment {
  const assessment = store.assessments.get(assessmentId);
  if (!assessment || assessment.org_id !== user.org_id) {
    throw new ApiError(404, "ASSESSMENT_NOT_FOUND", "Assessment not found.");
  }
  return assessment;
}

function tokenResponse(user: User, org: Organization) {
  const token = createAccessToken(user.id, { org_id: user.org_id, role: user.role });
  return {
    access_token: token,
    token_type: "bearer",
    user: {
      id: user.id,
      org_id: user.org_id,
      email: user.email,
      role: user.role,
      created_at: user.created_at,
    },
    organization: org,
  };
}

function validateOrgInput(org: unknown): { name: string; industry: string; size: string } {
  if (!org || typeof org !== "object") {
    throw new ApiError(422, "SCHEMA_VALIDATION_FAILED", "Organization details are required.");
  }
  const { name, industry, size } = org as Record<string, unknown>;
  if (typeof name !== "string" || name.trim().length < 2 || name.length > 160) {
    throw new ApiError(422, "SCHEMA_VALIDATION_FAILED", "Organization name must be between 2 and 160 characters.");
  }
  if (typeof industry !== "string" || industry.trim().length < 2 || industry.length > 120) {
    throw new ApiError(422, "SCHEMA_VALIDATION_FAILED", "Industry must be between 2 and 120 characters.");
  }
  if (typeof size !== "string" || size.trim().length < 1 || size.length > 80) {
    throw new ApiError(422, "SCHEMA_VALIDATION_FAILED", "Organization size is required.");
  }
  return { name: name.trim(), industry: industry.trim(), size: size.trim() };
}

function computeProgress(assessment: Assessment) {
  const controls = store.getControlsByRubric(assessment.rubric_version, false);
  const responses = store.getResponsesForAssessment(assessment.id);
  const byControlSource = new Map<string, Partial<Record<SourceLiteral, ControlResponse>>>();
  for (const response of responses) {
    const entry = byControlSource.get(response.control_id) || {};
    entry[response.source] = response;
    byControlSource.set(response.control_id, entry);
  }
  const missing = controls
    .filter((control) => effectiveResponse(control, byControlSource.get(control.id) || {})[0] === null)
    .map((control) => control.code);
  return {
    answered: controls.length - missing.length,
    total: controls.length,
    missing_codes: missing,
  };
}

function buildEvidenceList(assessment: Assessment) {
  const controls = store.getControlsByRubric(assessment.rubric_version, false);
  const responses = store.getResponsesForAssessment(assessment.id);
  const byControlSource = new Map<string, Partial<Record<SourceLiteral, ControlResponse>>>();
  for (const response of responses) {
    const entry = byControlSource.get(response.control_id) || {};
    entry[response.source] = response;
    byControlSource.set(response.control_id, entry);
  }

  return controls.map((control) => {
    const sources = byControlSource.get(control.id) || {};
    const [effective, source, conflict] = effectiveResponse(control, sources);
    const serializedSources: Record<string, { status: StatusLiteral; raw_value: unknown }> = {};
    for (const [key, value] of Object.entries(sources)) {
      if (value) {
        serializedSources[key] = {
          status: value.status,
          raw_value: value.raw_value,
        };
      }
    }
    return {
      control_id: control.id,
      code: control.code,
      effective_status: effective ? effective.status : null,
      effective_source: source,
      conflict,
      sources: serializedSources,
    };
  });
}

apiRouter.post("/auth/register", (req: Request, res: Response) => {
  enforceRegisterRateLimit(req);
  const body = (req.body || {}) as Record<string, unknown>;
  const orgInput = validateOrgInput(body.organization);
  const email = typeof body.email === "string" ? body.email.trim().toLowerCase() : "";
  const password = typeof body.password === "string" ? body.password : "";

  if (!EMAIL_REGEX.test(email)) {
    throw new ApiError(422, "SCHEMA_VALIDATION_FAILED", "A valid email address is required.");
  }
  if (password.length < 12 || password.length > 128) {
    throw new ApiError(422, "SCHEMA_VALIDATION_FAILED", "Password must be between 12 and 128 characters.");
  }
  if (Buffer.byteLength(password, "utf8") > 72) {
    throw new ApiError(422, "SCHEMA_VALIDATION_FAILED", "Password must not exceed 72 UTF-8 bytes.");
  }
  if (store.userByEmail.has(email)) {
    throw new ApiError(409, "EMAIL_ALREADY_REGISTERED", "A user with this email already exists.");
  }

  const now = new Date().toISOString();
  const org: Organization = {
    id: randomUUID(),
    ...orgInput,
    created_at: now,
  };
  const user: User = {
    id: randomUUID(),
    org_id: org.id,
    email,
    password_hash: hashPassword(password),
    role: "admin",
    created_at: now,
  };
  store.organizations.set(org.id, org);
  store.users.set(user.id, user);
  store.userByEmail.set(email, user.id);

  res.status(201).json(tokenResponse(user, org));
});

apiRouter.post("/auth/login", (req: Request, res: Response) => {
  const body = (req.body || {}) as Record<string, unknown>;
  const email = typeof body.email === "string" ? body.email.trim().toLowerCase() : "";
  const password = typeof body.password === "string" ? body.password : "";
  enforceLoginRateLimit(req, email);

  if (!EMAIL_REGEX.test(email) || password.length < 1 || password.length > 128) {
    throw new ApiError(422, "SCHEMA_VALIDATION_FAILED", "Valid email and password are required.");
  }
  if (Buffer.byteLength(password, "utf8") > 72) {
    throw new ApiError(401, "INVALID_CREDENTIALS", "Email or password is incorrect.");
  }
  const userId = store.userByEmail.get(email);
  const user = userId ? store.users.get(userId) : undefined;
  if (!user || !verifyPassword(password, user.password_hash)) {
    throw new ApiError(401, "INVALID_CREDENTIALS", "Email or password is incorrect.");
  }
  const org = store.organizations.get(user.org_id);
  if (!org) {
    throw new ApiError(500, "ORG_NOT_FOUND", "Organization not found for user.");
  }
  res.json(tokenResponse(user, org));
});

apiRouter.get("/controls", requireAuth, (req: Request, res: Response) => {
  const rubricVersion =
    typeof req.query.rubric_version === "string" && req.query.rubric_version
      ? req.query.rubric_version
      : RUBRIC_VERSION;
  res.json(store.getControlsByRubric(rubricVersion, true));
});

apiRouter.post("/assessments", requireAuth, (req: AuthedRequest, res: Response) => {
  const user = req.user!;
  const body = (req.body || {}) as Record<string, unknown>;
  if (body.organization_id && body.organization_id !== user.org_id) {
    throw new ApiError(403, "ORG_ACCESS_DENIED", "You can only create assessments for your organization.");
  }
  const assessment: Assessment = {
    id: randomUUID(),
    org_id: user.org_id,
    created_by_id: user.id,
    status: "draft",
    rubric_version: RUBRIC_VERSION,
    created_at: new Date().toISOString(),
    completed_at: null,
  };
  store.assessments.set(assessment.id, assessment);
  store.metrics.assessmentsCreated += 1;
  res.status(201).json({
    id: assessment.id,
    org_id: assessment.org_id,
    status: assessment.status,
    rubric_version: assessment.rubric_version,
    created_at: assessment.created_at,
  });
});

apiRouter.get("/assessments", requireAuth, (req: AuthedRequest, res: Response) => {
  const user = req.user!;
  const list = Array.from(store.assessments.values())
    .filter((a) => a.org_id === user.org_id)
    .sort((a, b) => b.created_at.localeCompare(a.created_at))
    .map((a) => ({
      id: a.id,
      status: a.status,
      rubric_version: a.rubric_version,
      created_at: a.created_at,
      completed_at: a.completed_at,
    }));
  res.json(list);
});

apiRouter.put("/assessments/:assessmentId/questionnaire", requireAuth, (req: AuthedRequest, res: Response) => {
  const user = req.user!;
  const assessment = assessmentForUser(req.params.assessmentId, user);
  const body = (req.body || {}) as Record<string, unknown>;
  const answers = body.answers;
  if (!Array.isArray(answers) || answers.length < 1 || answers.length > 40) {
    throw new ApiError(422, "SCHEMA_VALIDATION_FAILED", "Provide between 1 and 40 questionnaire answers.");
  }

  const seenIds = new Set<string>();
  const controlsById = new Map(
    store.getControlsByRubric(assessment.rubric_version, false).map((c) => [c.id, c]),
  );

  for (const item of answers) {
    if (!item || typeof item !== "object") {
      throw new ApiError(422, "SCHEMA_VALIDATION_FAILED", "Invalid answer item.");
    }
    const { control_id, status, evidence } = item as Record<string, unknown>;
    if (typeof control_id !== "string" || !VALID_STATUSES.has(status as StatusLiteral)) {
      throw new ApiError(422, "SCHEMA_VALIDATION_FAILED", "Invalid control_id or status.");
    }
    if (seenIds.has(control_id)) {
      throw new ApiError(422, "SCHEMA_VALIDATION_FAILED", "duplicate control_id in answers");
    }
    seenIds.add(control_id);
    if (evidence !== undefined && evidence !== null && (typeof evidence !== "string" || evidence.length > 2000)) {
      throw new ApiError(422, "SCHEMA_VALIDATION_FAILED", "Evidence note must be 2000 characters or fewer.");
    }
    const control = controlsById.get(control_id);
    if (!control) {
      throw new ApiError(422, "UNKNOWN_CONTROL", `Control ${control_id} is not part of this rubric.`);
    }
    upsertResponse(assessment, control, "questionnaire", status as StatusLiteral, {
      evidence: evidence ?? null,
    });
  }

  store.deleteScoresForAssessment(assessment.id);
  assessment.status = "draft";
  assessment.completed_at = null;
  res.json(store.serializeAssessment(assessment));
});

apiRouter.post("/assessments/:assessmentId/scan-upload", requireAuth, (req: AuthedRequest, res: Response) => {
  enforceScanUploadRateLimit(req);
  const user = req.user!;
  const assessment = assessmentForUser(req.params.assessmentId, user);
  try {
    const body = (req.body || {}) as Record<string, unknown>;
    const agentVersion = body.agent_version;
    const scannedAt = body.scanned_at;
    const checks = body.checks;

    if (typeof agentVersion !== "string" || !SEMVER_REGEX.test(agentVersion) || agentVersion.length > 40) {
      throw new ApiError(422, "SCHEMA_VALIDATION_FAILED", "agent_version must match semver format (e.g. 1.0.0).");
    }
    if (typeof scannedAt !== "string" || Number.isNaN(Date.parse(scannedAt))) {
      throw new ApiError(422, "SCHEMA_VALIDATION_FAILED", "scanned_at must be a valid ISO timestamp.");
    }
    const scannedMs = Date.parse(scannedAt);
    const nowMs = Date.now();
    if (scannedMs > nowMs + 5 * 60_000) {
      throw new ApiError(422, "SCHEMA_VALIDATION_FAILED", "scanned_at cannot be more than 5 minutes in the future.");
    }
    if (scannedMs < nowMs - 90 * 86_400_000) {
      throw new ApiError(422, "SCHEMA_VALIDATION_FAILED", "scanned_at cannot be older than 90 days.");
    }
    if (!checks || typeof checks !== "object" || Array.isArray(checks)) {
      throw new ApiError(422, "SCHEMA_VALIDATION_FAILED", "checks object is required.");
    }

    const c = checks as Record<string, unknown>;
    const boolOrNull = (val: unknown, name: string) => {
      if (val !== undefined && val !== null && typeof val !== "boolean") {
        throw new ApiError(422, "SCHEMA_VALIDATION_FAILED", `${name} must be a boolean or null.`);
      }
    };
    boolOrNull(c.edr_process_running, "edr_process_running");
    boolOrNull(c.firewall_enabled, "firewall_enabled");
    boolOrNull(c.backup_software_detected, "backup_software_detected");
    boolOrNull(c.mfa_policy_detected, "mfa_policy_detected");
    if (c.os_patch_age_days !== undefined && c.os_patch_age_days !== null) {
      if (
        typeof c.os_patch_age_days !== "number" ||
        !Number.isInteger(c.os_patch_age_days) ||
        c.os_patch_age_days < 0 ||
        c.os_patch_age_days > 3650
      ) {
        throw new ApiError(422, "SCHEMA_VALIDATION_FAILED", "os_patch_age_days must be an integer between 0 and 3650.");
      }
    }

    const scan: ScanUpload = {
      agent_version: agentVersion,
      scanned_at: new Date(scannedMs).toISOString(),
      checks: c as ScanUpload["checks"],
    };

    const written = applyScanResults(assessment, scan);
    if (written === 0) {
      throw new ApiError(422, "SCAN_NO_USABLE_CHECKS", "The scan did not include any determinable checks.");
    }
    store.deleteScoresForAssessment(assessment.id);
    assessment.status = "scanned";
    assessment.completed_at = null;
    store.metrics.scanUploads += 1;
    res.json(store.serializeAssessment(assessment));
  } catch (err) {
    store.metrics.scanUploadFailures += 1;
    throw err;
  }
});

apiRouter.post("/assessments/:assessmentId/run-local-scan", requireAuth, (req: AuthedRequest, res: Response) => {
  enforceScanUploadRateLimit(req);
  const user = req.user!;
  const assessment = assessmentForUser(req.params.assessmentId, user);
  const localScan = runLocalHostChecks();

  const scanPayload: ScanUpload = {
    agent_version: localScan.agent_version,
    scanned_at: localScan.scanned_at,
    checks: localScan.checks,
  };
  const written = applyScanResults(assessment, scanPayload);
  if (written > 0) {
    store.deleteScoresForAssessment(assessment.id);
    assessment.status = "scanned";
    assessment.completed_at = null;
    store.metrics.scanUploads += 1;
  }

  const evidence = buildEvidenceList(assessment);
  const controlsById = new Map(
    store.getControlsByRubric(assessment.rubric_version, false).map((c) => [c.id, c]),
  );
  const scanEvaluations = evidence
    .filter((entry) => controlsById.get(entry.control_id)?.scan_key)
    .map((entry) => {
      const control = controlsById.get(entry.control_id)!;
      const scanSource = entry.sources.scan;
      return {
        code: control.code,
        name: control.name,
        scan_key: control.scan_key,
        observed_status: scanSource?.status || "unknown",
        effective_status: entry.effective_status,
        raw_value: scanSource?.raw_value || null,
      };
    });

  res.json({
    assessment: store.serializeAssessment(assessment),
    scan: localScan,
    written_controls: written,
    evaluations: scanEvaluations,
  });
});

apiRouter.get("/siem/status", requireAuth, async (_req: AuthedRequest, res: Response, next: NextFunction) => {
  try {
    const cfg = getSiemConfig();
    const connector = getSiemConnector();
    let reachable = false;
    let coverage = null;
    let detections = null;

    if (connector) {
      const [cov, det] = await Promise.all([connector.agentCoverage(), connector.ransomwareDetections()]);
      reachable = cov !== null && det !== null;
      coverage = cov;
      detections = det;
    }

    res.json({
      provider: cfg.provider,
      scenario: cfg.provider === "mock" ? cfg.scenario : null,
      reachable,
      last_checked: new Date().toISOString(),
      preview: reachable
        ? {
            agent_coverage: coverage,
            ransomware_detections: detections,
          }
        : null,
    });
  } catch (err) {
    next(err);
  }
});

apiRouter.post("/siem/scenario", requireAuth, (req: AuthedRequest, res: Response) => {
  const cfg = getSiemConfig();
  if (cfg.provider !== "mock") {
    throw new ApiError(409, "SIEM_NOT_MOCK", "Scenario switching is only available when SIEM_PROVIDER=mock.");
  }
  const scenario = (req.body as Record<string, unknown>)?.scenario as MockSiemScenario;
  if (!VALID_SCENARIOS.has(scenario)) {
    throw new ApiError(422, "SCHEMA_VALIDATION_FAILED", "Scenario must be healthy, partial, empty, or down.");
  }
  setMockScenario(scenario);
  res.json({ provider: cfg.provider, scenario });
});

apiRouter.get("/siem/rules", requireAuth, (_req: AuthedRequest, res: Response) => {
  res.json({
    group: "rrat_ransomware",
    rules: loadSiemRules(),
  });
});

apiRouter.post("/siem/test-rules", requireAuth, (req: AuthedRequest, res: Response) => {
  const commandLine = (req.body as Record<string, unknown>)?.command_line;
  if (typeof commandLine !== "string" || commandLine.trim().length === 0 || commandLine.length > 1000) {
    throw new ApiError(422, "SCHEMA_VALIDATION_FAILED", "Provide a command_line string (1-1000 chars).");
  }
  res.json(testCommandAgainstRules(commandLine));
});

apiRouter.post("/assessments/:assessmentId/siem-sync", requireAuth, async (req: AuthedRequest, res: Response, next: NextFunction) => {
  try {
    const user = req.user!;
    enforceSiemSyncRateLimit(user.id);
    const assessment = assessmentForUser(req.params.assessmentId, user);
    const cfg = getSiemConfig();
    const connector = getSiemConnector();
    if (!connector) {
      throw new ApiError(409, "SIEM_DISABLED", "SIEM integration is disabled (SIEM_PROVIDER=none).");
    }

    const [coverage, detections] = await Promise.all([
      connector.agentCoverage(),
      connector.ransomwareDetections(),
    ]);

    if (!coverage || !detections) {
      throw new ApiError(
        502,
        "SIEM_UNAVAILABLE",
        "SIEM connector could not be reached or returned incomplete telemetry. No assessment data was modified.",
      );
    }

    const evaluations = [
      evaluateAgentCoverage(coverage),
      evaluateRansomwareDetections(detections),
    ];

    const controls = store.getControlsByRubric(assessment.rubric_version, false);
    const controlsBySiemKey = new Map(
      controls.filter((c) => c.siem_key).map((c) => [c.siem_key!, c]),
    );

    let written = 0;
    for (const evaluation of evaluations) {
      const control = controlsBySiemKey.get(evaluation.siem_key);
      if (!control) continue;
      upsertResponse(assessment, control, "siem", evaluation.status, {
        ...evaluation.raw_value,
        provider: cfg.provider,
        scenario: cfg.provider === "mock" ? cfg.scenario : undefined,
        summary: evaluation.summary,
      });
      written += 1;
    }

    store.deleteScoresForAssessment(assessment.id);
    assessment.status = "scanned";
    assessment.completed_at = null;
    store.metrics.siemSyncs += 1;

    res.json({
      provider: cfg.provider,
      scenario: cfg.provider === "mock" ? cfg.scenario : null,
      written_controls: written,
      evaluations,
      assessment: store.serializeAssessment(assessment),
      evidence: buildEvidenceList(assessment),
      progress: computeProgress(assessment),
    });
  } catch (err) {
    next(err);
  }
});

apiRouter.post("/assessments/:assessmentId/run-control-check", requireAuth, async (req: AuthedRequest, res: Response, next: NextFunction) => {
  try {
    const user = req.user!;
    const assessment = assessmentForUser(req.params.assessmentId, user);
    const controlId = (req.body as Record<string, unknown>)?.control_id;
    if (typeof controlId !== "string" || !controlId) {
      throw new ApiError(422, "SCHEMA_VALIDATION_FAILED", "control_id is required.");
    }
    const control = store.getControlsByRubric(assessment.rubric_version, false).find((c) => c.id === controlId);
    if (!control) {
      throw new ApiError(422, "UNKNOWN_CONTROL", `Control ${controlId} is not part of this rubric.`);
    }

    const ctx = await buildVerificationContext();
    const task = runControlVerificationTask(control.code, ctx);
    const cfg = getSiemConfig();

    if (control.siem_key) {
      if (!ctx.siemReachable) {
        throw new ApiError(
          502,
          "SIEM_UNAVAILABLE",
          "SIEM connector could not be reached. No SIEM control data was modified.",
        );
      }
      upsertResponse(assessment, control, "siem", task.status, {
        ...task.raw_value,
        provider: cfg.provider,
        scenario: cfg.provider === "mock" ? cfg.scenario : undefined,
        task_name: task.task_name,
        method: task.method,
        checks_run: task.checks_run,
        summary: task.summary,
      });
    } else if (
      control.scan_key &&
      ctx.hostScan.checks[control.scan_key as keyof typeof ctx.hostScan.checks] !== null &&
      ctx.hostScan.checks[control.scan_key as keyof typeof ctx.hostScan.checks] !== undefined
    ) {
      upsertResponse(assessment, control, "scan", task.status, {
        ...task.raw_value,
        agent_version: ctx.hostScan.agent_version,
        scanned_at: ctx.hostScan.scanned_at,
        task_name: task.task_name,
        method: task.method,
        checks_run: task.checks_run,
        summary: task.summary,
      });
    } else {
      upsertResponse(assessment, control, "questionnaire", task.status, {
        evidence: `[${task.task_name}] ${task.summary}`,
        task_name: task.task_name,
        method: task.method,
        checks_run: task.checks_run,
        summary: task.summary,
        auto_verified: true,
      });
    }

    store.deleteScoresForAssessment(assessment.id);
    if (assessment.status === "complete") {
      assessment.status = "scanned";
    }
    assessment.completed_at = null;

    res.json({
      task,
      assessment: store.serializeAssessment(assessment),
      evidence: buildEvidenceList(assessment),
      progress: computeProgress(assessment),
    });
  } catch (err) {
    next(err);
  }
});

apiRouter.post("/assessments/:assessmentId/run-all-checks", requireAuth, async (req: AuthedRequest, res: Response, next: NextFunction) => {
  try {
    const user = req.user!;
    const assessment = assessmentForUser(req.params.assessmentId, user);
    const controls = store.getControlsByRubric(assessment.rubric_version, false);
    const ctx = await buildVerificationContext();
    const cfg = getSiemConfig();

    const tasks = [];
    let written = 0;

    for (const control of controls) {
      const task = runControlVerificationTask(control.code, ctx);
      tasks.push(task);

      if (control.siem_key) {
        if (ctx.siemReachable) {
          upsertResponse(assessment, control, "siem", task.status, {
            ...task.raw_value,
            provider: cfg.provider,
            scenario: cfg.provider === "mock" ? cfg.scenario : undefined,
            task_name: task.task_name,
            method: task.method,
            checks_run: task.checks_run,
            summary: task.summary,
          });
          written += 1;
        }
        continue;
      }

      if (
        control.scan_key &&
        ctx.hostScan.checks[control.scan_key as keyof typeof ctx.hostScan.checks] !== null &&
        ctx.hostScan.checks[control.scan_key as keyof typeof ctx.hostScan.checks] !== undefined
      ) {
        upsertResponse(assessment, control, "scan", task.status, {
          ...task.raw_value,
          agent_version: ctx.hostScan.agent_version,
          scanned_at: ctx.hostScan.scanned_at,
          task_name: task.task_name,
          method: task.method,
          checks_run: task.checks_run,
          summary: task.summary,
        });
        written += 1;
        continue;
      }

      upsertResponse(assessment, control, "questionnaire", task.status, {
        evidence: `[${task.task_name}] ${task.summary}`,
        task_name: task.task_name,
        method: task.method,
        checks_run: task.checks_run,
        summary: task.summary,
        auto_verified: true,
      });
      written += 1;
    }

    store.deleteScoresForAssessment(assessment.id);
    assessment.status = "scanned";
    assessment.completed_at = null;

    res.json({
      siem_reachable: ctx.siemReachable,
      provider: cfg.provider,
      scenario: cfg.provider === "mock" ? cfg.scenario : null,
      written_controls: written,
      tasks,
      assessment: store.serializeAssessment(assessment),
      evidence: buildEvidenceList(assessment),
      progress: computeProgress(assessment),
    });
  } catch (err) {
    next(err);
  }
});

apiRouter.post("/assessments/:assessmentId/score", requireAuth, (req: AuthedRequest, res: Response) => {
  const user = req.user!;
  const assessment = assessmentForUser(req.params.assessmentId, user);
  const progress = computeProgress(assessment);
  if (progress.missing_codes.length > 0) {
    throw new ApiError(
      422,
      "ASSESSMENT_INCOMPLETE",
      "Answer every control before scoring this assessment.",
      progress.missing_codes,
    );
  }
  const scores = computeAssessmentScores(assessment);
  store.metrics.scoresComputed += 1;
  res.json({
    assessment_id: assessment.id,
    overall_score: scores.length ? scores[0].overall_score : 0,
    maturity_level: scores.length ? scores[0].maturity_level : "Initial",
    categories: scores.map((score) => ({
      category: score.category,
      score: score.score,
      overall_score: score.overall_score,
      maturity_level: score.maturity_level,
      computed_at: score.computed_at,
    })),
  });
});

apiRouter.get("/assessments/:assessmentId/progress", requireAuth, (req: AuthedRequest, res: Response) => {
  const assessment = assessmentForUser(req.params.assessmentId, req.user!);
  res.json(computeProgress(assessment));
});

apiRouter.get("/assessments/:assessmentId/evidence", requireAuth, (req: AuthedRequest, res: Response) => {
  const assessment = assessmentForUser(req.params.assessmentId, req.user!);
  res.json(buildEvidenceList(assessment));
});

apiRouter.get("/assessments/:assessmentId", requireAuth, (req: AuthedRequest, res: Response) => {
  const assessment = assessmentForUser(req.params.assessmentId, req.user!);
  res.json(store.serializeAssessment(assessment));
});

apiRouter.get("/assessments/:assessmentId/report", requireAuth, (req: AuthedRequest, res: Response) => {
  const assessment = assessmentForUser(req.params.assessmentId, req.user!);
  const scores = store.getScoresForAssessment(assessment.id);
  if (scores.length === 0) {
    throw new ApiError(409, "ASSESSMENT_NOT_SCORED", "Score this assessment before downloading its report.");
  }
  const organization = store.organizations.get(assessment.org_id);
  if (!organization) {
    throw new ApiError(404, "ORG_NOT_FOUND", "Organization not found.");
  }
  const controls = store.getControlsByRubric(assessment.rubric_version, true);
  const responses = store.getResponsesForAssessment(assessment.id);
  const pdf = buildAssessmentReportPdf(organization, assessment, scores, controls, responses);

  res.setHeader("Content-Type", "application/pdf");
  res.setHeader("Content-Disposition", `attachment; filename="assessment-${assessment.id}.pdf"`);
  res.send(pdf);
});

apiRouter.get("/organizations/:organizationId/trend", requireAuth, (req: AuthedRequest, res: Response) => {
  const user = req.user!;
  const orgId = req.params.organizationId;
  if (orgId !== user.org_id) {
    throw new ApiError(403, "ORG_ACCESS_DENIED", "You can only view your organization's trend.");
  }
  const assessments = Array.from(store.assessments.values())
    .filter((a) => a.org_id === orgId && a.status === "complete")
    .sort((a, b) => {
      const aKey = a.completed_at || a.created_at;
      const bKey = b.completed_at || b.created_at;
      return aKey.localeCompare(bKey);
    });

  const trend = [];
  for (const assessment of assessments) {
    const scores = store.getScoresForAssessment(assessment.id);
    if (!scores.length) continue;
    trend.push({
      assessment_id: assessment.id,
      completed_at: assessment.completed_at,
      created_at: assessment.created_at,
      overall_score: scores[0].overall_score,
      maturity_level: scores[0].maturity_level,
    });
  }
  res.json(trend);
});

apiRouter.get("/metrics", (req: Request, res: Response) => {
  const metricsToken = process.env.METRICS_TOKEN;
  if (process.env.ENVIRONMENT === "production" && !metricsToken) {
    throw new ApiError(404, "NOT_FOUND", "Metrics endpoint is disabled.");
  }
  if (metricsToken) {
    const authHeader = req.headers.authorization || "";
    if (authHeader !== `Bearer ${metricsToken}`) {
      throw new ApiError(401, "AUTH_REQUIRED", "Valid metrics bearer token required.");
    }
  }
  const lines = [
    `rrat_assessments_created_total ${store.metrics.assessmentsCreated}`,
    `rrat_scan_uploads_total ${store.metrics.scanUploads}`,
    `rrat_scan_upload_failures_total ${store.metrics.scanUploadFailures}`,
    `rrat_siem_syncs_total ${store.metrics.siemSyncs}`,
    `rrat_scores_computed_total ${store.metrics.scoresComputed}`,
  ];
  res.setHeader("Content-Type", "text/plain; version=0.0.4; charset=utf-8");
  res.send(`${lines.join("\n")}\n`);
});
