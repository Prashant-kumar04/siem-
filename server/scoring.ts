import { store } from "./store.js";
import {
  Assessment,
  CategoryLiteral,
  ControlDefinition,
  ControlResponse,
  ScanUpload,
  ScoreResult,
  SourceLiteral,
  StatusLiteral,
} from "./types.js";

const STATUS_VALUES: Record<StatusLiteral, number> = {
  met: 1.0,
  partial: 0.5,
  not_met: 0.0,
};

export const CATEGORIES: CategoryLiteral[] = ["prevent", "detect", "respond", "recover"];
const HEURISTIC_SCAN_KEYS = new Set(["edr_process_running", "backup_software_detected"]);

export interface WeightedResponse {
  weight: number;
  status: number;
  category: string;
}

export function computeWeightedScore(responses: WeightedResponse[]): number {
  const totalWeight = responses.reduce((sum, response) => sum + Math.max(response.weight, 0), 0);
  if (totalWeight === 0) return 0.0;
  const earned = responses.reduce(
    (sum, response) => sum + Math.max(response.weight, 0) * Math.min(Math.max(response.status, 0), 1),
    0,
  );
  return Math.round((earned / totalWeight) * 10000) / 100;
}

export function maturityLevel(score: number): string {
  if (score <= 20) return "Initial";
  if (score <= 40) return "Developing";
  if (score <= 60) return "Defined";
  if (score <= 80) return "Managed";
  return "Optimized";
}

function responseValue(status: StatusLiteral | undefined | null): number {
  if (!status) return 0.0;
  return STATUS_VALUES[status] ?? 0.0;
}

export function effectiveResponse(
  control: ControlDefinition,
  bySource: Partial<Record<SourceLiteral, ControlResponse>>,
): [ControlResponse | null, SourceLiteral | null, boolean] {
  const questionnaire = bySource.questionnaire ?? null;
  const scan = bySource.scan ?? null;
  const siem = bySource.siem ?? null;

  if (siem) {
    return [siem, "siem", Boolean(questionnaire && questionnaire.status !== siem.status)];
  }
  if (scan && control.scan_key && HEURISTIC_SCAN_KEYS.has(control.scan_key)) {
    return [
      questionnaire || scan,
      questionnaire ? "questionnaire" : "scan",
      Boolean(questionnaire && questionnaire.status !== scan.status),
    ];
  }
  if (scan) {
    return [scan, "scan", Boolean(questionnaire && questionnaire.status !== scan.status)];
  }
  return [questionnaire, questionnaire ? "questionnaire" : null, false];
}

function scanStatusForControl(
  control: ControlDefinition,
  scan: ScanUpload,
): [StatusLiteral, Record<string, unknown>] | null {
  const checks = scan.checks;
  if (control.scan_key === "edr_process_running") {
    if (checks.edr_process_running === undefined || checks.edr_process_running === null) return null;
    return [checks.edr_process_running ? "met" : "not_met", { edr_process_running: checks.edr_process_running }];
  }
  if (control.scan_key === "firewall_enabled") {
    if (checks.firewall_enabled === undefined || checks.firewall_enabled === null) return null;
    return [checks.firewall_enabled ? "met" : "not_met", { firewall_enabled: checks.firewall_enabled }];
  }
  if (control.scan_key === "backup_software_detected") {
    if (checks.backup_software_detected === undefined || checks.backup_software_detected === null) return null;
    const status: StatusLiteral = checks.backup_software_detected ? "partial" : "not_met";
    return [status, { backup_software_detected: checks.backup_software_detected }];
  }
  if (control.scan_key === "mfa_policy_detected") {
    return null;
  }
  if (control.scan_key === "os_patch_age_days") {
    if (checks.os_patch_age_days === undefined || checks.os_patch_age_days === null) return null;
    let status: StatusLiteral;
    if (checks.os_patch_age_days <= 30) {
      status = "met";
    } else if (checks.os_patch_age_days <= 60) {
      status = "partial";
    } else {
      status = "not_met";
    }
    return [status, { os_patch_age_days: checks.os_patch_age_days }];
  }
  return null;
}

export function upsertResponse(
  assessment: Assessment,
  control: ControlDefinition,
  source: SourceLiteral,
  status: StatusLiteral,
  rawValue: unknown,
): ControlResponse {
  const key = `${assessment.id}:${control.id}:${source}`;
  const now = new Date().toISOString();
  const existing = store.responses.get(key);
  if (existing) {
    existing.status = status;
    existing.raw_value = rawValue;
    existing.updated_at = now;
    return existing;
  }
  const response: ControlResponse = {
    id: store.nextResponseId++,
    assessment_id: assessment.id,
    control_id: control.id,
    source,
    status,
    raw_value: rawValue,
    created_at: now,
    updated_at: now,
  };
  store.responses.set(key, response);
  return response;
}

export function applyScanResults(assessment: Assessment, scan: ScanUpload): number {
  const controls = store.getControlsByRubric(assessment.rubric_version, false);
  let written = 0;
  for (const control of controls) {
    const result = scanStatusForControl(control, scan);
    if (!result) continue;
    const [responseStatus, rawValue] = result;
    upsertResponse(assessment, control, "scan", responseStatus, {
      ...rawValue,
      agent_version: scan.agent_version,
      scanned_at: scan.scanned_at,
    });
    written += 1;
  }
  return written;
}

export function computeAssessmentScores(assessment: Assessment): ScoreResult[] {
  const controls = store.getControlsByRubric(assessment.rubric_version, false);
  const responses = store.getResponsesForAssessment(assessment.id);
  const byControlSource = new Map<string, Partial<Record<SourceLiteral, ControlResponse>>>();
  for (const response of responses) {
    const entry = byControlSource.get(response.control_id) || {};
    entry[response.source] = response;
    byControlSource.set(response.control_id, entry);
  }

  const weighted: WeightedResponse[] = controls.map((control) => {
    const [chosen] = effectiveResponse(control, byControlSource.get(control.id) || {});
    return {
      weight: control.weight,
      status: responseValue(chosen?.status),
      category: control.category,
    };
  });

  const overall = computeWeightedScore(weighted);
  const maturity = maturityLevel(overall);
  const now = new Date().toISOString();

  store.deleteScoresForAssessment(assessment.id);
  const scoreRows: ScoreResult[] = [];
  for (const category of CATEGORIES) {
    const categoryScore = computeWeightedScore(weighted.filter((item) => item.category === category));
    const row: ScoreResult = {
      id: store.nextScoreId++,
      assessment_id: assessment.id,
      category,
      score: categoryScore,
      overall_score: overall,
      maturity_level: maturity,
      computed_at: now,
    };
    store.scores.set(`${assessment.id}:${category}`, row);
    scoreRows.push(row);
  }

  assessment.status = "complete";
  assessment.completed_at = now;
  return scoreRows;
}
