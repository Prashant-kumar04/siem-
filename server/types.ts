export type StatusLiteral = "met" | "partial" | "not_met";
export type SourceLiteral = "questionnaire" | "scan" | "siem";
export type CategoryLiteral = "prevent" | "detect" | "respond" | "recover";
export type SiemProvider = "none" | "mock" | "wazuh";
export type MockSiemScenario = "healthy" | "partial" | "empty" | "down";

export interface Organization {
  id: string;
  name: string;
  industry: string;
  size: string;
  created_at: string;
}

export interface User {
  id: string;
  org_id: string;
  email: string;
  password_hash: string;
  role: string;
  created_at: string;
}

export interface ControlDefinition {
  id: string;
  code: string;
  rubric_version: string;
  category: CategoryLiteral;
  name: string;
  description: string;
  remediation: string;
  weight: number;
  check_method: string;
  questionnaire_prompt: string;
  scan_key: string | null;
  siem_key: string | null;
}

export interface ControlResponse {
  id: number;
  assessment_id: string;
  control_id: string;
  source: SourceLiteral;
  status: StatusLiteral;
  raw_value: unknown;
  created_at: string;
  updated_at: string;
}

export interface ScoreResult {
  id: number;
  assessment_id: string;
  category: CategoryLiteral;
  score: number;
  overall_score: number;
  maturity_level: string;
  computed_at: string;
}

export interface Assessment {
  id: string;
  org_id: string;
  created_by_id: string;
  status: string;
  rubric_version: string;
  created_at: string;
  completed_at: string | null;
}

export interface ScanChecks {
  edr_process_running?: boolean | null;
  os_patch_age_days?: number | null;
  firewall_enabled?: boolean | null;
  backup_software_detected?: boolean | null;
  mfa_policy_detected?: boolean | null;
}

export interface ScanUpload {
  agent_version: string;
  scanned_at: string;
  checks: ScanChecks;
}
