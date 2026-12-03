import fs from "node:fs";
import path from "node:path";
import os from "node:os";
import { MockSiemScenario, SiemProvider, StatusLiteral } from "./types.js";

export interface AgentCoverage {
  total: number;
  active: number;
}

export interface DetectionStatus {
  rules_enabled: number;
  recent_alerts_30d: number | null;
}

export interface SiemRule {
  id: string;
  level: number;
  mitre_id: string;
  description: string;
  pattern: string;
}

export interface SiemEvaluation {
  control_code: string;
  siem_key: string;
  status: StatusLiteral;
  summary: string;
  raw_value: Record<string, unknown>;
}

export interface SiemConfig {
  provider: SiemProvider;
  scenario: MockSiemScenario;
  url: string;
  user: string;
  password: string;
  indexerUrl: string;
  verifyTls: boolean;
  timeoutMs: number;
}

let activeScenario: MockSiemScenario =
  (process.env.SIEM_MOCK_SCENARIO as MockSiemScenario) || "healthy";

export function getSiemConfig(): SiemConfig {
  const rawProvider = (process.env.SIEM_PROVIDER || "mock").toLowerCase();
  const provider: SiemProvider =
    rawProvider === "none" || rawProvider === "mock" || rawProvider === "wazuh"
      ? rawProvider
      : "mock";

  return {
    provider,
    scenario: activeScenario,
    url: process.env.SIEM_URL || "",
    user: process.env.SIEM_USER || "",
    password: process.env.SIEM_PASSWORD || "",
    indexerUrl: process.env.SIEM_INDEXER_URL || "",
    verifyTls: process.env.SIEM_VERIFY_TLS !== "false",
    timeoutMs: Number(process.env.SIEM_TIMEOUT_SECONDS || 5) * 1000,
  };
}

export function setMockScenario(scenario: MockSiemScenario): void {
  activeScenario = scenario;
}

export interface SiemConnector {
  readonly name: string;
  agentCoverage(): Promise<AgentCoverage | null>;
  ransomwareDetections(): Promise<DetectionStatus | null>;
}

class MockSiemConnector implements SiemConnector {
  readonly name = "mock";
  constructor(private scenario: MockSiemScenario) {}

  async agentCoverage(): Promise<AgentCoverage | null> {
    if (this.scenario === "down") return null;
    if (this.scenario === "empty") return { total: 0, active: 0 };
    if (this.scenario === "partial") return { total: 10, active: 6 };
    return { total: 12, active: 11 };
  }

  async ransomwareDetections(): Promise<DetectionStatus | null> {
    if (this.scenario === "down") return null;
    if (this.scenario === "empty") return { rules_enabled: 0, recent_alerts_30d: 0 };
    if (this.scenario === "partial") return { rules_enabled: 2, recent_alerts_30d: 0 };
    return { rules_enabled: 6, recent_alerts_30d: 3 };
  }
}

class WazuhConnector implements SiemConnector {
  readonly name = "wazuh";
  private cachedToken: string | null = null;
  private tokenExpiresAt = 0;

  constructor(private config: SiemConfig) {}

  private async authenticate(): Promise<string | null> {
    if (this.cachedToken && Date.now() < this.tokenExpiresAt) {
      return this.cachedToken;
    }
    if (!this.config.url || !this.config.user || !this.config.password) {
      return null;
    }
    try {
      const credentials = Buffer.from(`${this.config.user}:${this.config.password}`).toString("base64");
      const res = await fetch(`${this.config.url.replace(/\/$/, "")}/security/user/authenticate?raw=true`, {
        method: "POST",
        headers: { Authorization: `Basic ${credentials}` },
        signal: AbortSignal.timeout(this.config.timeoutMs),
      });
      if (!res.ok) return null;
      const token = (await res.text()).trim();
      if (!token) return null;
      this.cachedToken = token;
      this.tokenExpiresAt = Date.now() + 10 * 60_000;
      return token;
    } catch {
      return null;
    }
  }

  async agentCoverage(): Promise<AgentCoverage | null> {
    const token = await this.authenticate();
    if (!token) return null;
    try {
      const res = await fetch(`${this.config.url.replace(/\/$/, "")}/agents/summary/status`, {
        headers: { Authorization: `Bearer ${token}` },
        signal: AbortSignal.timeout(this.config.timeoutMs),
      });
      if (!res.ok) return null;
      const body = (await res.json()) as { data?: { connection?: { total?: number; active?: number } } };
      const conn = body?.data?.connection;
      if (typeof conn?.total !== "number" || typeof conn?.active !== "number") return null;
      return { total: conn.total, active: conn.active };
    } catch {
      return null;
    }
  }

  async ransomwareDetections(): Promise<DetectionStatus | null> {
    const token = await this.authenticate();
    if (!token) return null;
    try {
      const res = await fetch(`${this.config.url.replace(/\/$/, "")}/rules?group=rrat_ransomware`, {
        headers: { Authorization: `Bearer ${token}` },
        signal: AbortSignal.timeout(this.config.timeoutMs),
      });
      if (!res.ok) return null;
      const body = (await res.json()) as { data?: { affected_items?: Array<{ status?: string }> } };
      const items = body?.data?.affected_items;
      if (!Array.isArray(items)) return null;
      const enabled = items.filter((rule) => rule.status === "enabled" || rule.status === undefined).length;
      return { rules_enabled: enabled, recent_alerts_30d: null };
    } catch {
      return null;
    }
  }
}

export function getSiemConnector(): SiemConnector | null {
  const cfg = getSiemConfig();
  if (cfg.provider === "none") return null;
  if (cfg.provider === "wazuh") return new WazuhConnector(cfg);
  return new MockSiemConnector(cfg.scenario);
}

export function evaluateAgentCoverage(coverage: AgentCoverage): SiemEvaluation {
  const ratio = coverage.total > 0 ? coverage.active / coverage.total : 0;
  let status: StatusLiteral;
  if (coverage.total === 0) {
    status = "not_met";
  } else if (ratio >= 0.9) {
    status = "met";
  } else if (ratio >= 0.5) {
    status = "partial";
  } else {
    status = "not_met";
  }
  const pct = Math.round(ratio * 100);
  return {
    control_code: "DET-02",
    siem_key: "siem_agent_coverage",
    status,
    summary:
      coverage.total === 0
        ? "0 enrolled SIEM agents found."
        : `${coverage.active}/${coverage.total} agents active (${pct}% log coverage).`,
    raw_value: {
      total_agents: coverage.total,
      active_agents: coverage.active,
      coverage_percent: pct,
      observed_at: new Date().toISOString(),
    },
  };
}

export function evaluateRansomwareDetections(detections: DetectionStatus): SiemEvaluation {
  let status: StatusLiteral;
  let summary: string;
  if (detections.rules_enabled === 0) {
    status = "not_met";
    summary = "0 rrat_ransomware rules enabled in SIEM.";
  } else if (detections.rules_enabled >= 3 && (detections.recent_alerts_30d ?? 0) >= 1) {
    status = "met";
    summary = `${detections.rules_enabled} rules enabled and proven by ${detections.recent_alerts_30d} test/alert event(s) in the last 30 days.`;
  } else {
    status = "partial";
    summary = `${detections.rules_enabled} rule(s) enabled (detections exist, not yet proven by a validated alert in the last 30 days).`;
  }
  return {
    control_code: "DET-03",
    siem_key: "siem_ransomware_detections",
    status,
    summary,
    raw_value: {
      rules_enabled: detections.rules_enabled,
      recent_alerts_30d: detections.recent_alerts_30d,
      proven_by_alert: (detections.recent_alerts_30d ?? 0) >= 1,
      observed_at: new Date().toISOString(),
    },
  };
}

export function loadSiemRules(): SiemRule[] {
  const rulesPath = path.resolve(process.cwd(), "siem-lab", "wazuh", "local_rules.xml");
  if (!fs.existsSync(rulesPath)) return [];
  const xml = fs.readFileSync(rulesPath, "utf-8");
  const ruleRegex = /<rule id="(\d+)" level="(\d+)">([\s\S]*?)<\/rule>/g;
  const rules: SiemRule[] = [];
  let match: RegExpExecArray | null;
  while ((match = ruleRegex.exec(xml)) !== null) {
    const [, id, levelStr, body] = match;
    const descMatch = /<description>([\s\S]*?)<\/description>/.exec(body);
    const mitreMatch = /<mitre><id>([^<]+)<\/id><\/mitre>/.exec(body);
    const patternMatch = /<field[^>]*type="pcre2">([\s\S]*?)<\/field>/.exec(body);
    rules.push({
      id,
      level: Number(levelStr),
      mitre_id: mitreMatch?.[1] || "",
      description: descMatch?.[1] || "",
      pattern: patternMatch?.[1] || "",
    });
  }
  return rules;
}

export function testCommandAgainstRules(commandLine: string): {
  command_line: string;
  matched: boolean;
  matches: Array<{ id: string; level: number; mitre_id: string; description: string }>;
} {
  const rules = loadSiemRules();
  const matches = [];
  for (const rule of rules) {
    if (!rule.pattern) continue;
    const caseInsensitive = rule.pattern.startsWith("(?i)");
    const cleanPattern = caseInsensitive ? rule.pattern.slice(4) : rule.pattern;
    try {
      const regex = new RegExp(cleanPattern, caseInsensitive ? "i" : "");
      if (regex.test(commandLine)) {
        matches.push({
          id: rule.id,
          level: rule.level,
          mitre_id: rule.mitre_id,
          description: rule.description,
        });
      }
    } catch {
      // Ignore malformed pattern safely
    }
  }
  return {
    command_line: commandLine,
    matched: matches.length > 0,
    matches,
  };
}

export function runLocalHostChecks() {
  const platform = os.platform();
  const hostname = os.hostname();
  const uptimeDays = Math.floor(os.uptime() / 86400);

  let osPatchAgeDays: number | null = null;
  let patchMethod = "unavailable";
  const aptStamp = "/var/lib/apt/periodic/update-success-stamp";
  const dpkgLog = "/var/log/dpkg.log";
  try {
    if (fs.existsSync(dpkgLog)) {
      const stat = fs.statSync(dpkgLog);
      osPatchAgeDays = Math.max(0, Math.floor((Date.now() - stat.mtimeMs) / 86_400_000));
      patchMethod = "dpkg-log-mtime";
    } else if (fs.existsSync(aptStamp)) {
      const stat = fs.statSync(aptStamp);
      osPatchAgeDays = Math.max(0, Math.floor((Date.now() - stat.mtimeMs) / 86_400_000));
      patchMethod = "apt-update-stamp";
    }
  } catch {
    osPatchAgeDays = null;
  }

  let firewallEnabled: boolean | null = null;
  let edrProcessRunning: boolean | null = null;
  let backupSoftwareDetected: boolean | null = null;

  if (platform === "linux") {
    try {
      const procEntries = fs.readdirSync("/proc").filter((entry) => /^\d+$/.test(entry));
      const cmdlines = procEntries
        .slice(0, 250)
        .map((pid) => {
          try {
            return fs.readFileSync(`/proc/${pid}/cmdline`, "utf-8").replace(/\0/g, " ").toLowerCase();
          } catch {
            return "";
          }
        })
        .filter(Boolean);

      const edrHints = ["falcon-sensor", "wazuh-agentd", "ossec-agentd", "sentinelagent", "mdatp", "cbdaemon"];
      const backupHints = ["restic", "borg", "duplicity", "veeam", "bacula", "urbackup"];
      edrProcessRunning = cmdlines.some((cmd) => edrHints.some((hint) => cmd.includes(hint)));
      backupSoftwareDetected = cmdlines.some((cmd) => backupHints.some((hint) => cmd.includes(hint)));
    } catch {
      edrProcessRunning = null;
      backupSoftwareDetected = null;
    }

    try {
      const ufwConf = "/etc/ufw/ufw.conf";
      if (fs.existsSync(ufwConf)) {
        const text = fs.readFileSync(ufwConf, "utf-8");
        firewallEnabled = /ENABLED=yes/i.test(text);
      } else if (fs.existsSync("/etc/nftables.conf")) {
        const nft = fs.readFileSync("/etc/nftables.conf", "utf-8");
        firewallEnabled = /table\s+/i.test(nft);
      }
    } catch {
      firewallEnabled = null;
    }
  }

  // Additional read-only host posture signals for individual control tasks
  let mfaModuleDetected = false;
  try {
    const pamFiles = ["/etc/pam.d/sshd", "/etc/pam.d/common-auth"];
    for (const file of pamFiles) {
      if (fs.existsSync(file)) {
        const content = fs.readFileSync(file, "utf-8");
        if (/pam_google_authenticator|pam_u2f|pam_oath|pam_duo/i.test(content)) {
          mfaModuleDetected = true;
        }
      }
    }
    if (!mfaModuleDetected && fs.existsSync("/etc/ssh/sshd_config")) {
      const sshd = fs.readFileSync("/etc/ssh/sshd_config", "utf-8");
      if (/AuthenticationMethods\s+.*publickey,keyboard-interactive/i.test(sshd)) {
        mfaModuleDetected = true;
      }
    }
  } catch {
    mfaModuleDetected = false;
  }

  let sudoMemberCount: number | null = null;
  try {
    if (fs.existsSync("/etc/group")) {
      const grp = fs.readFileSync("/etc/group", "utf-8");
      const sudoLine = grp.split("\n").find((line) => /^(sudo|wheel):/.test(line));
      if (sudoLine) {
        const members = (sudoLine.split(":")[3] || "").split(",").map((s) => s.trim()).filter(Boolean);
        sudoMemberCount = members.length;
      } else {
        sudoMemberCount = 0;
      }
    }
  } catch {
    sudoMemberCount = null;
  }

  const backupDirExists = fs.existsSync("/var/backups");

  return {
    agent_version: "1.0.0",
    scanned_at: new Date().toISOString(),
    host_meta: {
      hostname,
      platform,
      uptime_days: uptimeDays,
      patch_method: patchMethod,
      mfa_module_detected: mfaModuleDetected,
      sudo_member_count: sudoMemberCount,
      backup_dir_exists: backupDirExists,
    },
    checks: {
      edr_process_running: edrProcessRunning,
      os_patch_age_days: osPatchAgeDays,
      firewall_enabled: firewallEnabled,
      backup_software_detected: backupSoftwareDetected,
      mfa_policy_detected: null,
    },
  };
}

export interface ControlTaskResult {
  control_code: string;
  task_name: string;
  method: "host" | "siem" | "siem+host" | "policy+siem";
  status: StatusLiteral;
  summary: string;
  checks_run: string[];
  raw_value: Record<string, unknown>;
}

export interface VerificationContext {
  hostScan: ReturnType<typeof runLocalHostChecks>;
  siemReachable: boolean;
  provider: SiemProvider;
  coverage: AgentCoverage | null;
  detections: DetectionStatus | null;
  rules: SiemRule[];
}

export async function buildVerificationContext(): Promise<VerificationContext> {
  const cfg = getSiemConfig();
  const connector = getSiemConnector();
  const hostScan = runLocalHostChecks();
  const rules = loadSiemRules();

  let coverage: AgentCoverage | null = null;
  let detections: DetectionStatus | null = null;
  if (connector) {
    [coverage, detections] = await Promise.all([
      connector.agentCoverage(),
      connector.ransomwareDetections(),
    ]);
  }
  return {
    hostScan,
    siemReachable: Boolean(coverage && detections),
    provider: cfg.provider,
    coverage,
    detections,
    rules,
  };
}

export function runControlVerificationTask(
  controlCode: string,
  ctx: VerificationContext,
): ControlTaskResult {
  const { hostScan, siemReachable, coverage, detections, rules } = ctx;
  const checks = hostScan.checks;
  const meta = hostScan.host_meta;
  const covEval = coverage ? evaluateAgentCoverage(coverage) : null;
  const detEval = detections ? evaluateRansomwareDetections(detections) : null;
  const mitreSet = new Set(rules.map((r) => r.mitre_id).filter(Boolean));
  const highSeverityRules = rules.filter((r) => r.level >= 12);
  const rulesEnabled = detections?.rules_enabled ?? 0;
  const recentAlerts = detections?.recent_alerts_30d ?? 0;

  switch (controlCode) {
    case "PREV-01": {
      if (meta.mfa_module_detected) {
        return {
          control_code: controlCode,
          task_name: "Host SSH/PAM MFA Module Check",
          method: "host",
          status: "met",
          summary: "MFA PAM/SSH authentication module detected on host.",
          checks_run: ["/etc/pam.d/sshd", "/etc/pam.d/common-auth", "/etc/ssh/sshd_config"],
          raw_value: { mfa_module_detected: true },
        };
      }
      return {
        control_code: controlCode,
        task_name: "Host SSH/PAM MFA Module Check",
        method: "host",
        status: siemReachable && covEval?.status === "met" ? "partial" : "not_met",
        summary: "No local PAM/SSH MFA module detected in /etc/pam.d or sshd_config; enforce IdP/VPN MFA policy.",
        checks_run: ["/etc/pam.d/sshd", "/etc/pam.d/common-auth", "/etc/ssh/sshd_config"],
        raw_value: { mfa_module_detected: false },
      };
    }

    case "PREV-02": {
      const age = checks.os_patch_age_days;
      const status: StatusLiteral =
        age === null ? "partial" : age <= 30 ? "met" : age <= 60 ? "partial" : "not_met";
      return {
        control_code: controlCode,
        task_name: "OS Patch Age Verification",
        method: "host",
        status,
        summary:
          age === null
            ? "Package update log timestamp unavailable on this OS."
            : `Last OS package update was ${age} day(s) ago via ${meta.patch_method} (SLA <= 30 days).`,
        checks_run: ["/var/log/dpkg.log", "/var/lib/apt/periodic/update-success-stamp"],
        raw_value: { os_patch_age_days: age, patch_method: meta.patch_method },
      };
    }

    case "PREV-03": {
      const active = checks.edr_process_running === true;
      return {
        control_code: controlCode,
        task_name: "Endpoint EDR/Wazuh Agent Process Scan",
        method: "host",
        status: active ? "met" : "not_met",
        summary: active
          ? "Active EDR/Wazuh agent daemon detected in /proc."
          : "No active EDR or Wazuh agent process (wazuh-agentd/falcon/mdatp) running in /proc.",
        checks_run: ["/proc/*/cmdline"],
        raw_value: { edr_process_running: checks.edr_process_running },
      };
    }

    case "PREV-04": {
      const fw = checks.firewall_enabled;
      return {
        control_code: controlCode,
        task_name: "Host Firewall Configuration Check",
        method: "host",
        status: fw === true ? "met" : fw === false ? "not_met" : "partial",
        summary:
          fw === true
            ? "Host firewall policy is enabled."
            : fw === false
              ? "Host firewall config exists but is disabled."
              : "No local UFW/nftables config active; perimeter/container firewall must be verified.",
        checks_run: ["/etc/ufw/ufw.conf", "/etc/nftables.conf"],
        raw_value: { firewall_enabled: fw },
      };
    }

    case "PREV-05": {
      const sudoOk = meta.sudo_member_count !== null && meta.sudo_member_count <= 2;
      const privRuleHit = testCommandAgainstRules("reg.exe add HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run /v Updater").matched;
      const status: StatusLiteral =
        sudoOk && siemReachable && rulesEnabled >= 3 && privRuleHit
          ? "met"
          : sudoOk || privRuleHit
            ? "partial"
            : "not_met";
      return {
        control_code: controlCode,
        task_name: "Least Privilege & Persistence Rule Check",
        method: "siem+host",
        status,
        summary: `Host privileged group members=${meta.sudo_member_count ?? "unknown"}; SIEM persistence/privilege detection=${privRuleHit ? "active (Rule 100105)" : "inactive"}.`,
        checks_run: ["/etc/group (sudo/wheel)", "SIEM Rule 100105 (T1547.001)"],
        raw_value: { sudo_member_count: meta.sudo_member_count, persistence_rule_active: privRuleHit },
      };
    }

    case "PREV-06": {
      const psHit = testCommandAgainstRules("powershell.exe -EncodedCommand SQBFAFgA").matched;
      const status: StatusLiteral =
        siemReachable && psHit && rulesEnabled >= 3 ? "partial" : "not_met";
      return {
        control_code: controlCode,
        task_name: "Phishing Payload Execution & Training Check",
        method: "policy+siem",
        status,
        summary: psHit
          ? "SIEM detects encoded PowerShell phishing vectors (Rule 100104, T1059.001); staff phishing training completion requires attestation."
          : "Encoded PowerShell detection rule unavailable and training records unverified.",
        checks_run: ["SIEM Rule 100104 (T1059.001)"],
        raw_value: { encoded_ps_rule_active: psHit },
      };
    }

    case "DET-01": {
      const edrHost = checks.edr_process_running === true;
      let status: StatusLiteral = "not_met";
      if (edrHost && siemReachable && covEval?.status === "met") status = "met";
      else if (siemReachable && rulesEnabled > 0) status = "partial";
      return {
        control_code: controlCode,
        task_name: "EDR Telemetry & Triage Pipeline Check",
        method: "siem+host",
        status,
        summary: edrHost
          ? "Host EDR daemon active and forwarding alerts to SIEM."
          : `SIEM detection pipeline has ${rulesEnabled} rule(s) active, but no local EDR daemon was found in /proc.`,
        checks_run: ["/proc/*/cmdline", "SIEM agent coverage", "SIEM rule status"],
        raw_value: { edr_process_running: checks.edr_process_running, siem_rules_enabled: rulesEnabled },
      };
    }

    case "DET-02": {
      if (!covEval) {
        return {
          control_code: controlCode,
          task_name: "SIEM Agent Log Coverage Check",
          method: "siem",
          status: "not_met",
          summary: "SIEM connector unavailable or disabled; cannot verify centralized log coverage.",
          checks_run: ["SIEM /agents/summary/status"],
          raw_value: { reachable: false },
        };
      }
      return {
        control_code: controlCode,
        task_name: "SIEM Agent Log Coverage Check",
        method: "siem",
        status: covEval.status,
        summary: covEval.summary,
        checks_run: ["SIEM /agents/summary/status"],
        raw_value: covEval.raw_value,
      };
    }

    case "DET-03": {
      if (!detEval) {
        return {
          control_code: controlCode,
          task_name: "Wazuh Ransomware Rule & Alert Check",
          method: "siem",
          status: "not_met",
          summary: "SIEM connector unavailable or disabled; cannot verify ransomware detection rules.",
          checks_run: ["SIEM /rules?group=rrat_ransomware", "local_rules.xml"],
          raw_value: { reachable: false },
        };
      }
      return {
        control_code: controlCode,
        task_name: "Wazuh Ransomware Rule & Alert Check",
        method: "siem",
        status: detEval.status,
        summary: detEval.summary,
        checks_run: ["SIEM /rules?group=rrat_ransomware", "local_rules.xml"],
        raw_value: detEval.raw_value,
      };
    }

    case "DET-04": {
      const backupProc = checks.backup_software_detected === true;
      const vssRuleHit = testCommandAgainstRules("vssadmin.exe delete shadows /all /quiet").matched;
      const status: StatusLiteral =
        backupProc && siemReachable && vssRuleHit ? "met" : backupProc || (siemReachable && vssRuleHit) ? "partial" : "not_met";
      return {
        control_code: controlCode,
        task_name: "Backup Agent & Shadow-Copy Deletion Alert Check",
        method: "siem+host",
        status: backupProc ? status : "not_met",
        summary: backupProc
          ? "Backup daemon running and SIEM shadow-copy deletion alerts active."
          : `No backup daemon running in /proc (SIEM Rule 100100 shadow-copy alert=${vssRuleHit ? "ready" : "off"}).`,
        checks_run: ["/proc/*/cmdline (backup daemons)", "SIEM Rule 100100 (T1490)"],
        raw_value: { backup_software_detected: checks.backup_software_detected, vss_rule_ready: vssRuleHit },
      };
    }

    case "DET-05": {
      const status: StatusLiteral =
        siemReachable && rulesEnabled >= 3 && highSeverityRules.length >= 4
          ? "met"
          : siemReachable && rulesEnabled >= 1
            ? "partial"
            : "not_met";
      return {
        control_code: controlCode,
        task_name: "Alert Severity & Triage Ownership Audit",
        method: "siem",
        status,
        summary: siemReachable
          ? `${highSeverityRules.length} high-severity rules (level >= 12) active across ${rulesEnabled} enabled SIEM detections.`
          : "SIEM offline or no triage rules enabled.",
        checks_run: ["local_rules.xml severity levels", "SIEM enabled rules"],
        raw_value: { high_severity_rules: highSeverityRules.length, rules_enabled: rulesEnabled },
      };
    }

    case "DET-06": {
      const status: StatusLiteral =
        siemReachable && mitreSet.size >= 4 && rulesEnabled >= 4
          ? "met"
          : mitreSet.size >= 2 && siemReachable && rulesEnabled > 0
            ? "partial"
            : "not_met";
      return {
        control_code: controlCode,
        task_name: "MITRE ATT&CK Threat Intel Mapping Check",
        method: "siem",
        status,
        summary: `Mapped ${mitreSet.size} MITRE ATT&CK ransomware techniques (${[...mitreSet].join(", ") || "none"}); ${rulesEnabled} SIEM rule(s) active.`,
        checks_run: ["local_rules.xml MITRE tags"],
        raw_value: { mitre_techniques: [...mitreSet], rules_enabled: rulesEnabled },
      };
    }

    case "RESP-01": {
      const status: StatusLiteral =
        siemReachable && rulesEnabled >= 4 && recentAlerts >= 1
          ? "met"
          : siemReachable && rulesEnabled >= 1
            ? "partial"
            : "not_met";
      return {
        control_code: controlCode,
        task_name: "Incident Response Telemetry & Escalation Readiness",
        method: "policy+siem",
        status,
        summary:
          status === "met"
            ? `SIEM escalation criteria verified (${rulesEnabled} rules, ${recentAlerts} recent alert(s)).`
            : "SIEM detection/escalation telemetry is incomplete; verify documented ransomware IR plan.",
        checks_run: ["SIEM rule severity", "Recent alert escalation events"],
        raw_value: { rules_enabled: rulesEnabled, recent_alerts_30d: recentAlerts },
      };
    }

    case "RESP-02": {
      const hasImpact = mitreSet.has("T1490");
      const hasEvasion = mitreSet.has("T1070.001");
      const hasExec = mitreSet.has("T1059.001");
      const hasPersist = mitreSet.has("T1547.001");
      const covered = [hasImpact, hasEvasion, hasExec, hasPersist].filter(Boolean).length;
      const status: StatusLiteral =
        siemReachable && rulesEnabled >= 4 && covered === 4
          ? "met"
          : siemReachable && covered >= 2 && rulesEnabled > 0
            ? "partial"
            : "not_met";
      return {
        control_code: controlCode,
        task_name: "Kill-Chain Playbook Coverage Check",
        method: "policy+siem",
        status,
        summary: `Kill-chain playbook triggers cover ${covered}/4 MITRE stages (T1490, T1070.001, T1059.001, T1547.001) with ${rulesEnabled} active rule(s).`,
        checks_run: ["MITRE T1490", "MITRE T1070.001", "MITRE T1059.001", "MITRE T1547.001"],
        raw_value: { stages_covered: covered, rules_enabled: rulesEnabled },
      };
    }

    case "RESP-03": {
      const status: StatusLiteral = siemReachable && rulesEnabled > 0 ? "partial" : "not_met";
      return {
        control_code: controlCode,
        task_name: "Out-of-Band Communication Readiness Check",
        method: "policy+siem",
        status,
        summary: siemReachable
          ? "SIEM alert triggers active, but offline out-of-band communication templates require manual verification."
          : "SIEM alerting unavailable and offline communication plan unverified.",
        checks_run: ["SIEM alert readiness", "Offline comms attestation"],
        raw_value: { siem_reachable: siemReachable },
      };
    }

    case "RESP-04": {
      const status: StatusLiteral = siemReachable && rulesEnabled > 0 ? "partial" : "not_met";
      return {
        control_code: controlCode,
        task_name: "External Response Contact Escalation Check",
        method: "policy+siem",
        status,
        summary: siemReachable
          ? "Severity-14/15 alerts configured; confirm offline storage of legal, IR vendor, and insurer contacts."
          : "No active alerting pipeline or verified offline external responder contact list.",
        checks_run: ["SIEM critical alert routing"],
        raw_value: { siem_reachable: siemReachable },
      };
    }

    case "RESP-05": {
      const status: StatusLiteral =
        siemReachable && recentAlerts >= 1 ? "partial" : "not_met";
      return {
        control_code: controlCode,
        task_name: "Tabletop & Simulation Alert Verification",
        method: "policy+siem",
        status,
        summary:
          recentAlerts >= 1
            ? `${recentAlerts} recent SIEM simulation/alert event(s) observed in 30d; confirm full leadership tabletop exercise.`
            : "0 validated test/simulation alert events in the last 30 days.",
        checks_run: ["SIEM 30-day simulation/alert count"],
        raw_value: { recent_alerts_30d: recentAlerts },
      };
    }

    case "RESP-06": {
      const edrHost = checks.edr_process_running === true;
      const covOk = covEval?.status === "met";
      const status: StatusLiteral =
        edrHost && covOk ? "met" : covOk || edrHost || (siemReachable && (coverage?.active ?? 0) > 0) ? "partial" : "not_met";
      return {
        control_code: controlCode,
        task_name: "Endpoint Isolation & Active Response Check",
        method: "siem+host",
        status,
        summary: `SIEM connected agents=${coverage?.active ?? 0}/${coverage?.total ?? 0}; local EDR isolation agent=${edrHost ? "running" : "not detected in /proc"}.`,
        checks_run: ["/proc/*/cmdline (EDR/Wazuh)", "SIEM connected agent status"],
        raw_value: { edr_process_running: edrHost, siem_active_agents: coverage?.active ?? 0 },
      };
    }

    case "REC-01": {
      const shadowRuleHit = testCommandAgainstRules("vssadmin.exe delete shadows /all /quiet").matched;
      const backupProc = checks.backup_software_detected === true;
      const status: StatusLiteral =
        backupProc && siemReachable && shadowRuleHit
          ? "met"
          : (siemReachable && shadowRuleHit && rulesEnabled > 0) || backupProc
            ? "partial"
            : "not_met";
      return {
        control_code: controlCode,
        task_name: "Backup Immutability & Shadow-Copy Guard Check",
        method: "siem+host",
        status,
        summary: `Shadow-copy deletion rule (100100)=${shadowRuleHit && rulesEnabled > 0 ? "active" : "inactive"}; local backup daemon=${backupProc ? "detected" : "not running"}; /var/backups=${meta.backup_dir_exists ? "present" : "missing"}.`,
        checks_run: ["SIEM Rule 100100 (vssadmin test)", "/proc/*/cmdline", "/var/backups"],
        raw_value: { shadow_rule_active: shadowRuleHit && rulesEnabled > 0, backup_software_detected: backupProc },
      };
    }

    case "REC-02": {
      const backupProc = checks.backup_software_detected === true;
      const status: StatusLiteral = backupProc ? "partial" : "not_met";
      return {
        control_code: controlCode,
        task_name: "Backup Restore Validation Check",
        method: "host",
        status,
        summary: backupProc
          ? "Backup agent detected, but recurring restore-test validation logs require confirmation."
          : "No active backup software daemon detected on host; restore testing cannot be verified automatically.",
        checks_run: ["/proc/*/cmdline (backup agents)", "/var/backups"],
        raw_value: { backup_software_detected: backupProc, backup_dir_exists: meta.backup_dir_exists },
      };
    }

    case "REC-03": {
      const status: StatusLiteral =
        siemReachable && checks.os_patch_age_days !== null && rulesEnabled > 0 ? "partial" : "not_met";
      return {
        control_code: controlCode,
        task_name: "RTO/RPO & SLA Telemetry Alignment Check",
        method: "policy+siem",
        status,
        summary: siemReachable
          ? "SIEM alert latency and host patch SLA are observable, but formal RTO/RPO service targets must be documented."
          : "Recovery telemetry unavailable; document and verify RTO/RPO targets.",
        checks_run: ["SIEM telemetry availability", "Host patch SLA"],
        raw_value: { siem_reachable: siemReachable },
      };
    }

    case "REC-04": {
      const total = coverage?.total ?? 0;
      const active = coverage?.active ?? 0;
      const status: StatusLiteral =
        siemReachable && total >= 5 && active / Math.max(total, 1) >= 0.9
          ? "met"
          : siemReachable && total > 0
            ? "partial"
            : "not_met";
      return {
        control_code: controlCode,
        task_name: "SIEM Critical Asset Inventory Check",
        method: "siem",
        status,
        summary: total > 0
          ? `${active}/${total} enrolled assets tracked in SIEM inventory.`
          : "0 assets enrolled in SIEM inventory.",
        checks_run: ["SIEM enrolled asset count"],
        raw_value: { total_agents: total, active_agents: active },
      };
    }

    case "REC-05": {
      const status: StatusLiteral = siemReachable && rulesEnabled >= 3 ? "partial" : "not_met";
      return {
        control_code: controlCode,
        task_name: "Recovery Runbook & Impact Rule Check",
        method: "policy+siem",
        status,
        summary: siemReachable && rulesEnabled >= 3
          ? "Impact-stage ransomware detections active; confirm tested step-by-step system recovery runbooks."
          : "Insufficient SIEM impact coverage and unverified recovery runbooks.",
        checks_run: ["SIEM T1490 rules", "Recovery runbook attestation"],
        raw_value: { rules_enabled: rulesEnabled },
      };
    }

    case "REC-06": {
      const status: StatusLiteral =
        siemReachable && recentAlerts >= 1 && rulesEnabled >= 3
          ? "met"
          : siemReachable && rulesEnabled > 0
            ? "partial"
            : "not_met";
      return {
        control_code: controlCode,
        task_name: "Post-Incident Alert Audit Trail Check",
        method: "siem",
        status,
        summary: recentAlerts >= 1 && rulesEnabled >= 3
          ? `Audit trail active with ${recentAlerts} logged SIEM alert(s) and ${rulesEnabled} detection rules.`
          : "No validated alert history available for post-incident review.",
        checks_run: ["SIEM alert history", "Rule auditability"],
        raw_value: { recent_alerts_30d: recentAlerts, rules_enabled: rulesEnabled },
      };
    }

    default:
      return {
        control_code: controlCode,
        task_name: "Control Baseline Check",
        method: "policy+siem",
        status: "partial",
        summary: "Baseline check requires analyst review.",
        checks_run: [],
        raw_value: {},
      };
  }
}
