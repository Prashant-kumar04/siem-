import { useEffect, useMemo, useState } from "react";
import {
  Activity,
  Calculator,
  CheckCircle2,
  ClipboardList,
  Cpu,
  FileDown,
  LogIn,
  LogOut,
  Play,
  Plus,
  Radar,
  RefreshCw,
  Save,
  Server,
  ShieldAlert,
  ShieldCheck,
  Upload,
} from "lucide-react";
import { apiRequest, downloadReport } from "./api.js";

const categories = ["prevent", "detect", "respond", "recover"];
const statusOptions = [
  { value: "met", label: "Met" },
  { value: "partial", label: "Partial" },
  { value: "not_met", label: "Not met" },
];

const demoProfiles = {
  good: {
    label: "good",
    defaultStatus: "met",
    overrides: { "DET-04": "partial", "REC-02": "partial" },
  },
  weak: {
    label: "weak",
    defaultStatus: "not_met",
    overrides: {
      "PREV-04": "partial",
      "PREV-06": "partial",
      "RESP-01": "partial",
      "REC-02": "partial",
    },
  },
};

const sampleScan = {
  agent_version: "1.0.0",
  scanned_at: new Date().toISOString(),
  checks: {
    edr_process_running: true,
    os_patch_age_days: 14,
    firewall_enabled: true,
    backup_software_detected: false,
    mfa_policy_detected: null,
  },
};

const sampleRuleCommands = [
  { label: "Shadow copy delete (T1490)", cmd: "vssadmin.exe delete shadows /all /quiet" },
  { label: "Clear Security log (T1070.001)", cmd: "wevtutil cl Security" },
  { label: "Encoded PowerShell (T1059.001)", cmd: "powershell.exe -EncodedCommand SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAKQA=" },
  { label: "Benign admin command", cmd: "dir C:\\Users\\Public" },
];

function formatStatusLabel(status) {
  if (status === "met") return "Met";
  if (status === "partial") return "Partial";
  if (status === "not_met") return "Not met";
  if (status === "unknown") return "Unknown";
  return "Pending";
}

function confidenceLabel(source) {
  if (source === "siem") return "System-observed (SIEM)";
  if (source === "scan") return "Host-observed (Scan)";
  if (source === "questionnaire") return "Self-reported";
  return "No evidence";
}

function RadarChart({ scores }) {
  const scoreMap = Object.fromEntries((scores || []).map((score) => [score.category, score.score]));
  const center = 94;
  const radius = 72;
  const axis = categories.map((category, index) => {
    const angle = -Math.PI / 2 + (index * Math.PI * 2) / categories.length;
    const value = scoreMap[category] ?? 0;
    return {
      category,
      x: center + Math.cos(angle) * radius,
      y: center + Math.sin(angle) * radius,
      px: center + Math.cos(angle) * radius * (value / 100),
      py: center + Math.sin(angle) * radius * (value / 100),
    };
  });
  const polygon = axis.map((item) => `${item.px},${item.py}`).join(" ");

  return (
    <svg className="radar-chart" viewBox="0 0 188 188" role="img" aria-label="Category readiness radar">
      {[0.33, 0.66, 1].map((ring) => (
        <polygon
          key={ring}
          points={axis.map((item) => `${center + (item.x - center) * ring},${center + (item.y - center) * ring}`).join(" ")}
          className="radar-ring"
        />
      ))}
      {axis.map((item) => (
        <line key={item.category} x1={center} y1={center} x2={item.x} y2={item.y} className="radar-axis" />
      ))}
      <polygon points={polygon} className="radar-fill" />
      {axis.map((item) => (
        <text key={item.category} x={item.x} y={item.y} className="radar-label">
          {item.category}
        </text>
      ))}
    </svg>
  );
}

function AuthPanel({ onAuth }) {
  const [mode, setMode] = useState("register");
  const [form, setForm] = useState({ name: "", industry: "", size: "", email: "", password: "" });
  const [busyAction, setBusyAction] = useState("");
  const [error, setError] = useState("");
  const busy = Boolean(busyAction);

  async function submit(event) {
    event.preventDefault();
    setError("");
    if (mode === "register") {
      if (form.name.trim().length < 2) {
        setError("Organization name must be at least 2 characters.");
        return;
      }
      if (form.industry.trim().length < 2) {
        setError("Industry must be at least 2 characters.");
        return;
      }
      if (!form.size.trim()) {
        setError("Organization size is required (e.g. 50-250).");
        return;
      }
      if (form.password.length < 12) {
        setError("Password must be at least 12 characters.");
        return;
      }
    }
    if (!form.email.includes("@")) {
      setError("Enter a valid email address.");
      return;
    }
    if (!form.password) {
      setError("Password is required.");
      return;
    }

    setBusyAction("submit");
    try {
      const payload =
        mode === "register"
          ? {
              organization: { name: form.name.trim(), industry: form.industry.trim(), size: form.size.trim() },
              email: form.email.trim(),
              password: form.password,
            }
          : { email: form.email.trim(), password: form.password };
      const data = await apiRequest(`/auth/${mode}`, { method: "POST", body: payload });
      await onAuth(data);
    } catch (err) {
      setError(err.message || "Authentication failed. Please try again.");
    } finally {
      setBusyAction("");
    }
  }

  async function quickStartWorkspace() {
    setBusyAction("quick");
    setError("");
    try {
      const suffix = `${Date.now().toString(36).slice(-3)}${Math.random().toString(36).slice(2, 6)}`;
      const data = await apiRequest("/auth/register", {
        method: "POST",
        body: {
          organization: { name: "Acme Security Lab", industry: "Technology", size: "50-250" },
          email: `analyst-${suffix}@acme-lab.local`,
          password: `lab-pass-${suffix}-2027`,
        },
      });
      await onAuth(data);
    } catch (err) {
      setError(err.message || "Could not launch quick demo workspace.");
    } finally {
      setBusyAction("");
    }
  }

  return (
    <section className="auth-shell">
      <div className="brand-block">
        <ShieldCheck size={42} aria-hidden="true" />
        <div>
          <p className="eyebrow">Ransomware Readiness &amp; SIEM Lab</p>
          <h1>Assessment Console</h1>
        </div>
      </div>
      <form className="auth-panel" onSubmit={submit} noValidate>
        <div className="segmented wide" aria-label="Authentication mode">
          <button type="button" className={mode === "register" ? "active" : ""} onClick={() => { setMode("register"); setError(""); }}>
            Register
          </button>
          <button type="button" className={mode === "login" ? "active" : ""} onClick={() => { setMode("login"); setError(""); }}>
            Sign in
          </button>
        </div>
        {mode === "register" && (
          <div className="field-grid">
            <label>
              Organization
              <input required minLength={2} placeholder="Acme Corp" value={form.name} onChange={(event) => setForm({ ...form, name: event.target.value })} />
            </label>
            <label>
              Industry
              <input required minLength={2} placeholder="Technology" value={form.industry} onChange={(event) => setForm({ ...form, industry: event.target.value })} />
            </label>
            <label>
              Size
              <input required placeholder="50-250" value={form.size} onChange={(event) => setForm({ ...form, size: event.target.value })} />
            </label>
          </div>
        )}
        <label>
          Email
          <input type="email" autoComplete="email" required placeholder="analyst@company.com" value={form.email} onChange={(event) => setForm({ ...form, email: event.target.value })} />
        </label>
        <label>
          Password
          <input
            type="password"
            autoComplete={mode === "register" ? "new-password" : "current-password"}
            minLength={mode === "register" ? 12 : 1}
            required
            placeholder={mode === "register" ? "Minimum 12 characters" : "Enter your password"}
            value={form.password}
            onChange={(event) => setForm({ ...form, password: event.target.value })}
          />
        </label>
        {error && <p className="error-text" role="alert">{error}</p>}
        <button type="submit" className="primary-action" disabled={busy}>
          <LogIn size={18} aria-hidden="true" />
          {busyAction === "submit" ? "Working…" : mode === "register" ? "Create workspace" : "Sign in"}
        </button>
        <div className="quick-start-divider">
          <span>or explore immediately</span>
        </div>
        <button type="button" onClick={quickStartWorkspace} disabled={busy}>
          <Play size={16} aria-hidden="true" />
          {busyAction === "quick" ? "Launching Quick Demo Workspace…" : "Launch Quick Demo Workspace"}
        </button>
      </form>
    </section>
  );
}

function scoreSummaryFromAssessment(item) {
  if (!item?.scores?.length) return null;
  return {
    overall_score: item.scores[0].overall_score,
    maturity_level: item.scores[0].maturity_level,
    categories: item.scores,
  };
}

export default function App() {
  const [auth, setAuth] = useState(null);
  const [controls, setControls] = useState([]);
  const [assessments, setAssessments] = useState([]);
  const [assessment, setAssessment] = useState(null);
  const [answers, setAnswers] = useState({});
  const [questionnaireDirty, setQuestionnaireDirty] = useState(false);
  const [scores, setScores] = useState(null);
  const [progress, setProgress] = useState(null);
  const [evidence, setEvidence] = useState({});
  const [trend, setTrend] = useState([]);
  const [scanJson, setScanJson] = useState(JSON.stringify(sampleScan, null, 2));
  const [localScanEvaluations, setLocalScanEvaluations] = useState([]);
  const [siemStatus, setSiemStatus] = useState(null);
  const [siemEvaluations, setSiemEvaluations] = useState([]);
  const [ruleTestCommand, setRuleTestCommand] = useState(sampleRuleCommands[0].cmd);
  const [ruleTestResult, setRuleTestResult] = useState(null);
  const [auditSteps, setAuditSteps] = useState([]);
  const [message, setMessage] = useState("");
  const [errorMessage, setErrorMessage] = useState("");
  const [busy, setBusy] = useState("");

  const groupedControls = useMemo(
    () => categories.map((category) => ({ category, controls: controls.filter((control) => control.category === category) })),
    [controls],
  );

  const overall = scores?.overall_score ?? 0;
  const progressPercent = progress?.total ? (progress.answered / progress.total) * 100 : 0;

  function clearWorkspace() {
    setAuth(null);
    setControls([]);
    setAssessments([]);
    setAssessment(null);
    setAnswers({});
    setQuestionnaireDirty(false);
    setScores(null);
    setProgress(null);
    setEvidence({});
    setTrend([]);
    setLocalScanEvaluations([]);
    setSiemStatus(null);
    setSiemEvaluations([]);
    setRuleTestResult(null);
    setAuditSteps([]);
    setMessage("");
    setErrorMessage("");
  }

  useEffect(() => {
    const onUnauthorized = () => clearWorkspace();
    window.addEventListener("rrat:unauthorized", onUnauthorized);
    return () => window.removeEventListener("rrat:unauthorized", onUnauthorized);
  }, []);

  useEffect(() => {
    if (!auth?.access_token) return;
    let active = true;
    apiRequest("/siem/status", { token: auth.access_token })
      .then((status) => {
        if (active) setSiemStatus(status);
      })
      .catch(() => {
        // Optional SIEM status check; ignore if unavailable in isolated unit tests
      });
    return () => {
      active = false;
    };
  }, [auth?.access_token]);

  async function refreshAssessments(token = auth.access_token) {
    const list = await apiRequest("/assessments", { token });
    setAssessments(list);
    return list;
  }

  async function refreshEvidenceAndProgress(assessmentId, token = auth.access_token) {
    const [nextProgress, nextEvidence, points] = await Promise.all([
      apiRequest(`/assessments/${assessmentId}/progress`, { token }),
      apiRequest(`/assessments/${assessmentId}/evidence`, { token }),
      apiRequest(`/organizations/${auth.organization.id}/trend`, { token }),
    ]);
    setProgress(nextProgress);
    setEvidence(Object.fromEntries(nextEvidence.map((entry) => [entry.control_id, entry])));
    setTrend(points);
    return { nextProgress, nextEvidence, points };
  }

  function syncEvaluationCards(rubricControls, evidenceList) {
    const evidenceById = new Map(evidenceList.map((entry) => [entry.control_id, entry]));
    const hasAnyScan = rubricControls.some((c) => c.scan_key && evidenceById.get(c.id)?.sources?.scan);
    const nextScan = [];
    const nextSiem = [];
    for (const control of rubricControls) {
      const entry = evidenceById.get(control.id);
      if (control.scan_key && hasAnyScan) {
        const scanSrc = entry?.sources?.scan;
        nextScan.push({
          code: control.code,
          name: control.name,
          scan_key: control.scan_key,
          observed_status: scanSrc?.status || "unknown",
          effective_status: entry?.effective_status || null,
        });
      }
      if (control.siem_key && entry?.sources?.siem) {
        nextSiem.push({
          control_code: control.code,
          siem_key: control.siem_key,
          status: entry.sources.siem.status,
          summary: entry.sources.siem.raw_value?.summary || `SIEM verified as ${entry.sources.siem.status}`,
        });
      }
    }
    setLocalScanEvaluations(nextScan);
    setSiemEvaluations(nextSiem);
  }

  async function hydrateAssessment(assessmentId, token = auth.access_token) {
    const item = await apiRequest(`/assessments/${assessmentId}`, { token });
    const [rubricControls, nextProgress, nextEvidence] = await Promise.all([
      apiRequest(`/controls?rubric_version=${encodeURIComponent(item.rubric_version)}`, { token }),
      apiRequest(`/assessments/${assessmentId}/progress`, { token }),
      apiRequest(`/assessments/${assessmentId}/evidence`, { token }),
    ]);
    const nextAnswers = {};
    for (const response of item.responses) {
      if (response.source === "questionnaire") {
        nextAnswers[response.control_id] = {
          status: response.status,
          evidence: response.raw_value?.evidence || "",
        };
      }
    }
    setAssessment(item);
    setControls(rubricControls);
    setProgress(nextProgress);
    setEvidence(Object.fromEntries(nextEvidence.map((entry) => [entry.control_id, entry])));
    syncEvaluationCards(rubricControls, nextEvidence);
    setAnswers(nextAnswers);
    setQuestionnaireDirty(false);
    setScores(scoreSummaryFromAssessment(item));
    return item;
  }

  async function afterAuth(data) {
    const [loadedControls, list, points] = await Promise.all([
      apiRequest("/controls", { token: data.access_token }),
      apiRequest("/assessments", { token: data.access_token }),
      apiRequest(`/organizations/${data.organization.id}/trend`, { token: data.access_token }),
    ]);
    setAuth(data);
    setControls(loadedControls);
    setAssessments(list);
    setTrend(points);
    setMessage(
      list.length
        ? "Workspace ready. Select an assessment or run Guided Auto-Audit."
        : "Workspace ready. Click Run Guided Auto-Audit for an automated end-to-end check, or click New.",
    );
  }

  async function runAction(name, action) {
    setBusy(name);
    setMessage("");
    setErrorMessage("");
    try {
      await action();
    } catch (err) {
      setErrorMessage(err.message);
    } finally {
      setBusy("");
    }
  }

  function logout() {
    clearWorkspace();
  }

  function updateStep(stepId, status, detail) {
    setAuditSteps((prev) => {
      const idx = prev.findIndex((s) => s.id === stepId);
      const entry = { id: stepId, status, detail };
      if (idx === -1) return [...prev, entry];
      const next = [...prev];
      next[idx] = entry;
      return next;
    });
  }

  async function startAssessment() {
    await runAction("assessment", async () => {
      const created = await apiRequest("/assessments", { token: auth.access_token, method: "POST", body: {} });
      await refreshAssessments();
      await hydrateAssessment(created.id);
      setLocalScanEvaluations([]);
      setSiemEvaluations([]);
      setAuditSteps([{ id: "init", status: "done", detail: `Assessment created (Rubric ${created.rubric_version})` }]);
      setMessage("Assessment created. Run Host Check, Sync SIEM, or answer controls below.");
    });
  }

  async function runGuidedAudit() {
    await runAction("guided-audit", async () => {
      setAuditSteps([]);
      setLocalScanEvaluations([]);
      setSiemEvaluations([]);

      // Step 1: Ensure assessment exists
      updateStep("step-1", "running", "Creating assessment workspace...");
      const created = await apiRequest("/assessments", { token: auth.access_token, method: "POST", body: {} });
      const activeId = created.id;
      const loadedControls = await apiRequest(`/controls?rubric_version=${encodeURIComponent(created.rubric_version)}`, {
        token: auth.access_token,
      });
      setControls(loadedControls);
      updateStep("step-1", "done", `Created assessment ${activeId.slice(0, 8)} (Rubric ${created.rubric_version})`);

      // Step 2: Run automated local host check
      updateStep("step-2", "running", "Inspecting host EDR, patch age, firewall, and backup indicators...");
      let scanRes;
      try {
        scanRes = await apiRequest(`/assessments/${activeId}/run-local-scan`, {
          token: auth.access_token,
          method: "POST",
        });
        setLocalScanEvaluations(scanRes.evaluations || []);
        const summary = (scanRes.evaluations || [])
          .map((e) => `${e.code}: ${formatStatusLabel(e.observed_status)}`)
          .join(" · ");
        updateStep("step-2", "done", `Host check completed (${scanRes.written_controls} verified). ${summary}`);
      } catch (err) {
        updateStep("step-2", "failed", `Host check skipped: ${err.message}`);
      }

      // Step 3: Sync SIEM evidence
      updateStep("step-3", "running", "Querying SIEM connector for agent coverage and ransomware rules...");
      let siemEvs = [];
      try {
        const siemRes = await apiRequest(`/assessments/${activeId}/siem-sync`, {
          token: auth.access_token,
          method: "POST",
        });
        siemEvs = siemRes.evaluations || [];
        setSiemEvaluations(siemEvs);
        const siemSummary = siemEvs.map((e) => `${e.control_code}: ${formatStatusLabel(e.status)}`).join(" · ");
        updateStep("step-3", "done", `SIEM verified (${siemRes.provider}). ${siemSummary}`);
      } catch (err) {
        updateStep("step-3", "failed", `SIEM unavailable (${err.message}). No SIEM controls overwritten.`);
      }

      // Step 4: Run specific verification tasks for all remaining controls (preserving host/SIEM verdicts)
      updateStep("step-4", "running", "Running per-control SIEM lab & host verification tasks across all 24 controls...");
      const allRes = await apiRequest(`/assessments/${activeId}/run-all-checks`, {
        token: auth.access_token,
        method: "POST",
      });
      const fallbackMissing = allRes.progress?.missing_codes || [];
      if (fallbackMissing.length > 0) {
        const missingSet = new Set(fallbackMissing);
        const fallbackAnswers = loadedControls
          .filter((control) => missingSet.has(control.code))
          .map((control) => ({
            control_id: control.id,
            status: "not_met",
            evidence: "SIEM unavailable during guided audit; marked not_met until SIEM is reachable.",
          }));
        if (fallbackAnswers.length > 0) {
          await apiRequest(`/assessments/${activeId}/questionnaire`, {
            token: auth.access_token,
            method: "PUT",
            body: { answers: fallbackAnswers },
          });
        }
      }
      const counts = (allRes.tasks || []).reduce(
        (acc, t) => {
          acc[t.status] = (acc[t.status] || 0) + 1;
          return acc;
        },
        { met: 0, partial: 0, not_met: 0 },
      );
      updateStep(
        "step-4",
        "done",
        `Verified ${allRes.written_controls} control tasks (Met: ${counts.met}, Partial: ${counts.partial}, Not met: ${counts.not_met}).`,
      );

      // Step 5: Compute weighted score
      updateStep("step-5", "running", "Calculating weighted category and maturity scores...");
      const scoreResult = await apiRequest(`/assessments/${activeId}/score`, {
        token: auth.access_token,
        method: "POST",
      });
      await refreshAssessments();
      await hydrateAssessment(activeId);
      const points = await apiRequest(`/organizations/${auth.organization.id}/trend`, { token: auth.access_token });
      setTrend(points);
      setScores(scoreResult);
      updateStep(
        "step-5",
        "done",
        `Score ${scoreResult.overall_score.toFixed(1)} (${scoreResult.maturity_level}) — PDF report ready to download.`,
      );
      setMessage(
        `Guided Auto-Audit complete: ${scoreResult.overall_score.toFixed(1)} (${scoreResult.maturity_level}). Review per-control criteria badges below or download the PDF report.`,
      );
    });
  }

  async function createDemoAssessment(profileName) {
    await runAction(`demo-${profileName}`, async () => {
      const profile = demoProfiles[profileName];
      if (!profile || controls.length === 0) throw new Error("Controls are not available yet.");
      setAuditSteps([]);
      const created = await apiRequest("/assessments", { token: auth.access_token, method: "POST", body: {} });
      const demoAnswers = controls.map((control) => ({
        control_id: control.id,
        status: profile.overrides[control.code] || profile.defaultStatus,
        evidence: `SIMULATED DEMO ANSWER (${profile.label}); not independently verified.`,
      }));
      await apiRequest(`/assessments/${created.id}/questionnaire`, {
        token: auth.access_token,
        method: "PUT",
        body: { answers: demoAnswers },
      });
      await apiRequest(`/assessments/${created.id}/score`, { token: auth.access_token, method: "POST" });
      await hydrateAssessment(created.id);
      const [list, points] = await Promise.all([
        refreshAssessments(),
        apiRequest(`/organizations/${auth.organization.id}/trend`, { token: auth.access_token }),
      ]);
      setAssessments(list);
      setTrend(points);
      setMessage(`Created the ${profile.label} demo assessment using simulated questionnaire answers only. No host scan was run.`);
    });
  }

  async function openAssessment(assessmentId) {
    await runAction("open", async () => {
      setAuditSteps([]);
      await hydrateAssessment(assessmentId);
      setMessage("Assessment loaded.");
    });
  }

  async function saveQuestionnaire() {
    await runAction("questionnaire", async () => {
      if (!assessment) throw new Error("Create an assessment first.");
      const payload = {
        answers: Object.entries(answers)
          .filter(([, answer]) => answer.status)
          .map(([controlId, answer]) => ({ control_id: controlId, status: answer.status, evidence: answer.evidence || null })),
      };
      if (payload.answers.length === 0) throw new Error("Answer at least one control.");
      const updated = await apiRequest(`/assessments/${assessment.id}/questionnaire`, {
        token: auth.access_token,
        method: "PUT",
        body: payload,
      });
      await refreshEvidenceAndProgress(assessment.id);
      setAssessment(updated);
      setScores(null);
      setQuestionnaireDirty(false);
      await refreshAssessments();
      setMessage("Questionnaire saved.");
    });
  }

  async function runLocalHostScan() {
    await runAction("local-scan", async () => {
      if (!assessment) throw new Error("Create an assessment first.");
      const result = await apiRequest(`/assessments/${assessment.id}/run-local-scan`, {
        token: auth.access_token,
        method: "POST",
      });
      setScanJson(
        JSON.stringify(
          {
            agent_version: result.scan.agent_version,
            scanned_at: result.scan.scanned_at,
            checks: result.scan.checks,
          },
          null,
          2,
        ),
      );
      setLocalScanEvaluations(result.evaluations || []);
      await refreshEvidenceAndProgress(assessment.id);
      setAssessment(result.assessment);
      setScores(null);
      await refreshAssessments();
      setMessage(`Local host posture check completed (${result.written_controls} control(s) updated).`);
    });
  }

  async function uploadScanJson() {
    await runAction("scan", async () => {
      if (!assessment) throw new Error("Create an assessment first.");
      let parsed;
      try {
        parsed = JSON.parse(scanJson);
      } catch {
        throw new Error("Scan JSON is invalid. Fix the JSON syntax and try again.");
      }
      const updated = await apiRequest(`/assessments/${assessment.id}/scan-upload`, {
        token: auth.access_token,
        method: "POST",
        body: parsed,
      });
      const { nextEvidence } = await refreshEvidenceAndProgress(assessment.id);
      syncEvaluationCards(controls, nextEvidence);
      setAssessment(updated);
      setScores(null);
      await refreshAssessments();
      setMessage("Scan results uploaded.");
    });
  }

  async function syncSiemEvidence() {
    await runAction("siem-sync", async () => {
      if (!assessment) throw new Error("Create an assessment first.");
      const result = await apiRequest(`/assessments/${assessment.id}/siem-sync`, {
        token: auth.access_token,
        method: "POST",
      });
      setSiemEvaluations(result.evaluations || []);
      setAssessment(result.assessment);
      setProgress(result.progress);
      setEvidence(Object.fromEntries((result.evidence || []).map((entry) => [entry.control_id, entry])));
      setScores(null);
      const [, points, statusRes] = await Promise.all([
        refreshAssessments(),
        apiRequest(`/organizations/${auth.organization.id}/trend`, { token: auth.access_token }),
        apiRequest("/siem/status", { token: auth.access_token }),
      ]);
      setTrend(points);
      setSiemStatus(statusRes);
      setMessage(`SIEM evidence synced (${result.written_controls} detection controls verified).`);
    });
  }

  async function runControlCheck(control) {
    await runAction(`check-${control.code}`, async () => {
      if (!assessment) throw new Error("Create an assessment first.");
      const result = await apiRequest(`/assessments/${assessment.id}/run-control-check`, {
        token: auth.access_token,
        method: "POST",
        body: { control_id: control.id },
      });
      setAssessment(result.assessment);
      setProgress(result.progress);
      setEvidence(Object.fromEntries((result.evidence || []).map((entry) => [entry.control_id, entry])));
      syncEvaluationCards(controls, result.evidence || []);
      const qResp = (result.assessment?.responses || []).find(
        (r) => r.control_id === control.id && r.source === "questionnaire",
      );
      if (qResp) {
        setAnswers((prev) => ({
          ...prev,
          [control.id]: {
            status: qResp.status,
            evidence: qResp.raw_value?.evidence || prev[control.id]?.evidence || "",
          },
        }));
      }
      setScores(null);
      await refreshAssessments();
      setMessage(`${control.code} (${result.task.task_name}): Criteria ${formatStatusLabel(result.task.status)} — ${result.task.summary}`);
    });
  }

  async function runAllControlChecks() {
    await runAction("check-all", async () => {
      if (!assessment) throw new Error("Create an assessment first.");
      const result = await apiRequest(`/assessments/${assessment.id}/run-all-checks`, {
        token: auth.access_token,
        method: "POST",
      });
      await hydrateAssessment(assessment.id);
      await refreshAssessments();
      const counts = (result.tasks || []).reduce(
        (acc, t) => {
          acc[t.status] = (acc[t.status] || 0) + 1;
          return acc;
        },
        { met: 0, partial: 0, not_met: 0 },
      );
      setMessage(
        `Evaluated ${result.written_controls} control tasks — Met: ${counts.met}, Partial: ${counts.partial}, Not met: ${counts.not_met}. Click Score to compute readiness.`,
      );
    });
  }

  async function changeSiemScenario(nextScenario) {
    await runAction("siem-scenario", async () => {
      await apiRequest("/siem/scenario", {
        token: auth.access_token,
        method: "POST",
        body: { scenario: nextScenario },
      });
      const statusRes = await apiRequest("/siem/status", { token: auth.access_token });
      setSiemStatus(statusRes);
      setMessage(`SIEM lab scenario set to "${nextScenario}". Click Sync SIEM Evidence to evaluate.`);
    });
  }

  async function runRuleTest() {
    await runAction("rule-test", async () => {
      const result = await apiRequest("/siem/test-rules", {
        token: auth.access_token,
        method: "POST",
        body: { command_line: ruleTestCommand },
      });
      setRuleTestResult(result);
    });
  }

  async function loadScanFile(event) {
    const file = event.target.files?.[0];
    event.target.value = "";
    if (!file) return;
    setErrorMessage("");
    try {
      const parsed = JSON.parse(await file.text());
      setScanJson(JSON.stringify(parsed, null, 2));
      setMessage(`Loaded ${file.name}. Upload it to attach these scan results to this assessment.`);
    } catch {
      setErrorMessage("That file is not valid scan JSON. Choose the scan-result.json file created by the scan agent.");
    }
  }

  async function computeScore() {
    await runAction("score", async () => {
      if (!assessment) throw new Error("Create an assessment first.");
      if (questionnaireDirty) throw new Error("Save your questionnaire changes before scoring.");
      const result = await apiRequest(`/assessments/${assessment.id}/score`, {
        token: auth.access_token,
        method: "POST",
      });
      setScores(result);
      const [points, list, item] = await Promise.all([
        apiRequest(`/organizations/${auth.organization.id}/trend`, { token: auth.access_token }),
        refreshAssessments(),
        apiRequest(`/assessments/${assessment.id}`, { token: auth.access_token }),
      ]);
      setTrend(points);
      setAssessments(list);
      setAssessment(item);
      setMessage("Score computed and saved.");
    });
  }

  async function report() {
    await runAction("report", async () => {
      if (!assessment) throw new Error("Create an assessment first.");
      const blob = await downloadReport(`/assessments/${assessment.id}/report`, auth.access_token);
      const url = URL.createObjectURL(blob);
      const link = document.createElement("a");
      link.href = url;
      link.download = `assessment-${assessment.id}.pdf`;
      link.click();
      window.setTimeout(() => URL.revokeObjectURL(url), 1000);
      setMessage("Report downloaded.");
    });
  }

  if (!auth) return <AuthPanel onAuth={afterAuth} />;

  return (
    <div className="app-shell">
      <header className="topbar">
        <div className="title-lockup">
          <ShieldCheck size={30} aria-hidden="true" />
          <div>
            <p className="eyebrow">{auth.organization.name}</p>
            <h1>Ransomware Readiness</h1>
          </div>
        </div>
        <div className="topbar-actions">
          <div className="score-pill">
            <Activity size={18} aria-hidden="true" />
            <span>{overall.toFixed(1)}</span>
            <small>{scores?.maturity_level || "Unscored"}</small>
          </div>
          <button onClick={logout} aria-label="Log out"><LogOut size={17} aria-hidden="true" />Log out</button>
        </div>
      </header>

      <main className="dashboard-grid">
        <div className="dashboard-main">
          <section className="command-panel">
          <div className="section-title">
            <ClipboardList size={18} aria-hidden="true" />
            <h2>Assessment &amp; Guided Automation</h2>
          </div>
          <p className="workflow-help">
            Click <strong>Run Guided Auto-Audit</strong> to execute host checks, sync SIEM detection evidence, evaluate all 24 controls, and compute your score in one automated workflow—or run each step manually below.
          </p>
          <div className="actions-row" id="assessment-actions">
            <button onClick={runGuidedAudit} disabled={Boolean(busy)} className="primary-action">
              <Play size={17} aria-hidden="true" />
              {busy === "guided-audit" ? "Running Audit…" : "Run Guided Auto-Audit"}
            </button>
            <button onClick={startAssessment} disabled={Boolean(busy)}>
              <Plus size={17} aria-hidden="true" />New
            </button>
            <button onClick={saveQuestionnaire} disabled={!assessment || Boolean(busy)}>
              <Save size={17} aria-hidden="true" />Save answers
            </button>
            <button
              onClick={computeScore}
              disabled={!assessment || !progress || progress.answered !== progress.total || questionnaireDirty || Boolean(busy)}
              title={questionnaireDirty ? "Save your changes first" : progress?.missing_codes?.length ? `Missing: ${progress.missing_codes.join(", ")}` : ""}
            >
              <Calculator size={17} aria-hidden="true" />Score
            </button>
            <button onClick={report} disabled={!assessment || !scores || Boolean(busy)}>
              <FileDown size={17} aria-hidden="true" />Download PDF report
            </button>
          </div>

          {auditSteps.length > 0 && (
            <div className="execution-log" aria-label="Automated audit steps">
              <h3>Live Execution Steps</h3>
              <ul>
                {auditSteps.map((step) => (
                  <li key={step.id} className={`exec-step ${step.status}`}>
                    {step.status === "done" ? (
                      <CheckCircle2 size={15} aria-hidden="true" />
                    ) : step.status === "failed" ? (
                      <ShieldAlert size={15} aria-hidden="true" />
                    ) : (
                      <RefreshCw size={15} className="spin" aria-hidden="true" />
                    )}
                    <span>{step.detail}</span>
                  </li>
                ))}
              </ul>
            </div>
          )}

          <div className="demo-actions" aria-label="Demo assessments">
            <span>Prefilled demo:</span>
            <button onClick={() => createDemoAssessment("good")} disabled={Boolean(busy) || controls.length === 0}>
              Good detection
            </button>
            <button onClick={() => createDemoAssessment("weak")} disabled={Boolean(busy) || controls.length === 0}>
              Weak detection
            </button>
          </div>
          <p className="demo-help">Both create scored sample assessments; answers are labeled simulated and are not host-verified.</p>
          <div className="metrics-row">
            <div><span>{assessment?.status || "none"}</span><small>Status</small></div>
            <div><span>{progress ? `${progress.answered}/${progress.total}` : "0/0"}</span><small>Answered</small></div>
            <div><span>{assessment?.rubric_version || "—"}</span><small>Rubric</small></div>
          </div>
          {progress && (
            <div className="progress-block">
              <div className="progress-track" role="progressbar" aria-label="Assessment completion" aria-valuemin="0" aria-valuemax={progress.total} aria-valuenow={progress.answered}>
                <span style={{ width: `${progressPercent}%` }} />
              </div>
              <small>{progress.answered === progress.total ? "Ready to score" : `${progress.total - progress.answered} controls still need an answer`}</small>
            </div>
          )}
          <label className="assessment-picker">
            Saved assessments
            <select value={assessment?.id || ""} onChange={(event) => event.target.value && openAssessment(event.target.value)} disabled={!assessments.length || Boolean(busy)}>
              <option value="">{assessments.length ? "Select an assessment" : "No assessments yet"}</option>
              {assessments.map((item) => (
                <option key={item.id} value={item.id}>
                  {new Date(item.created_at).toLocaleString()} · {item.status}
                </option>
              ))}
            </select>
          </label>
          {questionnaireDirty && <p className="warning-text">You have unsaved answer changes.</p>}
          {errorMessage && <p className="error-text" role="alert">{errorMessage}</p>}
          {message && <p className="status-text" role="status">{message}</p>}
        </section>

        <section className="score-panel">
          <div className="section-title">
            <Radar size={18} aria-hidden="true" />
            <h2>Score</h2>
          </div>
          <div className="score-layout">
            <RadarChart scores={scores?.categories || []} />
            <div className="category-scores">
              {categories.map((category) => {
                const item = scores?.categories?.find((score) => score.category === category);
                return <div key={category}><span>{category}</span><strong>{item ? item.score.toFixed(1) : "—"}</strong></div>;
              })}
            </div>
          </div>
        </section>

        <section className="questionnaire-panel" id="controls">
          <div className="section-title controls-header">
            <div className="controls-title-group">
              <ClipboardList size={18} aria-hidden="true" />
              <h2>Controls &amp; Criteria Verdicts</h2>
            </div>
            <button
              type="button"
              onClick={runAllControlChecks}
              disabled={!assessment || Boolean(busy)}
            >
              <Play size={15} aria-hidden="true" />
              {busy === "check-all" ? "Evaluating…" : "Run All Control Checks"}
            </button>
          </div>
          {!assessment && (
            <p className="empty-state">
              No assessment selected. Click <strong>Run Guided Auto-Audit</strong> above for a full automated run, or click <strong>New</strong> to evaluate controls step-by-step.
            </p>
          )}
          {groupedControls.map((group) => (
            <div className="control-group" key={group.category}>
              <h3>{group.category}</h3>
              {group.controls.map((control) => {
                const answer = answers[control.id] || { status: "", evidence: "" };
                const proof = evidence[control.id];
                const sourceName = confidenceLabel(proof?.effective_source);
                const taskObservation =
                  proof?.sources?.siem?.raw_value?.summary ||
                  proof?.sources?.scan?.raw_value?.summary ||
                  proof?.sources?.questionnaire?.raw_value?.summary;
                const activeStatus = answer.status || proof?.effective_status || "";
                return (
                  <article className="control-row" key={control.id}>
                    <div className="control-copy">
                      <div className="control-heading">
                        <strong>{control.code}</strong>
                        <span>{control.name}</span>
                        <small className="weight-tag">Weight {control.weight}</small>
                      </div>
                      <p>{control.questionnaire_prompt}</p>
                      <div className="evidence-meta">
                        <span className={`source-badge ${proof?.effective_source || "unknown"}`}>{sourceName}</span>
                        {proof?.effective_status && (
                          <span className={`verdict-badge ${proof.effective_status}`}>
                            Criteria: {formatStatusLabel(proof.effective_status)}
                          </span>
                        )}
                        {proof?.conflict && <strong className="conflict-warning" role="alert">Telemetry conflicts with self-report</strong>}
                      </div>
                      {taskObservation && <p className="telemetry-note">Task verification: {taskObservation}</p>}
                      <label className="evidence-input">
                        Evidence note
                        <input
                          value={answer.evidence}
                          onChange={(event) => {
                            setAnswers({ ...answers, [control.id]: { ...answer, evidence: event.target.value } });
                            setQuestionnaireDirty(true);
                          }}
                          placeholder="Optional evidence or reference"
                          maxLength={2000}
                          disabled={!assessment}
                        />
                      </label>
                      <details className="remediation">
                        <summary>Recommended action</summary>
                        <p>{control.remediation}</p>
                      </details>
                    </div>
                    <div className="control-actions">
                      <button
                        type="button"
                        className="run-check-btn"
                        onClick={() => runControlCheck(control)}
                        disabled={!assessment || Boolean(busy)}
                      >
                        <Play size={14} aria-hidden="true" />
                        {busy === `check-${control.code}` ? "Checking…" : "Run Check"}
                      </button>
                      <div className="segmented" role="group" aria-label={`${control.code} status`}>
                        {statusOptions.map((option) => (
                          <button
                            key={option.value}
                            className={activeStatus === option.value ? "active" : ""}
                            onClick={() => {
                              setAnswers({ ...answers, [control.id]: { ...answer, status: option.value } });
                              setQuestionnaireDirty(true);
                            }}
                            type="button"
                            disabled={!assessment}
                            aria-pressed={activeStatus === option.value}
                          >
                            {option.label}
                          </button>
                        ))}
                      </div>
                    </div>
                  </article>
                );
              })}
            </div>
          ))}
        </section>
        </div>

        <aside className="scan-panel" id="host-scan">
          {siemStatus && siemStatus.provider !== "none" && (
            <div className="siem-box">
              <div className="section-title">
                <Server size={18} aria-hidden="true" />
                <h2>SIEM Evidence ({siemStatus.provider})</h2>
              </div>
              <div className="siem-status-row">
                <span className={`source-badge ${siemStatus.reachable ? "siem" : "unknown"}`}>
                  {siemStatus.reachable ? "Connected" : "Unavailable"}
                </span>
                {siemStatus.provider === "mock" && (
                  <select
                    aria-label="SIEM lab scenario"
                    value={siemStatus.scenario || "healthy"}
                    onChange={(event) => changeSiemScenario(event.target.value)}
                    disabled={Boolean(busy)}
                  >
                    <option value="healthy">Lab: Healthy (DET-02/03 Met)</option>
                    <option value="partial">Lab: Partial Coverage</option>
                    <option value="empty">Lab: No Rules / Agents</option>
                    <option value="down">Lab: SIEM Offline (502 test)</option>
                  </select>
                )}
              </div>
              <button onClick={syncSiemEvidence} disabled={!assessment || Boolean(busy)} className="primary-action">
                <RefreshCw size={16} aria-hidden="true" />
                {busy === "siem-sync" ? "Syncing SIEM…" : "Sync SIEM Evidence"}
              </button>
              {siemEvaluations.length > 0 && (
                <div className="eval-list">
                  {siemEvaluations.map((item) => (
                    <div key={item.control_code} className="eval-item">
                      <div>
                        <strong>{item.control_code}</strong>
                        <span className={`verdict-badge ${item.status}`}>{formatStatusLabel(item.status)}</span>
                      </div>
                      <p>{item.summary}</p>
                    </div>
                  ))}
                </div>
              )}

              <details className="rule-tester">
                <summary>Test Wazuh detection rules (rrat_ransomware)</summary>
                <div className="rule-tester-body">
                  <div className="preset-chips">
                    {sampleRuleCommands.map((sample) => (
                      <button
                        key={sample.label}
                        type="button"
                        onClick={() => setRuleTestCommand(sample.cmd)}
                      >
                        {sample.label}
                      </button>
                    ))}
                  </div>
                  <input
                    aria-label="Command line to test against Wazuh rules"
                    value={ruleTestCommand}
                    onChange={(event) => setRuleTestCommand(event.target.value)}
                  />
                  <button type="button" onClick={runRuleTest} disabled={Boolean(busy)}>
                    Test Rule Match
                  </button>
                  {ruleTestResult && (
                    <div className="rule-result">
                      {ruleTestResult.matched ? (
                        ruleTestResult.matches.map((m) => (
                          <p key={m.id} className="status-text">
                            Matched Rule {m.id} ({m.mitre_id}, Level {m.level}): {m.description}
                          </p>
                        ))
                      ) : (
                        <p className="panel-help">No ransomware rule triggered (benign command).</p>
                      )}
                    </div>
                  )}
                </div>
              </details>
            </div>
          )}

          <div className="section-title">
            <Cpu size={18} aria-hidden="true" />
            <h2>Host Scan</h2>
          </div>
          <p className="panel-help">
            Run a one-click read-only posture check on this server host, or upload a <code>scan-result.json</code> from an endpoint.
          </p>
          <button onClick={runLocalHostScan} disabled={!assessment || Boolean(busy)}>
            <Cpu size={16} aria-hidden="true" />
            {busy === "local-scan" ? "Scanning host…" : "Run Local Host Check"}
          </button>
          {localScanEvaluations.length > 0 && (
            <div className="eval-list">
              {localScanEvaluations.map((ev) => (
                <div key={ev.code} className="eval-item">
                  <div>
                    <strong>{ev.code} · {ev.name}</strong>
                    <span className={`verdict-badge ${ev.observed_status}`}>{formatStatusLabel(ev.observed_status)}</span>
                  </div>
                </div>
              ))}
            </div>
          )}
          <details className="scan-instructions">
            <summary>Upload endpoint scan JSON manually</summary>
            <ol>
              <li>Choose a generated <code>scan-result.json</code> or edit the JSON preview below.</li>
              <li>Click <strong>Upload scan to assessment</strong> to apply deterministic host checks.</li>
            </ol>
          </details>
          <label className="scan-file-picker">
            Scan result file (.json)
            <input type="file" accept=".json,application/json" onChange={loadScanFile} disabled={!assessment} />
          </label>
          <label className="scan-json-label">
            Scan JSON preview
            <textarea aria-label="Scan result JSON" value={scanJson} onChange={(event) => setScanJson(event.target.value)} spellCheck="false" disabled={!assessment} />
          </label>
          <button onClick={uploadScanJson} disabled={!assessment || Boolean(busy)}>
            <Upload size={17} aria-hidden="true" />Upload scan to assessment
          </button>
          <div className="trend-list">
            <h3>Trend (chronological)</h3>
            {trend.length === 0 && <p>No completed assessments yet.</p>}
            {trend.slice(-6).map((point) => (
              <div key={point.assessment_id}>
                <span>{new Date(point.completed_at || point.created_at).toLocaleDateString()}</span>
                <strong>{point.overall_score.toFixed(1)}</strong>
              </div>
            ))}
          </div>
        </aside>
      </main>
    </div>
  );
}
