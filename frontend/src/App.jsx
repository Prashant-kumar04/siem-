import { useEffect, useMemo, useState } from "react";
import {
  Activity,
  Calculator,
  ClipboardList,
  FileDown,
  LogIn,
  LogOut,
  Plus,
  Radar,
  Save,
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
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  async function submit(event) {
    event.preventDefault();
    setBusy(true);
    setError("");
    try {
      const payload =
        mode === "register"
          ? {
              organization: { name: form.name, industry: form.industry, size: form.size },
              email: form.email,
              password: form.password,
            }
          : { email: form.email, password: form.password };
      const data = await apiRequest(`/auth/${mode}`, { method: "POST", body: payload });
      await onAuth(data);
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <section className="auth-shell">
      <div className="brand-block">
        <ShieldCheck size={42} aria-hidden="true" />
        <div>
          <p className="eyebrow">Ransomware Readiness</p>
          <h1>Assessment Console</h1>
        </div>
      </div>
      <form className="auth-panel" onSubmit={submit}>
        <div className="segmented wide" aria-label="Authentication mode">
          <button type="button" className={mode === "register" ? "active" : ""} onClick={() => setMode("register")}>
            Register
          </button>
          <button type="button" className={mode === "login" ? "active" : ""} onClick={() => setMode("login")}>
            Sign in
          </button>
        </div>
        {mode === "register" && (
          <div className="field-grid">
            <label>
              Organization
              <input required minLength={2} value={form.name} onChange={(event) => setForm({ ...form, name: event.target.value })} />
            </label>
            <label>
              Industry
              <input required minLength={2} value={form.industry} onChange={(event) => setForm({ ...form, industry: event.target.value })} />
            </label>
            <label>
              Size
              <input required value={form.size} onChange={(event) => setForm({ ...form, size: event.target.value })} />
            </label>
          </div>
        )}
        <label>
          Email
          <input type="email" autoComplete="email" required value={form.email} onChange={(event) => setForm({ ...form, email: event.target.value })} />
        </label>
        <label>
          Password
          <input
            type="password"
            autoComplete={mode === "register" ? "new-password" : "current-password"}
            minLength={mode === "register" ? 12 : 1}
            required
            value={form.password}
            onChange={(event) => setForm({ ...form, password: event.target.value })}
          />
        </label>
        {error && <p className="error-text" role="alert">{error}</p>}
        <button className="primary-action" disabled={busy}>
          <LogIn size={18} aria-hidden="true" />
          {busy ? "Working…" : mode === "register" ? "Create workspace" : "Sign in"}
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
    setMessage("");
    setErrorMessage("");
  }

  useEffect(() => {
    const onUnauthorized = () => clearWorkspace();
    window.addEventListener("rrat:unauthorized", onUnauthorized);
    return () => window.removeEventListener("rrat:unauthorized", onUnauthorized);
  }, []);

  async function refreshAssessments(token = auth.access_token) {
    const list = await apiRequest("/assessments", { token });
    setAssessments(list);
    return list;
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
    setMessage(list.length ? "Workspace ready. Select an assessment to continue." : "Workspace ready. Create your first assessment.");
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

  async function startAssessment() {
    await runAction("assessment", async () => {
      const created = await apiRequest("/assessments", { token: auth.access_token, method: "POST", body: {} });
      await refreshAssessments();
      await hydrateAssessment(created.id);
      setMessage("Assessment created.");
    });
  }

  async function createDemoAssessment(profileName) {
    await runAction(`demo-${profileName}`, async () => {
      const profile = demoProfiles[profileName];
      if (!profile || controls.length === 0) throw new Error("Controls are not available yet.");
      const created = await apiRequest("/assessments", { token: auth.access_token, method: "POST", body: {} });
      const answers = controls.map((control) => ({
        control_id: control.id,
        status: profile.overrides[control.code] || profile.defaultStatus,
        evidence: `SIMULATED DEMO ANSWER (${profile.label}); not independently verified.`,
      }));
      await apiRequest(`/assessments/${created.id}/questionnaire`, {
        token: auth.access_token,
        method: "PUT",
        body: { answers },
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
      const [nextProgress, nextEvidence, points] = await Promise.all([
        apiRequest(`/assessments/${assessment.id}/progress`, { token: auth.access_token }),
        apiRequest(`/assessments/${assessment.id}/evidence`, { token: auth.access_token }),
        apiRequest(`/organizations/${auth.organization.id}/trend`, { token: auth.access_token }),
      ]);
      setAssessment(updated);
      setProgress(nextProgress);
      setEvidence(Object.fromEntries(nextEvidence.map((entry) => [entry.control_id, entry])));
      setTrend(points);
      setScores(null);
      setQuestionnaireDirty(false);
      await refreshAssessments();
      setMessage("Questionnaire saved.");
    });
  }

  async function uploadScanJson() {
    await runAction("scan", async () => {
      if (!assessment) throw new Error("Create an assessment first.");
      const parsed = JSON.parse(scanJson);
      const updated = await apiRequest(`/assessments/${assessment.id}/scan-upload`, {
        token: auth.access_token,
        method: "POST",
        body: parsed,
      });
      const [nextProgress, nextEvidence, points] = await Promise.all([
        apiRequest(`/assessments/${assessment.id}/progress`, { token: auth.access_token }),
        apiRequest(`/assessments/${assessment.id}/evidence`, { token: auth.access_token }),
        apiRequest(`/organizations/${auth.organization.id}/trend`, { token: auth.access_token }),
      ]);
      setAssessment(updated);
      setProgress(nextProgress);
      setEvidence(Object.fromEntries(nextEvidence.map((entry) => [entry.control_id, entry])));
      setTrend(points);
      setScores(null);
      await refreshAssessments();
      setMessage("Scan results uploaded.");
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
        <section className="command-panel">
          <div className="section-title">
            <ClipboardList size={18} aria-hidden="true" />
            <h2>Assessment</h2>
          </div>
          <p className="workflow-help">Answer each control as Met, Partially met, or Not met; save your answers; then score the completed assessment and download its PDF report.</p>
          <details className="workflow-guide">
            <summary>Show assessment steps</summary>
            <ol>
              <li><a href="#controls">Answer the controls</a> and save your responses.</li>
              <li>Optionally <a href="#host-scan">attach a host scan</a> generated on the computer being assessed.</li>
              <li><a href="#assessment-actions">Score the completed assessment and download the report</a>. The backend saves responses, calculates scores, and creates the PDF.</li>
            </ol>
          </details>
          <div className="actions-row" id="assessment-actions">
            <button onClick={startAssessment} disabled={busy === "assessment"}>
              <Plus size={17} aria-hidden="true" />New
            </button>
            <button onClick={saveQuestionnaire} disabled={!assessment || busy === "questionnaire"}>
              <Save size={17} aria-hidden="true" />Save answers
            </button>
            <button
              onClick={computeScore}
              disabled={!assessment || !progress || progress.answered !== progress.total || questionnaireDirty || busy === "score"}
              title={questionnaireDirty ? "Save your changes first" : progress?.missing_codes?.length ? `Missing: ${progress.missing_codes.join(", ")}` : ""}
            >
              <Calculator size={17} aria-hidden="true" />Score
            </button>
            <button onClick={report} disabled={!assessment || !scores || busy === "report"}>
              <FileDown size={17} aria-hidden="true" />Download PDF report
            </button>
          </div>
          <div className="demo-actions" aria-label="Demo assessments">
            <span>Prefilled demo:</span>
            <button onClick={() => createDemoAssessment("good")} disabled={busy.startsWith("demo-") || controls.length === 0}>
              Good detection
            </button>
            <button onClick={() => createDemoAssessment("weak")} disabled={busy.startsWith("demo-") || controls.length === 0}>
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
            <select value={assessment?.id || ""} onChange={(event) => event.target.value && openAssessment(event.target.value)} disabled={!assessments.length || busy === "open"}>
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
          <div className="section-title">
            <ClipboardList size={18} aria-hidden="true" />
            <h2>Controls</h2>
          </div>
          {!assessment && <p className="empty-state">Create or select an assessment to answer its controls.</p>}
          {groupedControls.map((group) => (
            <div className="control-group" key={group.category}>
              <h3>{group.category}</h3>
              {group.controls.map((control) => {
                const answer = answers[control.id] || { status: "", evidence: "" };
                const proof = evidence[control.id];
                const sourceName = proof?.effective_source === "questionnaire" ? "Self-reported" : proof?.effective_source === "scan" ? "Host-scan" : "No evidence";
                return (
                  <article className="control-row" key={control.id}>
                    <div className="control-copy">
                      <div className="control-heading"><strong>{control.code}</strong><span>{control.name}</span></div>
                      <p>{control.questionnaire_prompt}</p>
                      <div className="evidence-meta">
                        <span className={`source-badge ${proof?.effective_source || "unknown"}`}>{sourceName}</span>
                        {proof?.effective_status && <span>Effective: {proof.effective_status.replace("_", " ")}</span>}
                        {proof?.conflict && <strong className="conflict-warning" role="alert">Scan conflicts with your answer</strong>}
                      </div>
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
                    <div className="segmented" role="group" aria-label={`${control.code} status`}>
                      {statusOptions.map((option) => (
                        <button
                          key={option.value}
                          className={answer.status === option.value ? "active" : ""}
                          onClick={() => {
                            setAnswers({ ...answers, [control.id]: { ...answer, status: option.value } });
                            setQuestionnaireDirty(true);
                          }}
                          type="button"
                          disabled={!assessment}
                          aria-pressed={answer.status === option.value}
                        >
                          {option.label}
                        </button>
                      ))}
                    </div>
                  </article>
                );
              })}
            </div>
          ))}
        </section>

        <aside className="scan-panel" id="host-scan">
          <div className="section-title">
            <Upload size={18} aria-hidden="true" />
            <h2>Host scan</h2>
          </div>
          <p className="panel-help">
            Run the read-only agent on the computer you are assessing. It checks a small set of host settings and writes a JSON file; it does not run ransomware or test every control.
          </p>
          <details className="scan-instructions">
            <summary>How to create the scan file</summary>
            <ol>
              <li>Open a terminal on the computer being assessed and go to the project’s <code>scan-agent</code> folder.</li>
              <li>Install its dependencies with <code>python -m pip install -r requirements.txt</code>.</li>
              <li>Run <code>python -m ransomware_readiness_agent.cli run --confirm --output scan-result.json</code>.</li>
              <li>Choose the generated <code>scan-result.json</code> below and upload it to this assessment.</li>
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
          <button onClick={uploadScanJson} disabled={!assessment || busy === "scan"} className="primary-action">
            <Upload size={17} aria-hidden="true" />Upload scan to assessment
          </button>
          <div className="trend-list">
            <h3>Trend</h3>
            {trend.length === 0 && <p>No completed assessments yet.</p>}
            {trend.slice(-4).map((point) => (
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
