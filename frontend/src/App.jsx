import { useMemo, useState } from "react";
import {
  Activity,
  Calculator,
  ClipboardList,
  FileDown,
  LogIn,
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
  const [form, setForm] = useState({
    name: "Example Health",
    industry: "Healthcare",
    size: "101-500",
    email: "admin@example.com",
    password: "correct-horse-battery",
  });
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
      onAuth(data);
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
              <input value={form.name} onChange={(event) => setForm({ ...form, name: event.target.value })} />
            </label>
            <label>
              Industry
              <input value={form.industry} onChange={(event) => setForm({ ...form, industry: event.target.value })} />
            </label>
            <label>
              Size
              <input value={form.size} onChange={(event) => setForm({ ...form, size: event.target.value })} />
            </label>
          </div>
        )}
        <label>
          Email
          <input type="email" value={form.email} onChange={(event) => setForm({ ...form, email: event.target.value })} />
        </label>
        <label>
          Password
          <input
            type="password"
            value={form.password}
            onChange={(event) => setForm({ ...form, password: event.target.value })}
          />
        </label>
        {error && <p className="error-text">{error}</p>}
        <button className="primary-action" disabled={busy}>
          <LogIn size={18} aria-hidden="true" />
          {busy ? "Working" : mode === "register" ? "Create workspace" : "Sign in"}
        </button>
      </form>
    </section>
  );
}

export default function App() {
  const [auth, setAuth] = useState(null);
  const [controls, setControls] = useState([]);
  const [assessment, setAssessment] = useState(null);
  const [answers, setAnswers] = useState({});
  const [scores, setScores] = useState(null);
  const [trend, setTrend] = useState([]);
  const [scanJson, setScanJson] = useState(JSON.stringify(sampleScan, null, 2));
  const [message, setMessage] = useState("");
  const [busy, setBusy] = useState("");

  const groupedControls = useMemo(() => {
    return categories.map((category) => ({
      category,
      controls: controls.filter((control) => control.category === category),
    }));
  }, [controls]);

  const answeredCount = Object.keys(answers).length;
  const overall = scores?.overall_score ?? 0;

  async function afterAuth(data) {
    setAuth(data);
    const loadedControls = await apiRequest("/controls", { token: data.access_token });
    setControls(loadedControls);
    setMessage("Workspace ready.");
  }

  async function runAction(name, action) {
    setBusy(name);
    setMessage("");
    try {
      await action();
    } catch (err) {
      setMessage(err.message);
    } finally {
      setBusy("");
    }
  }

  async function startAssessment() {
    await runAction("assessment", async () => {
      const created = await apiRequest("/assessments", { token: auth.access_token, method: "POST", body: {} });
      setAssessment(created);
      setScores(null);
      setAnswers({});
      setMessage("Assessment created.");
    });
  }

  async function saveQuestionnaire() {
    await runAction("questionnaire", async () => {
      if (!assessment) throw new Error("Create an assessment first.");
      const payload = {
        answers: Object.entries(answers).map(([controlId, status]) => ({ control_id: controlId, status, evidence: "" })),
      };
      if (payload.answers.length === 0) throw new Error("Answer at least one control.");
      const updated = await apiRequest(`/assessments/${assessment.id}/questionnaire`, {
        token: auth.access_token,
        method: "PUT",
        body: payload,
      });
      setAssessment(updated);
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
      setAssessment(updated);
      setMessage("Scan results uploaded.");
    });
  }

  async function computeScore() {
    await runAction("score", async () => {
      if (!assessment) throw new Error("Create an assessment first.");
      const result = await apiRequest(`/assessments/${assessment.id}/score`, {
        token: auth.access_token,
        method: "POST",
      });
      setScores(result);
      const points = await apiRequest(`/organizations/${auth.organization.id}/trend`, { token: auth.access_token });
      setTrend(points);
      setMessage("Score computed.");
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
      URL.revokeObjectURL(url);
      setMessage("Report generated.");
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
        <div className="score-pill">
          <Activity size={18} aria-hidden="true" />
          <span>{overall.toFixed(1)}</span>
          <small>{scores?.maturity_level || "Unscored"}</small>
        </div>
      </header>

      <main className="dashboard-grid">
        <section className="command-panel">
          <div className="section-title">
            <ClipboardList size={18} aria-hidden="true" />
            <h2>Assessment</h2>
          </div>
          <div className="actions-row">
            <button onClick={startAssessment} disabled={busy === "assessment"}>
              <Plus size={17} aria-hidden="true" />
              New
            </button>
            <button onClick={saveQuestionnaire} disabled={!assessment || busy === "questionnaire"}>
              <Save size={17} aria-hidden="true" />
              Save
            </button>
            <button onClick={computeScore} disabled={!assessment || busy === "score"}>
              <Calculator size={17} aria-hidden="true" />
              Score
            </button>
            <button onClick={report} disabled={!assessment || busy === "report"}>
              <FileDown size={17} aria-hidden="true" />
              PDF
            </button>
          </div>
          <div className="metrics-row">
            <div>
              <span>{assessment?.status || "none"}</span>
              <small>Status</small>
            </div>
            <div>
              <span>{answeredCount}/{controls.length}</span>
              <small>Answered</small>
            </div>
            <div>
              <span>{assessment?.rubric_version || "2026.07"}</span>
              <small>Rubric</small>
            </div>
          </div>
          {message && <p className={message.includes("failed") || message.includes("first") ? "error-text" : "status-text"}>{message}</p>}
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
                return (
                  <div key={category}>
                    <span>{category}</span>
                    <strong>{item ? item.score.toFixed(1) : "0.0"}</strong>
                  </div>
                );
              })}
            </div>
          </div>
        </section>

        <section className="questionnaire-panel">
          <div className="section-title">
            <ClipboardList size={18} aria-hidden="true" />
            <h2>Controls</h2>
          </div>
          {groupedControls.map((group) => (
            <div className="control-group" key={group.category}>
              <h3>{group.category}</h3>
              {group.controls.map((control) => (
                <article className="control-row" key={control.id}>
                  <div>
                    <strong>{control.code}</strong>
                    <span>{control.name}</span>
                    <p>{control.questionnaire_prompt}</p>
                  </div>
                  <div className="segmented" aria-label={`${control.code} status`}>
                    {statusOptions.map((option) => (
                      <button
                        key={option.value}
                        className={answers[control.id] === option.value ? "active" : ""}
                        onClick={() => setAnswers({ ...answers, [control.id]: option.value })}
                        type="button"
                      >
                        {option.label}
                      </button>
                    ))}
                  </div>
                </article>
              ))}
            </div>
          ))}
        </section>

        <aside className="scan-panel">
          <div className="section-title">
            <Upload size={18} aria-hidden="true" />
            <h2>Scan JSON</h2>
          </div>
          <textarea value={scanJson} onChange={(event) => setScanJson(event.target.value)} spellCheck="false" />
          <button onClick={uploadScanJson} disabled={!assessment || busy === "scan"} className="primary-action">
            <Upload size={17} aria-hidden="true" />
            Upload scan
          </button>
          <div className="trend-list">
            <h3>Trend</h3>
            {trend.length === 0 && <p>No completed assessments yet.</p>}
            {trend.slice(0, 4).map((point) => (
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

