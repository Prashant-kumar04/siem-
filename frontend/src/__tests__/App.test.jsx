import "@testing-library/jest-dom/vitest";
import { cleanup, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, expect, test, vi } from "vitest";
import App from "../App.jsx";

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

test("renders the assessment console sign-in surface", () => {
  render(<App />);
  expect(screen.getByRole("heading", { name: /assessment console/i })).toBeInTheDocument();
  expect(screen.getByRole("button", { name: /create workspace/i })).toBeInTheDocument();
  expect(screen.getByRole("button", { name: /launch quick demo workspace/i })).toBeInTheDocument();
});

test("creates a scored good demo with clearly labeled sample answers", async () => {
  const controls = [
    { id: "c1", code: "DET-01", category: "detect", rubric_version: "2026.12", name: "EDR monitoring", description: "", remediation: "", weight: 5, check_method: "questionnaire", questionnaire_prompt: "Are endpoint alerts monitored?", scan_key: null, siem_key: null },
    { id: "c2", code: "DET-04", category: "detect", rubric_version: "2026.12", name: "Backup monitoring", description: "", remediation: "", weight: 3, check_method: "questionnaire", questionnaire_prompt: "Are backup alerts monitored?", scan_key: null, siem_key: null },
    { id: "c3", code: "REC-02", category: "recover", rubric_version: "2026.12", name: "Restore testing", description: "", remediation: "", weight: 5, check_method: "questionnaire", questionnaire_prompt: "Are restores tested?", scan_key: null, siem_key: null },
  ];
  let assessment = null;
  let responses = [];
  let scoreRows = [];
  const listAssessments = () => (assessment ? [{ id: assessment.id, status: assessment.status, rubric_version: assessment.rubric_version, created_at: assessment.created_at, completed_at: assessment.completed_at }] : []);
  const jsonResponse = (body) => Promise.resolve({ ok: true, status: 200, headers: { get: () => "application/json" }, json: async () => body });
  const fetchMock = vi.fn(async (url, options = {}) => {
    const path = new URL(url).pathname.replace("/api/v1", "");
    const method = options.method || "GET";
    if (path === "/auth/register") {
      return jsonResponse({ access_token: "demo-token", organization: { id: "org-1", name: "Demo Org" }, user: { email: "demo@example.com" } });
    }
    if (path === "/siem/status") {
      return jsonResponse({ provider: "none", scenario: null, reachable: false, last_checked: "2026-12-03T00:00:00Z", preview: null });
    }
    if (path === "/controls") return jsonResponse(controls);
    if (path === "/assessments" && method === "GET") return jsonResponse(listAssessments());
    if (path === "/assessments" && method === "POST") {
      assessment = { id: "demo-assessment", status: "draft", rubric_version: "2026.12", created_at: "2026-12-02T00:00:00Z", completed_at: null };
      return jsonResponse(assessment);
    }
    if (path.endsWith("/questionnaire")) {
      responses = JSON.parse(options.body).answers.map((answer) => ({ ...answer, source: "questionnaire", raw_value: { evidence: answer.evidence } }));
      return jsonResponse({ ...assessment, responses, scores: [] });
    }
    if (path.endsWith("/score")) {
      assessment = { ...assessment, status: "complete", completed_at: "2026-12-02T00:01:00Z" };
      const values = { met: 1, partial: 0.5, not_met: 0 };
      const totalWeight = controls.reduce((sum, control) => sum + control.weight, 0);
      const earned = controls.reduce((sum, control, index) => sum + control.weight * values[responses[index].status], 0);
      const overallScore = Math.round((earned / totalWeight) * 10000) / 100;
      const maturity = overallScore > 80 ? "Optimized" : "Initial";
      scoreRows = ["prevent", "detect", "respond", "recover"].map((category) => ({ category, score: overallScore, overall_score: overallScore, maturity_level: maturity, computed_at: "2026-12-02T00:01:00Z" }));
      return jsonResponse({ assessment_id: assessment.id, overall_score: overallScore, maturity_level: maturity, categories: scoreRows });
    }
    if (path === `/assessments/${assessment?.id}`) return jsonResponse({ ...assessment, responses, scores: scoreRows });
    if (path.endsWith("/progress")) return jsonResponse({ answered: responses.length, total: controls.length, missing_codes: [] });
    if (path.endsWith("/evidence")) return jsonResponse(controls.map((control, index) => ({ control_id: control.id, code: control.code, effective_status: responses[index]?.status, effective_source: "questionnaire", conflict: false, sources: {} })));
    if (path.endsWith("/trend")) return jsonResponse(assessment?.status === "complete" ? [{ assessment_id: assessment.id, completed_at: assessment.completed_at, created_at: assessment.created_at, overall_score: scoreRows[0]?.overall_score, maturity_level: scoreRows[0]?.maturity_level }] : []);
    throw new Error(`Unexpected request: ${method} ${path}`);
  });
  vi.stubGlobal("fetch", fetchMock);

  const user = userEvent.setup();
  render(<App />);
  await user.type(screen.getByLabelText("Organization"), "Demo Org");
  await user.type(screen.getByLabelText("Industry"), "Technology");
  await user.type(screen.getByLabelText("Size"), "1-10");
  await user.type(screen.getByLabelText("Email"), "demo@example.com");
  await user.type(screen.getByLabelText("Password"), "safe-demo-password");
  await user.click(screen.getByRole("button", { name: /create workspace/i }));
  await user.click(await screen.findByRole("button", { name: "Good detection" }));

  expect(await screen.findByRole("status")).toHaveTextContent(/simulated questionnaire answers only/i);
  expect(screen.getAllByText("69.2").length).toBeGreaterThan(0);
  expect(screen.getByRole("button", { name: "Download PDF report" })).toBeEnabled();
  await waitFor(() => expect(responses).toHaveLength(controls.length));
  expect(responses.map((answer) => [answer.control_id, answer.status])).toEqual([
    ["c1", "met"],
    ["c2", "partial"],
    ["c3", "partial"],
  ]);
  expect(responses.every((answer) => answer.evidence.includes("SIMULATED DEMO ANSWER"))).toBe(true);

  await user.click(screen.getByRole("button", { name: "Weak detection" }));
  expect(await screen.findByRole("status")).toHaveTextContent(/weak demo assessment/i);
  expect(screen.getAllByText("19.2").length).toBeGreaterThan(0);
  await waitFor(() => expect(responses.map((answer) => [answer.control_id, answer.status])).toEqual([
    ["c1", "not_met"],
    ["c2", "not_met"],
    ["c3", "partial"],
  ]));
});

test("runs guided auto-audit, preserves host/SIEM verdicts, and tests Wazuh rules", async () => {
  const controls = [
    { id: "c-prev3", code: "PREV-03", category: "prevent", rubric_version: "2027.01", name: "Endpoint protection", description: "", remediation: "Deploy EDR", weight: 4, check_method: "questionnaire+scan", questionnaire_prompt: "EDR active?", scan_key: "edr_process_running", siem_key: null },
    { id: "c-det2", code: "DET-02", category: "detect", rubric_version: "2027.01", name: "Centralized logging", description: "", remediation: "Forward logs", weight: 4, check_method: "questionnaire+siem", questionnaire_prompt: "Logs centralized?", scan_key: null, siem_key: "siem_agent_coverage" },
    { id: "c-rec2", code: "REC-02", category: "recover", rubric_version: "2027.01", name: "Restore testing", description: "", remediation: "Test restores", weight: 5, check_method: "questionnaire", questionnaire_prompt: "Restores tested?", scan_key: null, siem_key: null },
  ];
  let scenario = "healthy";
  let assessment = null;
  const responsesByControl = new Map();
  let scoreRows = [];
  const jsonResponse = (body, status = 200) => Promise.resolve({
    ok: status >= 200 && status < 300,
    status,
    statusText: status === 502 ? "Bad Gateway" : "OK",
    headers: { get: () => "application/json" },
    json: async () => body,
  });

  const buildEvidence = () => controls.map((c) => {
    const sources = responsesByControl.get(c.id) || {};
    const effective = sources.siem || sources.scan || sources.questionnaire || null;
    const effectiveSource = sources.siem ? "siem" : sources.scan ? "scan" : sources.questionnaire ? "questionnaire" : null;
    return {
      control_id: c.id,
      code: c.code,
      effective_status: effective?.status || null,
      effective_source: effectiveSource,
      conflict: false,
      sources,
    };
  });

  const fetchMock = vi.fn(async (url, options = {}) => {
    const path = new URL(url).pathname.replace("/api/v1", "");
    const method = options.method || "GET";
    if (path === "/auth/register") {
      return jsonResponse({ access_token: "lab-token", organization: { id: "org-lab", name: "Acme Security Lab" }, user: { email: "lab@example.com" } }, 201);
    }
    if (path === "/siem/status") {
      return jsonResponse({ provider: "mock", scenario, reachable: scenario !== "down", last_checked: "2026-12-03T00:00:00Z", preview: null });
    }
    if (path === "/siem/scenario") {
      scenario = JSON.parse(options.body).scenario;
      return jsonResponse({ provider: "mock", scenario });
    }
    if (path === "/siem/test-rules") {
      const cmd = JSON.parse(options.body).command_line;
      const matched = cmd.includes("vssadmin");
      return jsonResponse({
        command_line: cmd,
        matched,
        matches: matched ? [{ id: "100100", level: 14, mitre_id: "T1490", description: "RRAT: Volume shadow copies deleted" }] : [],
      });
    }
    if (path === "/controls") return jsonResponse(controls);
    if (path === "/assessments" && method === "GET") {
      return jsonResponse(assessment ? [{ id: assessment.id, status: assessment.status, rubric_version: assessment.rubric_version, created_at: assessment.created_at, completed_at: assessment.completed_at }] : []);
    }
    if (path === "/assessments" && method === "POST") {
      assessment = { id: "guided-1", status: "draft", rubric_version: "2027.01", created_at: "2026-12-03T00:00:00Z", completed_at: null };
      return jsonResponse(assessment, 201);
    }
    if (path.endsWith("/run-local-scan")) {
      responsesByControl.set("c-prev3", { scan: { status: "not_met", raw_value: { edr_process_running: false } } });
      return jsonResponse({
        assessment: { ...assessment, responses: [], scores: [] },
        scan: { agent_version: "1.0.0", scanned_at: "2026-12-03T00:00:00Z", checks: { edr_process_running: false } },
        written_controls: 1,
        evaluations: [{ code: "PREV-03", name: "Endpoint protection", scan_key: "edr_process_running", observed_status: "not_met", effective_status: "not_met" }],
      });
    }
    if (path.endsWith("/siem-sync")) {
      if (scenario === "down") {
        return jsonResponse({ error_code: "SIEM_UNAVAILABLE", message: "SIEM connector unreachable." }, 502);
      }
      responsesByControl.set("c-det2", { siem: { status: "met", raw_value: { summary: "11/12 agents active (92%)" } } });
      return jsonResponse({
        provider: "mock",
        scenario,
        written_controls: 1,
        evaluations: [{ control_code: "DET-02", siem_key: "siem_agent_coverage", status: "met", summary: "11/12 agents active (92%)" }],
        assessment: { ...assessment, status: "scanned", responses: [], scores: [] },
        evidence: buildEvidence(),
        progress: { answered: 2, total: 3, missing_codes: ["REC-02"] },
      });
    }
    if (path.endsWith("/run-all-checks")) {
      responsesByControl.set("c-rec2", {
        questionnaire: {
          status: "partial",
          raw_value: { evidence: "[Backup Restore Validation Check] Restore drill unverified", summary: "Restore drill unverified" },
        },
      });
      return jsonResponse({
        siem_reachable: scenario !== "down",
        provider: "mock",
        scenario,
        written_controls: 3,
        tasks: [
          { control_code: "PREV-03", task_name: "Endpoint EDR Scan", status: "not_met", summary: "No EDR daemon" },
          { control_code: "DET-02", task_name: "SIEM Agent Coverage", status: "met", summary: "11/12 agents active (92%)" },
          { control_code: "REC-02", task_name: "Backup Restore Validation Check", status: "partial", summary: "Restore drill unverified" },
        ],
        assessment: { ...assessment, status: "scanned", responses: [], scores: [] },
        evidence: buildEvidence(),
        progress: { answered: 3, total: 3, missing_codes: [] },
      });
    }
    if (path.endsWith("/run-control-check")) {
      const { control_id: cid } = JSON.parse(options.body);
      const ctrl = controls.find((c) => c.id === cid);
      const task = {
        control_code: ctrl.code,
        task_name: "Backup Restore Validation Check",
        method: "host",
        status: "not_met",
        summary: "No backup agent running on host.",
        checks_run: ["/proc/*/cmdline"],
        raw_value: {},
      };
      responsesByControl.set(cid, {
        questionnaire: {
          status: "not_met",
          raw_value: { evidence: `[${task.task_name}] ${task.summary}`, summary: task.summary },
        },
      });
      return jsonResponse({
        task,
        assessment: { ...assessment, responses: [{ control_id: cid, source: "questionnaire", status: "not_met", raw_value: { evidence: `[${task.task_name}] ${task.summary}` } }], scores: [] },
        evidence: buildEvidence(),
        progress: { answered: 3, total: 3, missing_codes: [] },
      });
    }
    if (path.endsWith("/progress")) {
      const missing = controls.filter((c) => {
        const s = responsesByControl.get(c.id) || {};
        return !s.siem && !s.scan && !s.questionnaire;
      }).map((c) => c.code);
      return jsonResponse({ answered: controls.length - missing.length, total: controls.length, missing_codes: missing });
    }
    if (path.endsWith("/questionnaire")) {
      const body = JSON.parse(options.body);
      for (const ans of body.answers) {
        const cur = responsesByControl.get(ans.control_id) || {};
        cur.questionnaire = { status: ans.status, raw_value: { evidence: ans.evidence } };
        responsesByControl.set(ans.control_id, cur);
      }
      return jsonResponse({ ...assessment, responses: [], scores: [] });
    }
    if (path.endsWith("/evidence")) return jsonResponse(buildEvidence());
    if (path.endsWith("/score")) {
      assessment = { ...assessment, status: "complete", completed_at: "2026-12-03T00:01:00Z" };
      scoreRows = ["prevent", "detect", "respond", "recover"].map((category) => ({ category, score: 50, overall_score: 50, maturity_level: "Defined", computed_at: "2026-12-03T00:01:00Z" }));
      return jsonResponse({ assessment_id: assessment.id, overall_score: 50, maturity_level: "Defined", categories: scoreRows });
    }
    if (path === `/assessments/${assessment?.id}`) return jsonResponse({ ...assessment, responses: [], scores: scoreRows });
    if (path.endsWith("/trend")) return jsonResponse(assessment?.status === "complete" ? [{ assessment_id: assessment.id, completed_at: assessment.completed_at, created_at: assessment.created_at, overall_score: 50, maturity_level: "Defined" }] : []);
    throw new Error(`Unexpected request: ${method} ${path}`);
  });
  vi.stubGlobal("fetch", fetchMock);

  const user = userEvent.setup();
  render(<App />);
  await user.click(screen.getByRole("button", { name: /launch quick demo workspace/i }));
  await user.click(await screen.findByRole("button", { name: /run guided auto-audit/i }));

  expect(await screen.findByRole("status")).toHaveTextContent(/guided auto-audit complete: 50\.0 \(defined\)/i);
  // Host scan not_met on PREV-03 was preserved (questionnaire only answered REC-02)
  expect(responsesByControl.get("c-prev3")?.questionnaire).toBeUndefined();
  expect(responsesByControl.get("c-rec2")?.questionnaire?.status).toBe("partial");
  expect(screen.getByText(/task verification: 11\/12 agents active/i)).toBeInTheDocument();

  // Per-control Run Check button works individually
  const checkButtons = screen.getAllByRole("button", { name: /run check/i });
  await user.click(checkButtons[2]);
  expect(await screen.findByRole("status")).toHaveTextContent(/REC-02 \(Backup Restore Validation Check\): Criteria Not met/i);

  // Test rule matcher
  await user.click(screen.getByText(/test wazuh detection rules/i));
  await user.click(screen.getByRole("button", { name: "Test Rule Match" }));
  expect(await screen.findByText(/matched rule 100100 \(t1490, level 14\)/i)).toBeInTheDocument();

  // Test SIEM offline 502 error handling
  await user.selectOptions(screen.getByLabelText("SIEM lab scenario"), "down");
  await user.click(screen.getByRole("button", { name: /sync siem evidence/i }));
  expect(await screen.findByRole("alert")).toHaveTextContent(/siem connector unreachable/i);
});

test("ignores stale localhost:8000 VITE_API_BASE_URL and uses same-origin /api/v1", async () => {
  vi.resetModules();
  vi.stubEnv("VITE_API_BASE_URL", "http://localhost:8000/api/v1");
  const fetchMock = vi.fn(async (url) => ({
    ok: true,
    status: 200,
    headers: { get: () => "application/json" },
    json: async () => ({ ok: true, calledUrl: url }),
  }));
  vi.stubGlobal("fetch", fetchMock);

  const { apiRequest } = await import("../api.js");
  await apiRequest("/health-check");
  expect(fetchMock).toHaveBeenCalledWith("http://localhost:3000/api/v1/health-check", expect.any(Object));
  vi.unstubAllEnvs();
});
