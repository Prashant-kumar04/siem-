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
});

test("creates a scored good demo with clearly labeled sample answers", async () => {
  const controls = [
    { id: "c1", code: "DET-01", category: "detect", rubric_version: "2026.12", name: "EDR monitoring", description: "", remediation: "", weight: 5, check_method: "questionnaire", questionnaire_prompt: "Are endpoint alerts monitored?", scan_key: null },
    { id: "c2", code: "DET-04", category: "detect", rubric_version: "2026.12", name: "Backup monitoring", description: "", remediation: "", weight: 3, check_method: "questionnaire", questionnaire_prompt: "Are backup alerts monitored?", scan_key: null },
    { id: "c3", code: "REC-02", category: "recover", rubric_version: "2026.12", name: "Restore testing", description: "", remediation: "", weight: 5, check_method: "questionnaire", questionnaire_prompt: "Are restores tested?", scan_key: null },
  ];
  let assessment = null;
  let responses = [];
  let scoreRows = [];
  const listAssessments = () => assessment ? [{ id: assessment.id, status: assessment.status, rubric_version: assessment.rubric_version, created_at: assessment.created_at, completed_at: assessment.completed_at }] : [];
  const jsonResponse = (body) => Promise.resolve({ ok: true, status: 200, headers: { get: () => "application/json" }, json: async () => body });
  const fetchMock = vi.fn(async (url, options = {}) => {
    const path = new URL(url).pathname.replace("/api/v1", "");
    const method = options.method || "GET";
    if (path === "/auth/register") {
      return jsonResponse({ access_token: "demo-token", organization: { id: "org-1", name: "Demo Org" }, user: { email: "demo@example.com" } });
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
