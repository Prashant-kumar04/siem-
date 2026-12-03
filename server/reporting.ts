import { CATEGORIES, effectiveResponse } from "./scoring.js";
import {
  Assessment,
  ControlDefinition,
  ControlResponse,
  Organization,
  ScoreResult,
  SourceLiteral,
} from "./types.js";

function pdfEscape(text: string): string {
  return text
    .replace(/[^\x20-\x7e]/g, " ")
    .replace(/\\/g, "\\\\")
    .replace(/\(/g, "\\(")
    .replace(/\)/g, "\\)");
}

function wrapLine(text: string, maxChars = 92): string[] {
  if (text.length <= maxChars) return [text];
  const words = text.split(/\s+/);
  const lines: string[] = [];
  let current = "";
  for (const word of words) {
    if (!current) {
      current = word;
    } else if (current.length + 1 + word.length <= maxChars) {
      current += ` ${word}`;
    } else {
      lines.push(current);
      current = word;
    }
  }
  if (current) lines.push(current);
  return lines.length ? lines : [""];
}

function buildMultiPagePdf(rawLines: string[]): Buffer {
  const wrapped: string[] = [];
  for (const line of rawLines) {
    if (!line) {
      wrapped.push("");
    } else {
      wrapped.push(...wrapLine(line, 92));
    }
  }

  const linesPerPage = 48;
  const pages: string[][] = [];
  for (let i = 0; i < wrapped.length; i += linesPerPage) {
    pages.push(wrapped.slice(i, i + linesPerPage));
  }
  if (pages.length === 0) pages.push(["Ransomware Readiness Assessment Report"]);

  // Object layout:
  // 1: Catalog
  // 2: Pages
  // 3: Font (/Helvetica)
  // For each page i: Page obj = 4 + i*2, Content obj = 5 + i*2
  const objects: Buffer[] = [];
  const pageObjNumbers: number[] = [];

  for (let i = 0; i < pages.length; i++) {
    pageObjNumbers.push(4 + i * 2);
  }

  objects.push(Buffer.from("<< /Type /Catalog /Pages 2 0 R >>", "ascii"));
  objects.push(
    Buffer.from(
      `<< /Type /Pages /Kids [${pageObjNumbers.map((n) => `${n} 0 R`).join(" ")}] /Count ${pages.length} >>`,
      "ascii",
    ),
  );
  objects.push(Buffer.from("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>", "ascii"));

  pages.forEach((pageLines, i) => {
    const contentObjNum = 5 + i * 2;
    const contentLines = ["BT", "/F1 10 Tf", "14 TL", "48 756 Td"];
    pageLines.forEach((line, idx) => {
      if (idx > 0) contentLines.push("T*");
      contentLines.push(`(${pdfEscape(line)}) Tj`);
    });
    contentLines.push("T*", `(Page ${i + 1} of ${pages.length}) Tj`, "ET");
    const stream = Buffer.from(contentLines.join("\n"), "latin1");

    objects.push(
      Buffer.from(
        `<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 3 0 R >> >> /Contents ${contentObjNum} 0 R >>`,
        "ascii",
      ),
    );
    objects.push(
      Buffer.concat([
        Buffer.from(`<< /Length ${stream.length} >>\nstream\n`, "ascii"),
        stream,
        Buffer.from("\nendstream", "ascii"),
      ]),
    );
  });

  const chunks: Buffer[] = [Buffer.from("%PDF-1.4\n", "ascii")];
  let byteLen = chunks[0].length;
  const offsets: number[] = [];

  objects.forEach((obj, idx) => {
    offsets.push(byteLen);
    const header = Buffer.from(`${idx + 1} 0 obj\n`, "ascii");
    const footer = Buffer.from("\nendobj\n", "ascii");
    chunks.push(header, obj, footer);
    byteLen += header.length + obj.length + footer.length;
  });

  const xrefOffset = byteLen;
  const xrefLines = [`xref\n0 ${objects.length + 1}\n`, "0000000000 65535 f \n"];
  for (const offset of offsets) {
    xrefLines.push(`${String(offset).padStart(10, "0")} 00000 n \n`);
  }
  xrefLines.push(`trailer << /Size ${objects.length + 1} /Root 1 0 R >>\nstartxref\n${xrefOffset}\n%%EOF\n`);
  chunks.push(Buffer.from(xrefLines.join(""), "ascii"));

  return Buffer.concat(chunks);
}

export function buildAssessmentReportPdf(
  organization: Organization,
  assessment: Assessment,
  scores: ScoreResult[],
  controls: ControlDefinition[],
  responses: ControlResponse[],
): Buffer {
  const scoreByCategory = new Map(scores.map((score) => [score.category, score]));
  const overall = scores.length ? scores[0].overall_score : 0.0;
  const maturity = scores.length ? scores[0].maturity_level : "Initial";

  const byControlSource = new Map<string, Partial<Record<SourceLiteral, ControlResponse>>>();
  for (const response of responses) {
    const entry = byControlSource.get(response.control_id) || {};
    entry[response.source] = response;
    byControlSource.set(response.control_id, entry);
  }

  const sourceCounts = { siem: 0, scan: 0, questionnaire: 0, unanswered: 0, conflicts: 0 };
  const selectedResponses = new Map<
    string,
    [ControlResponse | null, SourceLiteral | null, boolean]
  >();
  const failed: ControlDefinition[] = [];

  for (const control of controls) {
    const tuple = effectiveResponse(control, byControlSource.get(control.id) || {});
    selectedResponses.set(control.id, tuple);
    const [response, source, conflict] = tuple;
    if (source === "siem") sourceCounts.siem += 1;
    else if (source === "scan") sourceCounts.scan += 1;
    else if (source === "questionnaire") sourceCounts.questionnaire += 1;
    else sourceCounts.unanswered += 1;
    if (conflict) sourceCounts.conflicts += 1;
    if (!response || response.status !== "met") {
      failed.push(control);
    }
  }

  // Order failed/partial controls by weight descending, then code ascending
  failed.sort((a, b) => {
    if (b.weight !== a.weight) return b.weight - a.weight;
    return a.code.localeCompare(b.code);
  });

  const lines: string[] = [
    "Ransomware Readiness Assessment Report",
    `Organization: ${organization.name} (${organization.industry}, ${organization.size})`,
    `Assessment ID: ${assessment.id}`,
    `Rubric version: ${assessment.rubric_version}`,
    `Generated: ${new Date().toISOString()}`,
    `Overall score: ${overall.toFixed(2)} - ${maturity}`,
    "",
    "Category scores:",
  ];

  for (const category of CATEGORIES) {
    const score = scoreByCategory.get(category);
    const title = category.charAt(0).toUpperCase() + category.slice(1);
    lines.push(score ? `- ${title}: ${score.score.toFixed(2)}` : `- ${title}: not scored`);
  }

  lines.push(
    "",
    "Verification sources:",
    `- System-observed (SIEM): ${sourceCounts.siem} controls`,
    `- Host-observed (scan agent): ${sourceCounts.scan} controls`,
    `- Self-reported (questionnaire): ${sourceCounts.questionnaire} controls`,
    `- Unanswered: ${sourceCounts.unanswered} controls`,
    `- Evidence conflicts flagged: ${sourceCounts.conflicts}`,
  );

  lines.push("", `Priority remediation (${failed.length} control(s), ordered by weight):`);
  if (failed.length === 0) {
    lines.push("- All controls are currently met.");
  } else {
    const sourceLabels: Record<string, string> = {
      questionnaire: "self-reported",
      scan: "host-observed",
      siem: "system-observed (SIEM)",
    };
    for (const control of failed) {
      const [response, source, conflict] = selectedResponses.get(control.id) || [null, null, false];
      const sourceLabel = source ? sourceLabels[source] || "unknown" : "unknown";
      const conflictLabel = conflict ? " [conflicting evidence]" : "";
      const statusLabel = response ? response.status.replace(/_/g, " ") : "unanswered";
      lines.push(
        `- [W${control.weight}] ${control.code} (${statusLabel}; ${sourceLabel}${conflictLabel}) ${control.name}: ${control.remediation}`,
      );
    }
  }

  return buildMultiPagePdf(lines);
}
