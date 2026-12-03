from app.models import Assessment, ControlDefinition, ControlResponse, Organization, ScoreResult
from app.services.scoring import effective_response


def _pdf_escape(text: str) -> str:
    return text.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def _build_simple_pdf(lines: list[str]) -> bytes:
    content_lines = ["BT", "/F1 10 Tf", "14 TL", "50 780 Td"]
    for index, line in enumerate(lines[:48]):
        if index:
            content_lines.append("T*")
        content_lines.append(f"({_pdf_escape(line[:120])}) Tj")
    content_lines.append("ET")
    stream = "\n".join(content_lines).encode("latin-1", errors="replace")

    objects = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>",
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
        b"<< /Length " + str(len(stream)).encode("ascii") + b" >>\nstream\n" + stream + b"\nendstream",
    ]

    pdf = bytearray(b"%PDF-1.4\n")
    offsets = []
    for number, obj in enumerate(objects, start=1):
        offsets.append(len(pdf))
        pdf.extend(f"{number} 0 obj\n".encode("ascii"))
        pdf.extend(obj)
        pdf.extend(b"\nendobj\n")
    xref_offset = len(pdf)
    pdf.extend(f"xref\n0 {len(objects) + 1}\n".encode("ascii"))
    pdf.extend(b"0000000000 65535 f \n")
    for offset in offsets:
        pdf.extend(f"{offset:010d} 00000 n \n".encode("ascii"))
    pdf.extend(
        f"trailer << /Size {len(objects) + 1} /Root 1 0 R >>\nstartxref\n{xref_offset}\n%%EOF\n".encode("ascii")
    )
    return bytes(pdf)


def build_assessment_report_pdf(
    organization: Organization,
    assessment: Assessment,
    scores: list[ScoreResult],
    controls: list[ControlDefinition],
    responses: list[ControlResponse],
) -> bytes:
    score_by_category = {score.category: score for score in scores}
    overall = scores[0].overall_score if scores else 0.0
    maturity = scores[0].maturity_level if scores else "Initial"
    by_control_source = {}
    for response in responses:
        by_control_source.setdefault(response.control_id, {})[response.source] = response

    lines = [
        "Ransomware Readiness Assessment Report",
        f"Organization: {organization.name} ({organization.industry}, {organization.size})",
        f"Assessment: {assessment.id}",
        f"Rubric version: {assessment.rubric_version}",
        f"Overall score: {overall:.2f} - {maturity}",
        "",
        "Category scores:",
    ]
    for category in ("prevent", "detect", "respond", "recover"):
        score = score_by_category.get(category)
        lines.append(f"- {category.title()}: {score.score:.2f}" if score else f"- {category.title()}: not scored")

    lines.extend(["", "Priority remediation:"])
    failed = []
    selected_responses = {}
    for control in controls:
        response, source, conflict = effective_response(control, by_control_source.get(control.id, {}))
        selected_responses[control.id] = (response, source, conflict)
        if response is None or response.status != "met":
            failed.append(control)
    if not failed:
        lines.append("- All controls are currently met.")
    else:
        for control in failed[:18]:
            response, source, conflict = selected_responses[control.id]
            source_label = {"questionnaire": "self-reported", "scan": "host-scan"}.get(source, "unknown")
            conflict_label = " [conflicting evidence]" if conflict else ""
            status_label = response.status.replace("_", " ") if response else "unanswered"
            lines.append(
                f"- {control.code} ({status_label}; {source_label}{conflict_label}) {control.name}: {control.remediation}"
            )
    return _build_simple_pdf(lines)

