import os
import re
import uuid
from datetime import datetime
from pathlib import Path

from fpdf import FPDF

from modules.history import HistoryError, get_investigation, save_investigation, save_report_record

BASE_DIR = Path(__file__).resolve().parent.parent
REPORTS_DIR = BASE_DIR / "reports"

RECOMMENDATION_RE = re.compile(
    r"(?:^|\n)\s*(?:#+\s*)?\*{0,2}RECOMMENDATIONS?\s*:?\*{0,2}\s*(.*?)(?:\n\s*(?:#+\s*)?\*{0,2}LIMITATIONS?\s*:?\*{0,2}|\Z)",
    re.IGNORECASE | re.DOTALL,
)


def _load_fonts(pdf):
    windir = os.environ.get("WINDIR", r"C:\Windows")
    regular = Path(windir) / "Fonts" / "arial.ttf"
    bold = Path(windir) / "Fonts" / "arialbd.ttf"
    if regular.exists() and bold.exists():
        pdf.add_font("Arial", "", str(regular))
        pdf.add_font("Arial", "B", str(bold))
        return "Arial"
    return "Helvetica"


def _plain(value, ascii_only=False):
    text = "" if value is None else str(value)
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    # Strip non-BMP characters (e.g. emojis) that TTF/Helvetica cannot render cleanly.
    text = "".join(ch for ch in text if ord(ch) <= 0xFFFF)
    if ascii_only:
        text = text.encode("latin-1", errors="replace").decode("latin-1")
    return text.strip() or "Not recorded."


def _recommendations(result):
    match = RECOMMENDATION_RE.search(result or "")
    if not match:
        return (
            "The stored analysis does not include a separate "
            "recommendations section. No actions were added by the report."
        )
    text = match.group(1).strip()
    if not text:
        return (
            "The stored analysis includes a recommendations heading "
            "but no recommendation text."
        )
    return text


def _conclusion(investigation):
    status = investigation.get("status") or "Success"
    risk = investigation.get("risk_level")
    if status == "Failed":
        return (
            "This investigation did not complete successfully. "
            "The report records the failure and does not infer findings "
            "or a risk level from it."
        )
    if risk:
        return (
            f"The stored analysis classified risk as {risk}. "
            "This report repeats that classification and does not add findings."
        )
    return (
        "The stored investigation does not include a risk classification. "
        "This report does not assign one."
    )


class _ReportPDF(FPDF):
    def __init__(self, font_name):
        super().__init__()
        self.font_name = font_name
        self.set_auto_page_break(auto=True, margin=18)

    def footer(self):
        self.set_y(-14)
        self.set_font(self.font_name, size=9)
        self.set_text_color(100, 116, 139)
        self.cell(
            0,
            8,
            f"CyberShield AI  |  Security incident report  |  Page {self.page_no()}/{{nb}}",
            align="C",
        )


def _section(pdf, title, body, ascii_only=False):
    pdf.ln(2)
    pdf.set_font(pdf.font_name, "B", 13)
    pdf.set_text_color(14, 116, 144)
    pdf.multi_cell(0, 8, title)
    pdf.ln(1)
    pdf.set_font(pdf.font_name, size=11)
    pdf.set_text_color(30, 41, 59)
    pdf.multi_cell(0, 6, _plain(body, ascii_only=ascii_only))
    pdf.ln(1)


def get_report_file_bytes(file_name):
    """Safely load a previously saved report PDF from the reports directory."""
    if not file_name:
        return None
    reports_root = REPORTS_DIR.resolve()
    target = (reports_root / Path(file_name).name).resolve()
    if target.parent != reports_root or not target.is_file():
        return None
    return target.read_bytes()


def generate_report(investigation_id):
    investigation = get_investigation(investigation_id)
    if investigation is None:
        raise HistoryError(f"Investigation #{investigation_id} was not found.")

    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    generated = datetime.now()
    report_uid = f"CS-{generated.strftime('%Y%m%d-%H%M%S')}-{uuid.uuid4().hex[:6].upper()}"
    file_name = f"{report_uid}.pdf"
    path = REPORTS_DIR / file_name

    pdf = _ReportPDF("Helvetica")
    font_name = _load_fonts(pdf)
    pdf.font_name = font_name
    ascii_only = font_name == "Helvetica"
    pdf.alias_nb_pages()
    pdf.add_page()

    pdf.set_fill_color(11, 17, 32)
    pdf.rect(0, 0, 210, 32, "F")
    pdf.set_xy(12, 8)
    pdf.set_font(font_name, "B", 18)
    pdf.set_text_color(125, 211, 252)
    pdf.cell(0, 8, "CyberShield AI", new_x="LMARGIN", new_y="NEXT")
    pdf.set_x(12)
    pdf.set_font(font_name, size=11)
    pdf.set_text_color(226, 232, 240)
    pdf.cell(0, 7, "Security Incident Report", new_x="LMARGIN", new_y="NEXT")
    pdf.ln(12)

    risk = investigation.get("risk_level") or "Not provided by the analysis."
    elapsed = investigation.get("processing_time")
    elapsed_text = (
        f"{elapsed:.1f} seconds" if isinstance(elapsed, (int, float)) else "Not recorded."
    )
    meta = (
        f"Report ID: {report_uid}\n"
        f"Generated: {generated.strftime('%Y-%m-%d %H:%M:%S')}\n"
        f"Investigation ID: {investigation['id']}\n"
        f"Investigation time: {investigation['timestamp']}\n"
        f"Investigation type: {investigation['analysis_type']}\n"
        f"Status: {investigation.get('status') or 'Success'}\n"
        f"Processing time: {elapsed_text}"
    )
    _section(pdf, "Report details", meta, ascii_only=ascii_only)
    _section(pdf, "User request", investigation["user_request"], ascii_only=ascii_only)
    _section(pdf, "Analysis findings", investigation["result"], ascii_only=ascii_only)
    _section(pdf, "Risk assessment", risk, ascii_only=ascii_only)
    _section(
        pdf,
        "Recommended security actions",
        _recommendations(investigation["result"]),
        ascii_only=ascii_only,
    )
    _section(pdf, "Conclusion", _conclusion(investigation), ascii_only=ascii_only)

    pdf.output(str(path))
    pdf_bytes = path.read_bytes()

    title = f"Security report for investigation #{investigation['id']}"
    save_report_record(
        report_uid=report_uid,
        investigation_id=investigation["id"],
        title=title,
        file_name=file_name,
        analysis_type=investigation["analysis_type"],
    )
    save_investigation(
        analysis_type="Security Report",
        user_request=f"Generate a PDF report for investigation #{investigation['id']}.",
        result=(
            f"Report {report_uid} was generated from investigation "
            f"#{investigation['id']} ({investigation['analysis_type']}). "
            f"File: {file_name}."
        ),
        status="Success",
        risk_level=None,
        processing_time=None,
    )
    return {
        "report_uid": report_uid,
        "file_name": file_name,
        "path": path,
        "pdf_bytes": pdf_bytes,
        "title": title,
    }
