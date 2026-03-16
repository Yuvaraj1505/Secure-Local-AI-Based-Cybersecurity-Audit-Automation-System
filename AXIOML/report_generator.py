"""
report_generator.py - Professional PDF Report Generator

Generates a polished, color-coded PDF audit report using fpdf2.
Includes cover page, executive summary, technical scoring table,
detailed finding analysis, and recommendations.
"""

import os
import re
from datetime import datetime

from fpdf import FPDF

# ──────────────────────────────────────────────────────────────────────
# Brand / colour constants
# ──────────────────────────────────────────────────────────────────────
COLOR_PRIMARY   = (15, 23, 42)     # slate-900
COLOR_ACCENT    = (59, 130, 246)   # blue-500
COLOR_CRITICAL  = (220, 38, 38)    # red-600
COLOR_HIGH      = (234, 88, 12)    # orange-600
COLOR_BG_LIGHT  = (241, 245, 249)  # slate-100
COLOR_WHITE     = (255, 255, 255)
COLOR_TEXT       = (30, 41, 59)    # slate-800
COLOR_TEXT_LIGHT = (100, 116, 139) # slate-500
COLOR_DIVIDER    = (203, 213, 225) # slate-300


def _severity_color(severity: str) -> tuple:
    """Return RGB tuple for severity level."""
    if severity.lower() == "critical":
        return COLOR_CRITICAL
    return COLOR_HIGH


def _safe_text(text: str) -> str:
    """Sanitize text for fpdf2 (handle encoding issues with latin-1 fonts)."""
    if not text:
        return ""
    # Replace problematic characters
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    # Remove null bytes
    text = text.replace("\x00", "")
    # Replace unicode chars that latin-1 can't encode
    replacements = {
        "\u2014": "--",   # em-dash
        "\u2013": "-",    # en-dash
        "\u2018": "'",    # left single quote
        "\u2019": "'",    # right single quote
        "\u201c": '"',    # left double quote
        "\u201d": '"',    # right double quote
        "\u2022": "*",    # bullet
        "\u2026": "...",  # ellipsis
        "\u2028": "\n",   # line separator
        "\u2029": "\n",   # paragraph separator
        "\u200b": "",     # zero-width space
        "\u200c": "",     # zero-width non-joiner
        "\u200d": "",     # zero-width joiner
        "\ufeff": "",     # byte order mark
        "\u2010": "-",    # hyphen
        "\u2011": "-",    # non-breaking hyphen
        "\u2012": "-",    # figure dash
        "\u2015": "--",   # horizontal bar
        "\u2032": "'",    # prime
        "\u2033": '"',    # double prime
        "\u2192": "->",   # right arrow
        "\u2190": "<-",   # left arrow
        "\u2713": "[x]",  # check mark
        "\u2717": "[ ]",  # ballot X
        "\u25cf": "*",    # black circle
        "\u25cb": "o",    # white circle
        "\u25a0": "#",    # black square
        "\u25a1": "[ ]",  # white square
        "\u00a0": " ",    # non-breaking space
        "\u2003": " ",    # em space
        "\u2002": " ",    # en space
    }
    for old, new in replacements.items():
        text = text.replace(old, new)
    # Strip any remaining non-latin-1 characters entirely (ignore, not replace)
    try:
        text = text.encode("latin-1", errors="ignore").decode("latin-1")
    except Exception:
        # Last resort: keep only printable ASCII
        text = "".join(c if ord(c) < 128 else "" for c in text)
    return text


class AuditReport(FPDF):
    """Custom FPDF class for the vulnerability audit report."""

    def __init__(self, org_name: str = "Organization"):
        super().__init__()
        self.org_name = org_name
        self.set_auto_page_break(auto=True, margin=25)

    def header(self):
        """Draw page header (skip on cover page)."""
        if self.page_no() == 1:
            return
        self.set_font("Helvetica", "B", 8)
        self.set_text_color(*COLOR_TEXT_LIGHT)
        self.cell(0, 6, "CONFIDENTIAL -- Synthetic Auditor Report", align="L")
        self.cell(0, 6, f"{self.org_name}", align="R", new_x="LMARGIN", new_y="NEXT")
        self.set_draw_color(*COLOR_DIVIDER)
        self.line(10, self.get_y(), 200, self.get_y())
        self.ln(4)

    def footer(self):
        """Draw page footer."""
        self.set_y(-20)
        self.set_font("Helvetica", "I", 8)
        self.set_text_color(*COLOR_TEXT_LIGHT)
        self.cell(0, 8, f"Page {self.page_no()}/{{nb}}", align="C")

    # ──────────────────────────────────────────────────────────────────
    # Cover Page
    # ──────────────────────────────────────────────────────────────────
    def add_cover_page(self, title: str, org_name: str, date_str: str):
        """Create a professional cover page."""
        self.add_page()
        self.ln(50)

        # Accent bar
        self.set_fill_color(*COLOR_ACCENT)
        self.rect(10, 40, 190, 4, "F")

        # Title
        self.set_font("Helvetica", "B", 32)
        self.set_text_color(*COLOR_PRIMARY)
        self.cell(0, 20, "VULNERABILITY", align="C", new_x="LMARGIN", new_y="NEXT")
        self.cell(0, 20, "AUDIT REPORT", align="C", new_x="LMARGIN", new_y="NEXT")
        self.ln(10)

        # Subtitle
        self.set_font("Helvetica", "", 14)
        self.set_text_color(*COLOR_ACCENT)
        self.cell(0, 10, "Synthetic Auditor -- Private AI Analysis", align="C", new_x="LMARGIN", new_y="NEXT")
        self.ln(20)

        # Org name
        self.set_font("Helvetica", "B", 18)
        self.set_text_color(*COLOR_TEXT)
        self.cell(0, 12, _safe_text(org_name), align="C", new_x="LMARGIN", new_y="NEXT")
        self.ln(10)

        # Date
        self.set_font("Helvetica", "", 12)
        self.set_text_color(*COLOR_TEXT_LIGHT)
        self.cell(0, 10, f"Report Date: {date_str}", align="C", new_x="LMARGIN", new_y="NEXT")
        self.ln(30)

        # Confidentiality notice
        self.set_fill_color(*COLOR_BG_LIGHT)
        self.rect(30, self.get_y(), 150, 30, "F")
        self.set_font("Helvetica", "B", 10)
        self.set_text_color(*COLOR_CRITICAL)
        self.set_xy(30, self.get_y() + 5)
        self.cell(150, 8, "CONFIDENTIAL", align="C", new_x="LMARGIN", new_y="NEXT")
        self.set_font("Helvetica", "", 9)
        self.set_text_color(*COLOR_TEXT)
        self.set_x(30)
        self.cell(150, 8, "This report contains sensitive security information.", align="C", new_x="LMARGIN", new_y="NEXT")

        # Bottom accent bar
        self.set_fill_color(*COLOR_ACCENT)
        self.rect(10, 280, 190, 4, "F")

    # ──────────────────────────────────────────────────────────────────
    # Section helpers
    # ──────────────────────────────────────────────────────────────────
    def _section_title(self, title: str, number: str | None = None):
        """Add a styled section title."""
        self.ln(5)
        self.set_fill_color(*COLOR_ACCENT)
        self.rect(10, self.get_y(), 3, 10, "F")
        self.set_font("Helvetica", "B", 16)
        self.set_text_color(*COLOR_PRIMARY)
        label = f"  {number}  {title}" if number else f"  {title}"
        self.cell(0, 10, label, new_x="LMARGIN", new_y="NEXT")
        self.ln(3)

    def _sub_section(self, title: str):
        """Add a styled sub-section title."""
        self.set_font("Helvetica", "B", 12)
        self.set_text_color(*COLOR_PRIMARY)
        self.cell(0, 8, _safe_text(title), new_x="LMARGIN", new_y="NEXT")
        self.ln(2)

    def _body_text(self, text: str):
        """Add body text paragraph."""
        self.set_font("Helvetica", "", 10)
        self.set_text_color(*COLOR_TEXT)
        self.multi_cell(0, 5, _safe_text(text))
        self.ln(2)

    def _severity_badge(self, severity: str):
        """Draw an inline severity badge."""
        color = _severity_color(severity)
        x = self.get_x()
        y = self.get_y()
        self.set_fill_color(*color)
        badge_w = self.get_string_width(severity.upper()) + 6
        self.rect(x, y, badge_w, 6, "F")
        self.set_font("Helvetica", "B", 8)
        self.set_text_color(*COLOR_WHITE)
        self.set_xy(x, y)
        self.cell(badge_w, 6, severity.upper(), align="C")
        self.set_xy(x + badge_w + 3, y)

    # ──────────────────────────────────────────────────────────────────
    # Executive Summary section
    # ──────────────────────────────────────────────────────────────────
    def add_executive_summary(self, summary_text: str, risk_info: dict,
                               total_critical: int, total_high: int):
        """Add the executive summary page."""
        self.add_page()
        self._section_title("Executive Summary", "01")

        # Risk score box
        risk_level = risk_info.get("risk_level", "High")
        risk_score = risk_info.get("risk_score", 7)

        if risk_level.lower() == "critical":
            box_color = COLOR_CRITICAL
        elif risk_level.lower() == "high":
            box_color = COLOR_HIGH
        else:
            box_color = COLOR_ACCENT

        self.set_fill_color(*COLOR_BG_LIGHT)
        y_start = self.get_y()
        self.rect(10, y_start, 190, 28, "F")

        # Risk level label
        self.set_xy(15, y_start + 3)
        self.set_font("Helvetica", "B", 10)
        self.set_text_color(*COLOR_TEXT_LIGHT)
        self.cell(40, 5, "OVERALL RISK:")

        self.set_fill_color(*box_color)
        badge_text = f"  {risk_level.upper()}  "
        badge_w = self.get_string_width(badge_text) + 4
        self.rect(self.get_x(), y_start + 2, badge_w, 7, "F")
        self.set_text_color(*COLOR_WHITE)
        self.set_font("Helvetica", "B", 9)
        self.cell(badge_w, 5, badge_text, align="C")

        # Stats
        self.set_xy(15, y_start + 12)
        self.set_font("Helvetica", "", 10)
        self.set_text_color(*COLOR_TEXT)
        self.cell(60, 5, f"Risk Score: {risk_score}/10")
        self.cell(60, 5, f"Critical Findings: {total_critical}")
        self.cell(60, 5, f"High Findings: {total_high}")

        self.set_xy(15, y_start + 19)
        self.set_text_color(*COLOR_TEXT_LIGHT)
        self.set_font("Helvetica", "I", 9)
        risk_summary = risk_info.get("summary", "")
        self.cell(0, 5, _safe_text(risk_summary)[:120])

        self.set_y(y_start + 32)

        # Summary text from LLM
        self._body_text(summary_text)

    # ──────────────────────────────────────────────────────────────────
    # Technical Scoring Table
    # ──────────────────────────────────────────────────────────────────
    def add_scoring_table(self, findings: list[dict]):
        """Add the technical scoring table."""
        self.add_page()
        self._section_title("Technical Scoring Table", "02")

        # Table header
        col_widths = [10, 55, 20, 18, 52, 35]  # ID, Title, Severity, CVSS, Asset, CVEs
        headers = ["#", "Vulnerability", "Severity", "CVSS", "Affected Asset", "CVE IDs"]

        self.set_fill_color(*COLOR_PRIMARY)
        self.set_text_color(*COLOR_WHITE)
        self.set_font("Helvetica", "B", 8)

        for i, (header, w) in enumerate(zip(headers, col_widths)):
            self.cell(w, 7, header, border=1, fill=True, align="C")
        self.ln()

        # Table rows
        self.set_font("Helvetica", "", 7)
        for idx, f in enumerate(findings, 1):
            if self.get_y() > 260:
                self.add_page()
                # Re-draw header
                self.set_fill_color(*COLOR_PRIMARY)
                self.set_text_color(*COLOR_WHITE)
                self.set_font("Helvetica", "B", 8)
                for header, w in zip(headers, col_widths):
                    self.cell(w, 7, header, border=1, fill=True, align="C")
                self.ln()
                self.set_font("Helvetica", "", 7)

            # Alternate row colors
            if idx % 2 == 0:
                self.set_fill_color(*COLOR_BG_LIGHT)
                fill = True
            else:
                self.set_fill_color(*COLOR_WHITE)
                fill = True

            sev = f.get("severity", "")
            if sev.lower() == "critical":
                self.set_text_color(*COLOR_CRITICAL)
            elif sev.lower() == "high":
                self.set_text_color(*COLOR_HIGH)
            else:
                self.set_text_color(*COLOR_TEXT)

            row_data = [
                str(idx),
                _safe_text(f.get("title", ""))[:40],
                sev,
                f"{f.get('cvss_score', 0):.1f}" if f.get("cvss_score", 0) > 0 else "N/A",
                _safe_text(f.get("affected_asset", ""))[:35],
                ", ".join(f.get("cve_ids", []))[:25] or "N/A",
            ]
            for val, w in zip(row_data, col_widths):
                self.cell(w, 6, val, border=1, fill=fill, align="C")
            self.ln()

        self.set_text_color(*COLOR_TEXT)

    # ──────────────────────────────────────────────────────────────────
    # Detailed Findings
    # ──────────────────────────────────────────────────────────────────
    def add_detailed_findings(self, findings_with_analysis: list[dict]):
        """Add detailed finding analysis sections."""
        self.add_page()
        self._section_title("Detailed Findings", "03")

        for idx, f in enumerate(findings_with_analysis, 1):
            # Check if we need a new page
            if self.get_y() > 200:
                self.add_page()

            # Finding header with severity badge
            self.set_font("Helvetica", "B", 11)
            self.set_text_color(*COLOR_PRIMARY)
            self.cell(0, 8, f"Finding {idx}: {_safe_text(f.get('title', '')[:60])}",
                      new_x="LMARGIN", new_y="NEXT")

            # Severity + metadata line
            self._severity_badge(f.get("severity", "High"))
            self.set_font("Helvetica", "", 9)
            self.set_text_color(*COLOR_TEXT_LIGHT)
            cvss_str = f"CVSS: {f.get('cvss_score', 0):.1f}" if f.get("cvss_score", 0) > 0 else ""
            cves_str = ", ".join(f.get("cve_ids", []))
            meta = f"  Asset: {_safe_text(f.get('affected_asset', '')[:40])}"
            if cvss_str:
                meta += f"  |  {cvss_str}"
            if cves_str:
                meta += f"  |  {cves_str[:40]}"
            self.cell(0, 6, meta, new_x="LMARGIN", new_y="NEXT")
            self.set_x(10)  # Reset to left margin
            self.ln(2)

            # Divider
            self.set_draw_color(*COLOR_DIVIDER)
            self.line(10, self.get_y(), 200, self.get_y())
            self.ln(3)

            # AI Analysis
            analysis = f.get("analysis", "")
            if analysis:
                self.set_x(10)  # Ensure left margin alignment
                self._sub_section("AI Analysis")
                self.set_x(10)
                self._format_analysis_text(analysis)

            # Raw Evidence (collapsible in spirit — shortened)
            evidence = f.get("evidence", "")
            if evidence:
                self.set_x(10)  # Ensure left margin alignment
                self._sub_section("Evidence")
                self.set_fill_color(*COLOR_BG_LIGHT)
                self.set_x(10)
                self.set_font("Courier", "", 7)
                self.set_text_color(*COLOR_TEXT_LIGHT)

                # Truncate evidence for readability
                evidence_short = _safe_text(evidence[:500])
                evidence_short = evidence_short.encode('latin-1', 'replace').decode('latin-1')
                self.multi_cell(0, 4, evidence_short)
                self.ln(3)

            # Separator between findings
            self.set_draw_color(*COLOR_ACCENT)
            self.set_line_width(0.3)
            self.line(10, self.get_y(), 200, self.get_y())
            self.set_line_width(0.2)
            self.ln(5)

    def _format_analysis_text(self, text: str):
        """
        Safely format AI analysis text for PDF rendering.
        Prevents FPDF layout crashes due to long strings or unicode.
        """
        # ── Base font setup ─────────────────────────────────────
        self.set_font("Helvetica", "", 9)
        self.set_text_color(*COLOR_TEXT)

        # ── Global sanitization ─────────────────────────────────
        if not text:
            return

        # Ensure safe text conversion
        text = _safe_text(text)

        # Remove unsupported unicode characters
        text = text.encode("latin-1", "replace").decode("latin-1")

        # Break extremely long continuous strings (prevents crash)
        text = re.sub(r"\S{80,}", "[truncated-long-text]", text)

        # Full usable width (page width minus left+right margins)
        usable_w = self.w - self.l_margin - self.r_margin

        lines = text.split("\n")

        for line in lines:
            stripped = line.strip()

            if not stripped:
                self.ln(2)
                continue

            # Extra safety against long tokens
            stripped = re.sub(r"\S{80,}", "[truncated]", stripped)

            # Always reset to left margin before each line
            self.set_x(self.l_margin)

            # ── Bold Markdown Headers ( **Title** ) ─────────────
            bold_match = re.match(r"^\*\*(.*?)\*\*:?\s*(.*)", stripped)
            if bold_match:
                header_text = bold_match.group(1)
                rest = bold_match.group(2)

                self.set_font("Helvetica", "B", 9)
                self.set_text_color(*COLOR_ACCENT)
                self.multi_cell(usable_w, 5, header_text)

                self.set_font("Helvetica", "", 9)
                self.set_text_color(*COLOR_TEXT)

                if rest:
                    self.set_x(self.l_margin)
                    self.multi_cell(usable_w, 4.5, rest)

            # ── Bullet Points ────────────────────────────────────
            elif stripped.startswith(("-", "*", "•")):
                content = stripped.lstrip("-*• ").strip()
                self.set_x(self.l_margin + 5)
                self.multi_cell(usable_w - 5, 4.5, f"- {content}")

            # ── Normal Paragraph ─────────────────────────────────
            else:
                self.multi_cell(usable_w, 4.5, stripped)

        self.ln(2)

    # ──────────────────────────────────────────────────────────────────
    # Recommendations
    # ──────────────────────────────────────────────────────────────────
    def add_recommendations(self, findings_with_analysis: list[dict]):
        """Add prioritized recommendations section."""
        self.add_page()
        self._section_title("Remediation Recommendations", "04")

        self._body_text(
            "The following remediation priorities are ordered by severity and "
            "potential business impact. Critical findings should be addressed "
            "within 24-48 hours, High severity findings within 1-2 weeks."
        )

        # Priority 1 — Critical
        critical_findings = [f for f in findings_with_analysis if f.get("severity") == "Critical"]
        if critical_findings:
            self.ln(3)
            self._sub_section("Priority 1 — Critical (Immediate Action Required)")
            self.set_fill_color(255, 235, 235)
            y_start = self.get_y()
            for i, f in enumerate(critical_findings, 1):
                if self.get_y() > 270:
                    self.add_page()
                self.set_font("Helvetica", "B", 9)
                self.set_text_color(*COLOR_CRITICAL)
                self.cell(0, 5, f"  {i}. {_safe_text(f.get('title', ''))[:70]}",
                          new_x="LMARGIN", new_y="NEXT")
                self.set_font("Helvetica", "", 8)
                self.set_text_color(*COLOR_TEXT)
                self.cell(0, 4, f"     Asset: {_safe_text(f.get('affected_asset', '')[:60])}",
                          new_x="LMARGIN", new_y="NEXT")
                self.ln(2)

        # Priority 2 — High
        high_findings = [f for f in findings_with_analysis if f.get("severity") == "High"]
        if high_findings:
            self.ln(3)
            self._sub_section("Priority 2 — High (Address Within 1-2 Weeks)")
            for i, f in enumerate(high_findings, 1):
                if self.get_y() > 270:
                    self.add_page()
                self.set_font("Helvetica", "B", 9)
                self.set_text_color(*COLOR_HIGH)
                self.cell(0, 5, f"  {i}. {_safe_text(f.get('title', ''))[:70]}",
                          new_x="LMARGIN", new_y="NEXT")
                self.set_font("Helvetica", "", 8)
                self.set_text_color(*COLOR_TEXT)
                self.cell(0, 4, f"     Asset: {_safe_text(f.get('affected_asset', '')[:60])}",
                          new_x="LMARGIN", new_y="NEXT")
                self.ln(2)

    # ──────────────────────────────────────────────────────────────────
    # Appendix
    # ──────────────────────────────────────────────────────────────────
    def add_appendix(self, source_files: list[str], model_name: str, org_context: str):
        """Add appendix with methodology and source info."""
        self.add_page()
        self._section_title("Appendix", "05")

        self._sub_section("Methodology")
        self._body_text(
            "This report was generated using the Synthetic Auditor tool, which employs "
            "a secure, fully offline AI pipeline. Vulnerability scan data was parsed from "
            "provided XML/JSON files, and each finding was analyzed by a locally-running "
            f"large language model ({model_name}) via Ollama. No data was transmitted "
            "externally at any point during the analysis process."
        )

        self._sub_section("Source Files Processed")
        for sf in source_files:
            self.set_font("Helvetica", "", 9)
            self.set_text_color(*COLOR_TEXT)
            self.cell(0, 5, f"  - {_safe_text(sf)}", new_x="LMARGIN", new_y="NEXT")
        self.ln(3)

        self._sub_section("Organization Context Used")
        self._body_text(org_context)

        self._sub_section("Report Generated")
        self._body_text(datetime.now().strftime("%Y-%m-%d %H:%M:%S"))

        self._sub_section("Disclaimer")
        self.set_font("Helvetica", "I", 8)
        self.set_text_color(*COLOR_TEXT_LIGHT)
        self.multi_cell(0, 4,
            "This report is generated by an AI-assisted tool and should be reviewed "
            "by qualified security professionals before taking action. The tool analyzes "
            "only the data provided and does not perform live vulnerability scanning. "
            "Findings and recommendations are based on the scan data supplied and the "
            "AI model's analysis. The tool operates fully offline with no external "
            "data transmission."
        )


# ──────────────────────────────────────────────────────────────────────
# Public API
# ──────────────────────────────────────────────────────────────────────

def generate_report(
    findings_with_analysis: list[dict],
    executive_summary: str,
    risk_info: dict,
    org_name: str,
    org_context: str,
    output_path: str,
    model_name: str = "llama3",
) -> str:
    """Generate the full PDF audit report.

    Args:
        findings_with_analysis: List of finding dicts with 'analysis' key added.
        executive_summary: LLM-generated executive summary text.
        risk_info: Dict with risk_level, risk_score, summary.
        org_name: Short name of the organization.
        org_context: Full organization context description.
        output_path: Path for the output PDF file.
        model_name: Name of the LLM model used.

    Returns:
        The output path of the generated PDF.
    """
    total_critical = sum(1 for f in findings_with_analysis if f.get("severity") == "Critical")
    total_high = sum(1 for f in findings_with_analysis if f.get("severity") == "High")
    source_files = list(set(f.get("source_file", "") for f in findings_with_analysis))

    report = AuditReport(org_name=org_name)
    report.alias_nb_pages()

    # 1. Cover page
    date_str = datetime.now().strftime("%B %d, %Y")
    report.add_cover_page("Vulnerability Audit Report", org_name, date_str)

    # 2. Executive summary
    report.add_executive_summary(executive_summary, risk_info, total_critical, total_high)

    # 3. Technical scoring table
    report.add_scoring_table(findings_with_analysis)

    # 4. Detailed findings
    report.add_detailed_findings(findings_with_analysis)

    # 5. Recommendations
    report.add_recommendations(findings_with_analysis)

    # 6. Appendix
    report.add_appendix(source_files, model_name, org_context)

    # Write PDF
    report.output(output_path)
    return output_path
