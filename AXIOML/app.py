"""
app.py - Synthetic Auditor Flask Web Interface

Provides a local web UI for the Synthetic Auditor pipeline.
Runs entirely offline, using Ollama (llama3:8b) for LLM analysis.

Usage:
    python app.py                    # Start on http://127.0.0.1:5000
    python app.py --port 8080        # Start on http://127.0.0.1:8080

The CLI entry point (main.py) is fully preserved and unmodified.
"""

import argparse
import os
import sys
import tempfile
import time
import uuid
from dataclasses import asdict

from flask import (
    Flask,
    flash,
    redirect,
    render_template,
    request,
    send_file,
    url_for,
)

from ingestion import (
    Finding,
    parse_csv_file,
    parse_directory,
    parse_json_file,
    parse_xml_file,
    parse_zip,
    _parse_text_evidence,
)
from llm_engine import (
    OllamaError,
    analyze_finding,
    check_ollama_status,
    generate_executive_summary,
    generate_risk_score,
)
from report_generator import generate_report

# ────────────────────────────────────────────────────────────────
# App Setup
# ────────────────────────────────────────────────────────────────

app = Flask(__name__)
app.secret_key = os.urandom(24)

UPLOAD_DIR = os.path.join(tempfile.gettempdir(), "synth_auditor_uploads")
REPORT_DIR = os.path.join(tempfile.gettempdir(), "synth_auditor_reports")
os.makedirs(UPLOAD_DIR, exist_ok=True)
os.makedirs(REPORT_DIR, exist_ok=True)

DEFAULT_MODEL = "llama3:8b"


# ────────────────────────────────────────────────────────────────
# Routes
# ────────────────────────────────────────────────────────────────

@app.route("/")
def index():
    """Render the main upload page."""
    ollama_ok = False
    try:
        ollama_ok = check_ollama_status(DEFAULT_MODEL)
    except Exception:
        pass
    return render_template("index.html", ollama_ok=ollama_ok)


@app.route("/analyze", methods=["POST"])
def analyze():
    """Handle file upload and run the analysis pipeline."""
    start_time = time.time()

    # ── Validate upload ──────────────────────────────────────────
    if "scan_file" not in request.files:
        flash("No file uploaded.", "error")
        return redirect(url_for("index"))

    scan_file = request.files["scan_file"]
    if scan_file.filename == "":
        flash("No file selected.", "error")
        return redirect(url_for("index"))

    # ── Save uploaded file ───────────────────────────────────────
    job_id = str(uuid.uuid4())[:8]
    job_dir = os.path.join(UPLOAD_DIR, job_id)
    os.makedirs(job_dir, exist_ok=True)

    filename = scan_file.filename
    save_path = os.path.join(job_dir, filename)
    scan_file.save(save_path)

    # ── Organization context ─────────────────────────────────────
    org_context = request.form.get("org_context", "").strip()

    # Check for context file upload
    if "context_file" in request.files:
        ctx_file = request.files["context_file"]
        if ctx_file.filename:
            ctx_content = ctx_file.read().decode("utf-8", errors="replace").strip()
            if ctx_content:
                org_context = ctx_content

    if not org_context:
        org_context = (
            "A technology organization undergoing a security assessment. "
            "No specific context was provided."
        )

    org_name = request.form.get("org_name", "").strip()
    if not org_name:
        org_name = org_context.split(",")[0].split(".")[0].strip()[:60]

    # ── Model / skip-llm ─────────────────────────────────────────
    model = request.form.get("model", DEFAULT_MODEL).strip() or DEFAULT_MODEL
    skip_llm = "skip_llm" in request.form

    # ── Step 1: Parse scan data ──────────────────────────────────
    ext = os.path.splitext(filename)[1].lower()
    try:
        if ext == ".zip":
            findings = parse_zip(save_path)
        elif ext == ".xml":
            findings = parse_xml_file(save_path)
        elif ext == ".json":
            findings = parse_json_file(save_path)
        elif ext == ".csv":
            findings = parse_csv_file(save_path)
        elif ext in (".txt", ".log"):
            findings = _parse_text_evidence(save_path)
        else:
            flash(f"Unsupported file type: {ext}. Use .zip, .xml, .json, .csv, .txt, or .log", "error")
            return redirect(url_for("index"))
    except Exception as e:
        import traceback
        traceback.print_exc()
        flash(f"Error parsing file: {e}", "error")
        return redirect(url_for("index"))

    if not findings:
        flash("No High/Critical findings found in the uploaded scan data.", "warning")
        return redirect(url_for("index"))

    # ── Step 2: LLM Analysis ────────────────────────────────────
    findings_dicts = [asdict(f) for f in findings]
    total_critical = sum(1 for f in findings if f.severity == "Critical")
    total_high = sum(1 for f in findings if f.severity == "High")

    if skip_llm:
        for fd in findings_dicts:
            fd["analysis"] = (
                f"[LLM analysis skipped] This {fd['severity']} severity vulnerability "
                f"({fd['title']}) affects {fd['affected_asset']}. "
                f"{fd['description'][:200]}"
            )
        executive_summary = (
            f"This security assessment identified {len(findings)} High/Critical "
            f"vulnerabilities across the scanned infrastructure. A thorough review "
            f"and remediation plan is recommended."
        )
        risk_info = {
            "risk_level": "Critical" if total_critical > 0 else "High",
            "risk_score": min(10, 5 + total_critical * 2 + total_high),
            "summary": f"Found {total_critical} critical and {total_high} high vulnerabilities.",
        }
    else:
        # Check Ollama
        print(f"  [WEB] Checking Ollama for model '{model}'...")
        if not check_ollama_status(model):
            flash(
                f"Ollama is not available or model '{model}' not found. "
                "Start Ollama and pull the model, or check 'Skip LLM'.",
                "error",
            )
            return redirect(url_for("index"))

        # Analyze each finding
        llm_failures = 0
        for i, fd in enumerate(findings_dicts, 1):
            print(f"  [WEB] Analyzing finding {i}/{len(findings_dicts)}: {fd['title'][:60]}")
            try:
                fd["analysis"] = analyze_finding(
                    title=fd["title"],
                    severity=fd["severity"],
                    description=fd["description"],
                    affected_asset=fd["affected_asset"],
                    evidence=fd["evidence"],
                    cvss_score=fd["cvss_score"],
                    cve_ids=fd["cve_ids"],
                    org_context=org_context,
                    model=model,
                )
                print(f"  [WEB] Finding {i} analysis complete ({len(fd['analysis'])} chars)")
            except OllamaError as e:
                llm_failures += 1
                print(f"  [ERROR] LLM analysis failed for finding {i}: {type(e).__name__}: {e}")
                fd["analysis"] = (
                    f"[LLM ERROR] Analysis failed: {e}\n\n"
                    f"Fallback description: {fd['description'][:300]}"
                )

        if llm_failures > 0:
            print(f"  [WARNING] {llm_failures}/{len(findings_dicts)} findings had LLM failures")
            flash(
                f"Warning: {llm_failures} out of {len(findings_dicts)} findings "
                f"failed LLM analysis. Check console for details.",
                "warning",
            )

        # Executive summary
        findings_summary = [
            {"title": f["title"], "severity": f["severity"],
             "affected_asset": f["affected_asset"], "cvss_score": f["cvss_score"]}
            for f in findings_dicts
        ]
        print("  [WEB] Generating executive summary...")
        try:
            executive_summary = generate_executive_summary(
                findings_summary=findings_summary,
                org_context=org_context,
                total_critical=total_critical,
                total_high=total_high,
                model=model,
            )
            print(f"  [WEB] Executive summary complete ({len(executive_summary)} chars)")
        except OllamaError as e:
            print(f"  [ERROR] Executive summary generation failed: {type(e).__name__}: {e}")
            flash(f"Executive summary LLM call failed: {e}", "warning")
            executive_summary = (
                f"Security assessment identified {len(findings)} High/Critical "
                f"vulnerabilities ({total_critical} Critical, {total_high} High). "
                f"[Note: AI-generated summary unavailable due to LLM error]"
            )

        # Risk score
        print("  [WEB] Generating risk score...")
        try:
            risk_info = generate_risk_score(
                total_critical=total_critical,
                total_high=total_high,
                findings_summary=findings_summary,
                model=model,
            )
            print(f"  [WEB] Risk score complete: {risk_info}")
        except OllamaError as e:
            print(f"  [ERROR] Risk score generation failed: {type(e).__name__}: {e}")
            flash(f"Risk score LLM call failed, using calculated fallback: {e}", "warning")
            risk_info = {
                "risk_level": "Critical" if total_critical > 0 else "High",
                "risk_score": min(10, 5 + total_critical * 2 + total_high),
                "summary": f"Found {total_critical} critical and {total_high} high vulnerabilities.",
            }

    # ── Step 3: Generate PDF ─────────────────────────────────────
    report_filename = f"audit_report_{job_id}.pdf"
    report_path = os.path.join(REPORT_DIR, report_filename)

    try:
        generate_report(
            findings_with_analysis=findings_dicts,
            executive_summary=executive_summary,
            risk_info=risk_info,
            org_name=org_name,
            org_context=org_context,
            output_path=report_path,
            model_name=model,
        )
    except Exception as e:
        flash(f"Error generating PDF: {e}", "error")
        return redirect(url_for("index"))

    elapsed = time.time() - start_time

    return render_template(
        "result.html",
        org_name=org_name,
        total_findings=len(findings),
        total_critical=total_critical,
        total_high=total_high,
        findings=findings_dicts[:20],  # Show top 20 in summary
        risk_info=risk_info,
        elapsed=f"{elapsed:.1f}",
        report_filename=report_filename,
        skip_llm=skip_llm,
        model=model,
    )


@app.route("/download/<filename>")
def download(filename):
    """Serve the generated PDF report."""
    path = os.path.join(REPORT_DIR, filename)
    if not os.path.isfile(path):
        flash("Report not found. Please generate a new one.", "error")
        return redirect(url_for("index"))
    return send_file(path, as_attachment=True, download_name=filename)


# ────────────────────────────────────────────────────────────────
# Entry Point
# ────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Synthetic Auditor Web Interface")
    parser.add_argument("--host", default="127.0.0.1", help="Host to bind (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=5000, help="Port to bind (default: 5000)")
    parser.add_argument("--debug", action="store_true", help="Enable Flask debug mode")
    args = parser.parse_args()

    print(r"""
  ___              _   _          _   _        _           _ _ _             
 / __|_  _ _ _  __| |_| |_  ___| |_(_)__    /_\  _  _ __| (_) |_ ___ _ _ 
 \__ \ || | ' \|  _| ' \  _/ -_)  _| / _|  / _ \| || / _` | |  _/ _ \ '_|
 |___/\_, |_||_|\__|_||_\__\___|\___|_\__| /_/ \_\_,_\__,_|_|\__\___/_|  
      |__/                                                                
              Web Interface - http://{}:{}
""".format(args.host, args.port))

    app.run(host=args.host, port=args.port, debug=args.debug)
