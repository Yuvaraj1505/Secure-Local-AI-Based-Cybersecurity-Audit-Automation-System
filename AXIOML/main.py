"""
main.py - Synthetic Auditor CLI Entry Point

Orchestrates the full pipeline:
  ZIP input → Parse → LLM Analysis → PDF Report

Usage:
  python main.py -i scan_data.zip -o report.pdf -c context.txt -m llama3
  python main.py -i scan_data.zip --org-context "Acme Corp, a fintech company..."
  python main.py -i scan_data.zip --skip-llm  (for testing without Ollama)
"""

import argparse
import json
import os
import sys
import time
from dataclasses import asdict

from ingestion import Finding, parse_zip, parse_directory
from llm_engine import (
    analyze_finding,
    check_ollama_status,
    generate_executive_summary,
    generate_risk_score,
    OllamaError,
)
from report_generator import generate_report


BANNER = r"""
  ___              _   _          _   _        _           _ _ _             
 / __|_  _ _ _  __| |_| |_  ___| |_(_)__    /_\  _  _ __| (_) |_ ___ _ _ 
 \__ \ || | ' \|  _| ' \  _/ -_)  _| / _|  / _ \| || / _` | |  _/ _ \ '_|
 |___/\_, |_||_|\__|_||_\__\___|\__|_\__| /_/ \_\_,_\__,_|_|\__\___/_|  
      |__/                                                                
                  Private AI & The "Offline" Analyst
"""


def load_org_context(args) -> tuple[str, str]:
    """Load organization context from CLI arg or file.

    Returns:
        Tuple of (org_name, org_context).
    """
    context = ""
    if args.context_file and os.path.isfile(args.context_file):
        with open(args.context_file, "r", encoding="utf-8") as f:
            context = f.read().strip()
        print(f"  [INFO] Loaded organization context from: {args.context_file}")
    elif args.org_context:
        context = args.org_context.strip()
    else:
        context = (
            "A technology organization undergoing a security assessment. "
            "No specific context was provided."
        )
        print("  [INFO] No organization context provided, using default.")

    # Extract org name (first line or first phrase)
    org_name = args.org_name or context.split(",")[0].split(".")[0].strip()[:60]
    return org_name, context


def run_pipeline(args):
    """Run the full synthetic auditor pipeline."""
    print(BANNER)
    start_time = time.time()

    # ── Step 1: Load organization context ─────────────────────────────
    print("\n[STEP 1/4] Loading organization context...")
    org_name, org_context = load_org_context(args)
    print(f"  Organization: {org_name}")

    # ── Step 2: Ingest scan data ──────────────────────────────────────
    print("\n[STEP 2/4] Ingesting scan data...")
    input_path = args.input

    if os.path.isdir(input_path):
        findings = parse_directory(input_path)
    elif input_path.lower().endswith(".zip"):
        findings = parse_zip(input_path)
    elif input_path.lower().endswith((".xml", ".json", ".csv", ".txt", ".log")):
        # Single file
        from ingestion import parse_xml_file, parse_json_file, parse_csv_file, _parse_text_evidence
        ext = input_path.lower().rsplit(".", 1)[-1]
        if ext == "xml":
            findings = parse_xml_file(input_path)
        elif ext == "json":
            findings = parse_json_file(input_path)
        elif ext == "csv":
            findings = parse_csv_file(input_path)
        else:
            findings = _parse_text_evidence(input_path)
    else:
        print(f"  [ERROR] Unsupported input format: {input_path}")
        print("  Supported: .zip, .xml, .json, .csv, .txt, .log, or a directory")
        sys.exit(1)

    if not findings:
        print("  [WARNING] No High/Critical findings found in the scan data.")
        print("  The report will be empty. Exiting.")
        sys.exit(0)

    print(f"  Found {len(findings)} High/Critical findings:")
    for i, f in enumerate(findings, 1):
        print(f"    {i}. [{f.severity}] {f.title} — {f.affected_asset}")

    # ── Step 3: LLM Analysis ─────────────────────────────────────────
    findings_dicts = [asdict(f) for f in findings]

    if args.skip_llm:
        print("\n[STEP 3/4] Skipping LLM analysis (--skip-llm flag set)")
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
            "risk_level": "High",
            "risk_score": 7,
            "summary": f"Found {len(findings)} significant vulnerabilities requiring attention.",
        }
    else:
        print(f"\n[STEP 3/4] Running LLM analysis with model '{args.model}'...")
        if not check_ollama_status(args.model):
            print("  [ERROR] Ollama is not available. Please start Ollama and pull the model.")
            print(f"         Run: ollama serve  (then) ollama pull {args.model}")
            print("  [TIP] Use --skip-llm flag to generate a report without AI analysis.")
            sys.exit(1)

        # Analyze each finding
        for i, fd in enumerate(findings_dicts, 1):
            print(f"  Analyzing finding {i}/{len(findings_dicts)}: {fd['title'][:50]}...")
            try:
                analysis = analyze_finding(
                    title=fd["title"],
                    severity=fd["severity"],
                    description=fd["description"],
                    affected_asset=fd["affected_asset"],
                    evidence=fd["evidence"],
                    cvss_score=fd["cvss_score"],
                    cve_ids=fd["cve_ids"],
                    org_context=org_context,
                    model=args.model,
                )
                fd["analysis"] = analysis
            except OllamaError as e:
                print(f"  [WARNING] LLM analysis failed for finding {i}: {e}")
                fd["analysis"] = f"[Analysis unavailable] {fd['description'][:200]}"

        # Generate executive summary
        print("  Generating executive summary...")
        total_critical = sum(1 for f in findings if f.severity == "Critical")
        total_high = sum(1 for f in findings if f.severity == "High")

        findings_summary = [
            {"title": f["title"], "severity": f["severity"],
             "affected_asset": f["affected_asset"], "cvss_score": f["cvss_score"]}
            for f in findings_dicts
        ]

        try:
            executive_summary = generate_executive_summary(
                findings_summary=findings_summary,
                org_context=org_context,
                total_critical=total_critical,
                total_high=total_high,
                model=args.model,
            )
        except OllamaError as e:
            print(f"  [WARNING] Executive summary generation failed: {e}")
            executive_summary = (
                f"Security assessment identified {len(findings)} High/Critical "
                f"vulnerabilities ({total_critical} Critical, {total_high} High)."
            )

        # Generate risk score
        print("  Generating risk score...")
        try:
            risk_info = generate_risk_score(
                total_critical=total_critical,
                total_high=total_high,
                findings_summary=findings_summary,
                model=args.model,
            )
        except OllamaError:
            risk_info = {
                "risk_level": "Critical" if total_critical > 0 else "High",
                "risk_score": min(10, 5 + total_critical * 2 + total_high),
                "summary": f"Found {total_critical} critical and {total_high} high vulnerabilities.",
            }

    # ── Step 4: Generate PDF Report ──────────────────────────────────
    print(f"\n[STEP 4/4] Generating PDF report...")
    total_critical = sum(1 for f in findings_dicts if f.get("severity") == "Critical")
    total_high = sum(1 for f in findings_dicts if f.get("severity") == "High")

    output_path = generate_report(
        findings_with_analysis=findings_dicts,
        executive_summary=executive_summary,
        risk_info=risk_info,
        org_name=org_name,
        org_context=org_context,
        output_path=args.output,
        model_name=args.model,
    )

    elapsed = time.time() - start_time
    print(f"\n{'='*60}")
    print(f"  Report generated successfully!")
    print(f"  Output: {os.path.abspath(output_path)}")
    print(f"  Findings: {total_critical} Critical, {total_high} High")
    print(f"  Time: {elapsed:.1f}s")
    print(f"{'='*60}")
    return output_path


def main():
    parser = argparse.ArgumentParser(
        description="Synthetic Auditor — Offline AI Vulnerability Report Generator",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python main.py -i scan_data.zip -o report.pdf -c context.txt
  python main.py -i scan_data.zip --org-context "Acme Corp, a fintech company..."
  python main.py -i scan_data.zip --skip-llm   (test without Ollama)
        """,
    )

    parser.add_argument(
        "-i", "--input", required=True,
        help="Path to input ZIP file, XML/JSON file, or directory containing scan data"
    )
    parser.add_argument(
        "-o", "--output", default="audit_report.pdf",
        help="Output PDF file path (default: audit_report.pdf)"
    )
    parser.add_argument(
        "-c", "--context-file", default=None,
        help="Path to a text file containing the organization context description"
    )
    parser.add_argument(
        "--org-context", default=None,
        help="Organization context as a string (alternative to -c/--context-file)"
    )
    parser.add_argument(
        "--org-name", default=None,
        help="Short organization name for the report header (auto-detected from context if omitted)"
    )
    parser.add_argument(
        "-m", "--model", default="llama3:8b",
        help="Ollama model to use (default: llama3)"
    )
    parser.add_argument(
        "--skip-llm", action="store_true",
        help="Skip LLM analysis (for testing parsing + PDF generation without Ollama)"
    )

    args = parser.parse_args()

    # Validate input
    if not os.path.exists(args.input):
        print(f"[ERROR] Input path not found: {args.input}")
        sys.exit(1)

    run_pipeline(args)


if __name__ == "__main__":
    main()
