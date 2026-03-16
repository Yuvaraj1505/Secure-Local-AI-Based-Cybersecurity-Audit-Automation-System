# Synthetic Auditor

**Private AI & The "Offline" Analyst** -- Local vulnerability audit report generator powered by Ollama.

## Overview

A Python CLI tool that:
1. **Ingests** XML/JSON vulnerability scan data from a ZIP file
2. **Analyzes** findings using a local LLM (Ollama `llama3:8b`) -- fully offline
3. **Generates** a professional PDF audit report with executive summary, scoring table, detailed analysis, and recommendations

## Folder Structure

```
AXIOML/
├── main.py                 # CLI entry point & pipeline orchestrator
├── ingestion.py            # XML/JSON parser (Nmap, OpenVAS, Nessus, ZAP, generic)
├── llm_engine.py           # Ollama local API integration
├── prompts.py              # Anti-hallucination prompt templates
├── report_generator.py     # PDF report generator (fpdf2)
├── requirements.txt        # Python dependencies
├── README.md               # This file
└── sample_data/
    ├── sample_nmap_scan.xml    # Sample Nmap XML scan
    ├── sample_vuln_report.json # Sample JSON vulnerability report
    ├── sample_scan.zip         # ZIP of above for testing
    └── org_context.txt         # Sample organization context
```

## Prerequisites

1. **Python 3.10+**
2. **Ollama** installed and running with `llama3:8b` pulled:
   ```bash
   # Install Ollama from https://ollama.com/download
   ollama pull llama3:8b
   ollama serve   # if not already running
   ```

## Setup

```bash
cd AXIOML
pip install -r requirements.txt
```

## Usage

### Basic (with LLM analysis)

```bash
python main.py -i scan_data.zip -c org_context.txt -o report.pdf
```

### With inline org context

```bash
python main.py -i scan_data.zip --org-context "Acme Corp, a fintech company handling PCI-DSS payment processing" -o report.pdf
```

### Full options

```bash
python main.py \
  -i scan_data.zip \
  -o audit_report.pdf \
  -c org_context.txt \
  --org-name "Acme Financial Corp" \
  -m llama3:8b
```

### Test without Ollama (parsing + PDF only)

```bash
python main.py -i sample_data/sample_scan.zip -c sample_data/org_context.txt --skip-llm
```

## CLI Arguments

| Argument | Description | Default |
|---|---|---|
| `-i, --input` | Path to ZIP, XML, JSON, or directory | *required* |
| `-o, --output` | Output PDF path | `audit_report.pdf` |
| `-c, --context-file` | Organization context text file | None |
| `--org-context` | Org context as inline string | None |
| `--org-name` | Short org name for report header | Auto-detected |
| `-m, --model` | Ollama model name | `llama3:8b` |
| `--skip-llm` | Skip LLM analysis (test mode) | False |

## Supported Input Formats

- **Nmap XML** (`nmaprun` root element)
- **OpenVAS/GVM XML** (result-based reports)
- **Nessus XML** (`.nessus` format)
- **JSON** (generic, OWASP ZAP, vulnerability scanner outputs)
- **ZIP** containing any mix of the above

## Report Sections

1. **Cover Page** -- Title, organization, date, confidentiality notice
2. **Executive Summary** -- AI-generated board-level security posture overview
3. **Technical Scoring Table** -- Color-coded table of all findings with CVSS scores
4. **Detailed Findings** -- Per-finding AI analysis with evidence and remediation
5. **Remediation Recommendations** -- Prioritized action items by severity
6. **Appendix** -- Methodology, source files, disclaimer

## Constraints

- **Strictly Offline**: All LLM inference via local Ollama. No external API calls.
- **Anti-Hallucination**: Prompts explicitly instruct the model to only reference provided data.
- **Data Sovereignty**: Scan data never leaves the local machine.
