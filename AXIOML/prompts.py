"""
prompts.py - Prompt Engineering Module

Builds structured prompts for the local LLM to analyze vulnerability findings.
Includes anti-hallucination guardrails that instruct the model to only
reference data that was actually provided.
"""


def build_finding_analysis_prompt(
    title: str,
    severity: str,
    description: str,
    affected_asset: str,
    evidence: str,
    cvss_score: float,
    cve_ids: list[str],
    org_context: str,
) -> str:
    """Build a prompt to analyze a single vulnerability finding."""
    cve_str = ", ".join(cve_ids) if cve_ids else "None identified"
    cvss_str = f"{cvss_score:.1f}" if cvss_score > 0 else "Not available"

    return f"""You are a senior cybersecurity analyst performing a vulnerability assessment for the following organization:

ORGANIZATION CONTEXT:
{org_context}

Analyze the following vulnerability finding and provide a professional assessment.

VULNERABILITY DETAILS:
- Title: {title}
- Severity: {severity}
- CVSS Score: {cvss_str}
- CVE IDs: {cve_str}
- Affected Asset: {affected_asset}
- Description: {description}
- Evidence: {evidence}

Provide your analysis in the following format:

**Risk Assessment:**
Explain why this vulnerability is dangerous specifically for this organization, considering their business context and infrastructure.

**Attack Scenario:**
Describe a realistic attack scenario where a threat actor could exploit this vulnerability against this specific organization.

**Remediation Recommendations:**
Provide 2-3 specific, actionable remediation steps prioritized by effectiveness.

IMPORTANT RULES:
- ONLY reference information provided above. Do NOT invent or hallucinate any CVEs, vulnerability details, or technical specifics that are not in the data provided.
- Base your analysis strictly on the vulnerability details given.
- Tailor your explanation to the organization context provided.
- Keep your response concise and professional (under 300 words).
"""


def build_executive_summary_prompt(
    findings_summary: list[dict],
    org_context: str,
    total_critical: int,
    total_high: int,
) -> str:
    """Build a prompt to generate an executive summary of all findings."""
    findings_text = ""
    for i, f in enumerate(findings_summary, 1):
        findings_text += f"\n{i}. [{f['severity']}] {f['title']} — {f['affected_asset']}"
        if f.get("cvss_score", 0) > 0:
            findings_text += f" (CVSS: {f['cvss_score']:.1f})"

    return f"""You are a senior cybersecurity consultant preparing an executive summary for a board-level audience.

ORGANIZATION CONTEXT:
{org_context}

VULNERABILITY SCAN RESULTS SUMMARY:
- Total Critical findings: {total_critical}
- Total High findings: {total_high}
- Total findings requiring attention: {total_critical + total_high}

FINDINGS LIST:
{findings_text}

Write a concise executive summary (150-250 words) that:
1. States the overall security posture assessment (Critical / Concerning / Moderate)
2. Highlights the top 3 most impactful vulnerabilities and their business risk
3. Provides a high-level remediation priority recommendation
4. Uses professional, non-technical language suitable for executive leadership

IMPORTANT RULES:
- ONLY reference the findings listed above. Do NOT invent or hallucinate any vulnerabilities or findings that are not listed.
- Be factual and specific, referencing actual finding titles and affected assets.
- Focus on business impact, not technical jargon.
"""


def build_risk_score_prompt(
    total_critical: int,
    total_high: int,
    findings_summary: list[dict],
) -> str:
    """Build a prompt to generate an overall risk score assessment."""
    avg_cvss = 0.0
    cvss_findings = [f for f in findings_summary if f.get("cvss_score", 0) > 0]
    if cvss_findings:
        avg_cvss = sum(f["cvss_score"] for f in cvss_findings) / len(cvss_findings)

    return f"""Based on the following vulnerability scan results, provide a brief overall risk rating.

STATISTICS:
- Critical vulnerabilities: {total_critical}
- High vulnerabilities: {total_high}
- Average CVSS score: {avg_cvss:.1f}

Respond with ONLY the following format (no additional text):
RISK_LEVEL: [Critical/High/Medium/Low]
RISK_SCORE: [1-10]
SUMMARY: [One sentence summary of overall risk posture]

IMPORTANT: Base your rating strictly on the statistics provided. Do not invent data.
"""
