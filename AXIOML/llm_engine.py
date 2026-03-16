"""
llm_engine.py - Local LLM Integration Module

Communicates with Ollama's local REST API to generate vulnerability
analyses using locally-running language models. Fully offline — no
external API calls.
"""

import json
import sys
import time

import requests


OLLAMA_BASE_URL = "http://localhost:11434"
DEFAULT_MODEL = "llama3:8b"
REQUEST_TIMEOUT = 120  # seconds per request


class OllamaError(Exception):
    """Raised when Ollama communication fails."""
    pass


def check_ollama_status(model: str = DEFAULT_MODEL) -> bool:
    """Check if Ollama is running and the specified model is available.

    Compares the full model name (e.g., 'llama3:8b') directly against
    the list returned by Ollama's /api/tags endpoint. Does NOT split
    or strip model tags.
    """
    print(f"  [DEBUG] Checking Ollama status at {OLLAMA_BASE_URL}/api/tags")
    print(f"  [DEBUG] Looking for model: '{model}'")
    try:
        resp = requests.get(f"{OLLAMA_BASE_URL}/api/tags", timeout=10)
        print(f"  [DEBUG] Ollama /api/tags responded with status {resp.status_code}")
        resp.raise_for_status()
        models_data = resp.json()

        # Build list of all available model names (full names with tags)
        available_models = [m["name"] for m in models_data.get("models", [])]
        print(f"  [DEBUG] Available models: {available_models}")

        # Direct full-name match (e.g., "llama3:8b" == "llama3:8b")
        if model in available_models:
            print(f"  [OK] Model '{model}' found.")
            return True

        # Try appending ":latest" if user gave untagged name
        # (Ollama stores "llama3:latest" but user might pass "llama3")
        if ":" not in model:
            model_with_latest = f"{model}:latest"
            if model_with_latest in available_models:
                print(f"  [OK] Model '{model}' matched as '{model_with_latest}'.")
                return True

        # No match found
        print(f"  [ERROR] Model '{model}' not found in Ollama.")
        print(f"  [INFO] Available models: {available_models}")
        print(f"  [INFO] To download, run:  ollama pull {model}")
        return False

    except requests.ConnectionError:
        print("  [ERROR] Cannot connect to Ollama at " + OLLAMA_BASE_URL)
        print("  [INFO] Start Ollama with:  ollama serve")
        return False
    except requests.Timeout:
        print("  [ERROR] Ollama connection timed out.")
        return False
    except Exception as e:
        print(f"  [ERROR] Ollama status check failed: {type(e).__name__}: {e}")
        return False


def generate(prompt: str, model: str = DEFAULT_MODEL, temperature: float = 0.3) -> str:
    """Send a prompt to the local Ollama instance and return the response.

    Args:
        prompt: The prompt text to send.
        model: Name of the Ollama model to use.
        temperature: Sampling temperature (lower = more deterministic).

    Returns:
        The generated text response.

    Raises:
        OllamaError: If communication with Ollama fails.
    """
    payload = {
        "model": model,
        "prompt": prompt,
        "stream": False,
        "options": {
            "temperature": 0.1,
            "num_predict": 300,
        },
    }

    print(f"  [DEBUG] Sending request to Ollama: model={model}, prompt_len={len(prompt)}")
    try:
        resp = requests.post(
            f"{OLLAMA_BASE_URL}/api/generate",
            json=payload,
            timeout=REQUEST_TIMEOUT,
        )
        print(f"  [DEBUG] Ollama /api/generate responded with status {resp.status_code}")
        resp.raise_for_status()
        data = resp.json()
        response_text = data.get("response", "").strip()
        print(f"  [DEBUG] Ollama response length: {len(response_text)} chars")
        return response_text
    except requests.ConnectionError:
        raise OllamaError(
            "Cannot connect to Ollama. Please ensure Ollama is running "
            "(start with 'ollama serve') and the model is downloaded "
            f"('ollama pull {model}')."
        )
    except requests.Timeout:
        raise OllamaError(
            f"Ollama request timed out after {REQUEST_TIMEOUT}s. "
            "The model may be too large for your hardware."
        )
    except requests.HTTPError as e:
        raise OllamaError(f"Ollama HTTP error: {e}")
    except json.JSONDecodeError:
        raise OllamaError("Invalid response from Ollama (not valid JSON).")


def analyze_finding(
    title: str,
    severity: str,
    description: str,
    affected_asset: str,
    evidence: str,
    cvss_score: float,
    cve_ids: list[str],
    org_context: str,
    model: str = DEFAULT_MODEL,
) -> str:
    """Analyze a single vulnerability finding using the LLM."""
    from prompts import build_finding_analysis_prompt

    prompt = build_finding_analysis_prompt(
        title=title,
        severity=severity,
        description=description,
        affected_asset=affected_asset,
        evidence=evidence,
        cvss_score=cvss_score,
        cve_ids=cve_ids,
        org_context=org_context,
    )
    return generate(prompt, model=model)


def generate_executive_summary(
    findings_summary: list[dict],
    org_context: str,
    total_critical: int,
    total_high: int,
    model: str = DEFAULT_MODEL,
) -> str:
    """Generate an executive summary of all findings."""
    from prompts import build_executive_summary_prompt

    prompt = build_executive_summary_prompt(
        findings_summary=findings_summary,
        org_context=org_context,
        total_critical=total_critical,
        total_high=total_high,
    )
    return generate(prompt, model=model)


def generate_risk_score(
    total_critical: int,
    total_high: int,
    findings_summary: list[dict],
    model: str = DEFAULT_MODEL,
) -> dict:
    """Generate an overall risk score assessment.

    Returns a dict with keys: risk_level, risk_score, summary.
    """
    from prompts import build_risk_score_prompt

    prompt = build_risk_score_prompt(total_critical, total_high, findings_summary)
    response = generate(prompt, model=model)

    # Parse structured response
    result = {"risk_level": "High", "risk_score": 7, "summary": response}
    for line in response.split("\n"):
        line = line.strip()
        if line.startswith("RISK_LEVEL:"):
            result["risk_level"] = line.split(":", 1)[1].strip()
        elif line.startswith("RISK_SCORE:"):
            try:
                result["risk_score"] = int(line.split(":", 1)[1].strip())
            except ValueError:
                pass
        elif line.startswith("SUMMARY:"):
            result["summary"] = line.split(":", 1)[1].strip()

    return result
