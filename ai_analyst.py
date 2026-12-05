import json
import os
from typing import Any, Dict, List


# قائمة الموديلات بالترتيب (من الأفضل إلى الأقل)
PREFERRED_MODELS = [
    "gemini-3.8-flash",
    "gemini-4-hydrogen",
    "gemini-3.5-flash-lite",
    "gemini-2.0-flash",          
]


def generate_ai_analysis(
    alert_text: str,
    iocs: Dict[str, Any],
    enrichment: Dict[str, Any],
    mitre_matches: List[Dict[str, str]],
    risk_assessment: Dict[str, Any],
) -> str:
    api_key = os.getenv("GEMINI_API_KEY", "").strip()
    if not api_key:
        return (
            "AI analysis skipped: GEMINI_API_KEY is not configured in .env. "
            "Add your Gemini API key to enable automated SOC Tier-1/Tier-2 case summaries."
        )

    try:
        from google import genai
    except ImportError:
        return "AI analysis skipped: google-genai package is not installed."

    prompt = f"""
You are a Senior SOC Analyst performing rapid alert triage.
Analyze the alert details, extracted IOCs, threat intelligence enrichment, MITRE ATT&CK mappings, and risk score below.
Provide a concise, actionable triage assessment in English using the exact sections below:

1. Executive Summary (2-3 sentences explaining what happened and whether it looks like a True Positive, False Positive, or Needs Investigation)
2. Key Findings & IOC Assessment
3. Recommended Containment & Remediation Steps (bullet points)
4. Next Investigation Queries (what logs/telemetry the analyst should check next)

--- ALERT TEXT ---
{alert_text}

--- EXTRACTED IOCS ---
{json.dumps(iocs, indent=2)}

--- THREAT INTELLIGENCE ---
{json.dumps(enrichment, indent=2)}

--- MITRE ATT&CK MAPPING ---
{json.dumps(mitre_matches, indent=2)}

--- RISK ASSESSMENT ---
{json.dumps(risk_assessment, indent=2)}
"""

    client = genai.Client(api_key=api_key)
    last_error = None

    for model_name in PREFERRED_MODELS:
        try:
            response = client.models.generate_content(
                model=model_name,
                contents=prompt,
            )
            if response.text:
                return f"**Model used:** `{model_name}`\n\n{response.text.strip()}"
        except Exception as exc:
            last_error = str(exc)
            continue

    return f"AI analysis error: All preferred models failed.\nLast error: {last_error}"