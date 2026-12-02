import os
import json
import urllib.request
import urllib.error


GEMINI_MODEL = "gemini-2.5-flash"


def analyze_incident_with_ai(
    alert_text: str,
    iocs: dict,
    results: list[dict],
    mitre_techniques: list[str],
) -> dict | None:
    """
    تحليل اختياري للحالة عبر Gemini API لإنتاج:
    1) ملخص تحقيقي مقترح للمحلل
    2) شرح مبسط للأوامر المشفرة أو السلوك المشبوه
    3) خطوات استجابة أولية مرتبة حسب الأولوية
    """
    api_key = os.getenv("GEMINI_API_KEY", "").strip()
    if not api_key:
        return None

    compact_context = {
        "alert_excerpt": alert_text[:2500],
        "decoded_base64": iocs.get("base64", []),
        "mitre_techniques": mitre_techniques,
        "enriched_iocs": results,
    }

    prompt = (
        "You are a senior SOC & Incident Response analyst. "
        "Analyze the following triage data and respond ONLY in valid JSON with keys: "
        "'executive_summary' (concise Arabic summary for a SOC case note), "
        "'behavior_explanation' (clear Arabic explanation of commands/techniques observed), "
        "'next_steps' (array of 3 to 5 prioritized actionable response steps in Arabic).\n\n"
        f"TRIAGE_DATA:\n{json.dumps(compact_context, ensure_ascii=False)}"
    )

    url = (
        f"https://generativelanguage.googleapis.com/v1beta/models/"
        f"{GEMINI_MODEL}:generateContent?key={api_key}"
    )
    payload = {
        "contents": [{"parts": [{"text": prompt}]}],
        "generationConfig": {
            "responseMimeType": "application/json",
            "temperature": 0.2,
        },
    }

    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )

    try:
        with urllib.request.urlopen(req, timeout=25) as resp:
            body = json.loads(resp.read().decode("utf-8"))
            candidates = body.get("candidates", [])
            if not candidates:
                return None
            parts = candidates[0].get("content", {}).get("parts", [])
            raw_text = "".join(p.get("text", "") for p in parts).strip()
            return json.loads(raw_text)
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, KeyError, ValueError):
        return None