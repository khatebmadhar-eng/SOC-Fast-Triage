def evaluate_risk(vt_res: dict, abuse_res: dict | None = None) -> tuple[int, str, str]:
    """
    حساب درجة الخطورة (0-100) وتحديد مستوى الشدة والإجراء المقترح للمحلل
    بناءً على نتائج VirusTotal و AbuseIPDB.
    """
    score = 0

    if isinstance(vt_res, dict) and "error" not in vt_res:
        malicious = vt_res.get("malicious", 0) or 0
        suspicious = vt_res.get("suspicious", 0) or 0

        if malicious >= 10:
            score += 75
        elif malicious >= 4:
            score += 55
        elif malicious >= 1:
            score += 35

        score += min(suspicious * 5, 15)

    if isinstance(abuse_res, dict) and "error" not in abuse_res:
        abuse_score = abuse_res.get("abuse_score", 0) or 0
        total_reports = abuse_res.get("total_reports", 0) or 0

        if abuse_score >= 80:
            score += 35
        elif abuse_score >= 50:
            score += 25
        elif abuse_score >= 20:
            score += 10

        if total_reports >= 50:
            score += 10
        elif total_reports >= 10:
            score += 5

    score = max(0, min(score, 100))

    if score >= 80:
        severity = "CRITICAL"
        action = "Isolate host / Block IOC immediately & open incident"
    elif score >= 50:
        severity = "HIGH"
        action = "Block IOC at perimeter/EDR & hunt related activity"
    elif score >= 25:
        severity = "MEDIUM"
        action = "Monitor closely & correlate with SIEM/proxy logs"
    else:
        severity = "LOW / BENIGN"
        action = "No immediate block; document and close if expected"

    return score, severity, action