from typing import Any, Dict, List


def calculate_risk_score(
    alert_text: str,
    enrichment: Dict[str, Any],
    mitre_matches: List[Dict[str, str]],
) -> Dict[str, Any]:
    score = 0
    reasons: List[str] = []

    for ip, sources in enrichment.get("ips", {}).items():
        vt = sources.get("virustotal", {})
        abuse = sources.get("abuseipdb", {})

        vt_mal = vt.get("malicious", 0) if vt.get("status") == "ok" else 0
        if vt_mal >= 5:
            score += 35
            reasons.append(f"IP {ip} flagged malicious by {vt_mal} VirusTotal engines (+35)")
        elif vt_mal >= 1:
            score += 20
            reasons.append(f"IP {ip} flagged malicious by {vt_mal} VirusTotal engine(s) (+20)")

        abuse_score = abuse.get("abuse_confidence_score", 0) if abuse.get("status") == "ok" else 0
        if abuse_score >= 80:
            score += 30
            reasons.append(f"IP {ip} has {abuse_score}% AbuseIPDB confidence score (+30)")
        elif abuse_score >= 40:
            score += 15
            reasons.append(f"IP {ip} has {abuse_score}% AbuseIPDB confidence score (+15)")

        if abuse.get("is_tor"):
            score += 10
            reasons.append(f"IP {ip} is a known Tor exit node (+10)")

    for domain, sources in enrichment.get("domains", {}).items():
        vt = sources.get("virustotal", {})
        vt_mal = vt.get("malicious", 0) if vt.get("status") == "ok" else 0
        if vt_mal >= 3:
            score += 30
            reasons.append(f"Domain {domain} flagged malicious by {vt_mal} VirusTotal engines (+30)")
        elif vt_mal >= 1:
            score += 15
            reasons.append(f"Domain {domain} flagged malicious by {vt_mal} VirusTotal engine(s) (+15)")

    for url, sources in enrichment.get("urls", {}).items():
        vt = sources.get("virustotal", {})
        vt_mal = vt.get("malicious", 0) if vt.get("status") == "ok" else 0
        if vt_mal >= 3:
            score += 35
            reasons.append(f"URL {url} flagged malicious by {vt_mal} VirusTotal engines (+35)")
        elif vt_mal >= 1:
            score += 20
            reasons.append(f"URL {url} flagged malicious by {vt_mal} VirusTotal engine(s) (+20)")

    for file_hash, sources in enrichment.get("hashes", {}).items():
        vt = sources.get("virustotal", {})
        vt_mal = vt.get("malicious", 0) if vt.get("status") == "ok" else 0
        if vt_mal >= 5:
            score += 45
            reasons.append(f"Hash {file_hash[:16]}... flagged malicious by {vt_mal} VirusTotal engines (+45)")
        elif vt_mal >= 1:
            score += 25
            reasons.append(f"Hash {file_hash[:16]}... flagged malicious by {vt_mal} VirusTotal engine(s) (+25)")

    if mitre_matches:
        mitre_points = min(len(mitre_matches) * 8, 24)
        score += mitre_points
        reasons.append(f"Matched {len(mitre_matches)} MITRE ATT&CK technique(s) (+{mitre_points})")

    high_risk_terms = ["ransomware", "mimikatz", "lsass", "cobalt strike", "encodedcommand", "vssadmin"]
    lowered = alert_text.lower()
    matched_terms = [term for term in high_risk_terms if term in lowered]
    if matched_terms:
        score += 15
        reasons.append(f"High-severity behavioral indicators found: {', '.join(matched_terms)} (+15)")

    final_score = min(score, 100)

    if final_score >= 80:
        severity = "CRITICAL"
    elif final_score >= 55:
        severity = "HIGH"
    elif final_score >= 25:
        severity = "MEDIUM"
    else:
        severity = "LOW"

    return {
        "score": final_score,
        "severity": severity,
        "reasons": reasons if reasons else ["No malicious threat intelligence hits detected"],
    }