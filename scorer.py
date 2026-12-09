from typing import Any, Dict, List


def _confidence_label(confidence_score: int) -> str:
    if confidence_score >= 80:
        return "HIGH"
    if confidence_score >= 50:
        return "MEDIUM"
    return "LOW"


def calculate_risk_score(
    alert_text: str,
    enrichment: Dict[str, Any],
    mitre_matches: List[Dict[str, str]],
) -> Dict[str, Any]:
    score = 0
    confidence = 15  # Baseline confidence for raw alert ingestion
    reasons: List[str] = []
    evidence: List[Dict[str, Any]] = []
    signal_categories = set()

    def add_signal(
        category: str,
        source: str,
        indicator: str,
        detail: str,
        points: int,
        confidence_boost: int,
    ) -> None:
        nonlocal score, confidence
        score += points
        confidence += confidence_boost
        signal_categories.add(category)
        reasons.append(f"{detail} (+{points})")
        evidence.append(
            {
                "category": category,
                "source": source,
                "indicator": indicator,
                "detail": detail,
                "score_impact": points,
            }
        )

    for ip, sources in enrichment.get("ips", {}).items():
        vt = sources.get("virustotal", {})
        abuse = sources.get("abuseipdb", {})

        vt_mal = vt.get("malicious", 0) if vt.get("status") == "ok" else 0
        if vt_mal >= 5:
            add_signal(
                category="threat_intel",
                source="VirusTotal",
                indicator=ip,
                detail=f"IP {ip} flagged malicious by {vt_mal} VirusTotal engines",
                points=35,
                confidence_boost=25,
            )
        elif vt_mal >= 1:
            add_signal(
                category="threat_intel",
                source="VirusTotal",
                indicator=ip,
                detail=f"IP {ip} flagged malicious by {vt_mal} VirusTotal engine(s)",
                points=20,
                confidence_boost=15,
            )

        abuse_score = abuse.get("abuse_confidence_score", 0) if abuse.get("status") == "ok" else 0
        if abuse_score >= 80:
            add_signal(
                category="threat_intel",
                source="AbuseIPDB",
                indicator=ip,
                detail=f"IP {ip} has {abuse_score}% AbuseIPDB confidence score",
                points=30,
                confidence_boost=20,
            )
        elif abuse_score >= 40:
            add_signal(
                category="threat_intel",
                source="AbuseIPDB",
                indicator=ip,
                detail=f"IP {ip} has {abuse_score}% AbuseIPDB confidence score",
                points=15,
                confidence_boost=12,
            )

        if abuse.get("is_tor"):
            add_signal(
                category="anonymization",
                source="AbuseIPDB",
                indicator=ip,
                detail=f"IP {ip} is a known Tor exit node",
                points=10,
                confidence_boost=10,
            )

    for domain, sources in enrichment.get("domains", {}).items():
        vt = sources.get("virustotal", {})
        vt_mal = vt.get("malicious", 0) if vt.get("status") == "ok" else 0
        if vt_mal >= 3:
            add_signal(
                category="threat_intel",
                source="VirusTotal",
                indicator=domain,
                detail=f"Domain {domain} flagged malicious by {vt_mal} VirusTotal engines",
                points=30,
                confidence_boost=20,
            )
        elif vt_mal >= 1:
            add_signal(
                category="threat_intel",
                source="VirusTotal",
                indicator=domain,
                detail=f"Domain {domain} flagged malicious by {vt_mal} VirusTotal engine(s)",
                points=15,
                confidence_boost=12,
            )

    for url, sources in enrichment.get("urls", {}).items():
        vt = sources.get("virustotal", {})
        vt_mal = vt.get("malicious", 0) if vt.get("status") == "ok" else 0
        if vt_mal >= 3:
            add_signal(
                category="threat_intel",
                source="VirusTotal",
                indicator=url,
                detail=f"URL {url} flagged malicious by {vt_mal} VirusTotal engines",
                points=35,
                confidence_boost=20,
            )
        elif vt_mal >= 1:
            add_signal(
                category="threat_intel",
                source="VirusTotal",
                indicator=url,
                detail=f"URL {url} flagged malicious by {vt_mal} VirusTotal engine(s)",
                points=20,
                confidence_boost=12,
            )

    for file_hash, sources in enrichment.get("hashes", {}).items():
        vt = sources.get("virustotal", {})
        vt_mal = vt.get("malicious", 0) if vt.get("status") == "ok" else 0
        short_hash = f"{file_hash[:16]}..."
        if vt_mal >= 5:
            add_signal(
                category="malware_intel",
                source="VirusTotal",
                indicator=short_hash,
                detail=f"Hash {short_hash} flagged malicious by {vt_mal} VirusTotal engines",
                points=45,
                confidence_boost=25,
            )
        elif vt_mal >= 1:
            add_signal(
                category="malware_intel",
                source="VirusTotal",
                indicator=short_hash,
                detail=f"Hash {short_hash} flagged malicious by {vt_mal} VirusTotal engine(s)",
                points=25,
                confidence_boost=15,
            )

    if mitre_matches:
        mitre_points = min(len(mitre_matches) * 8, 24)
        mitre_conf = min(len(mitre_matches) * 6, 18)
        techniques = ", ".join(
            f"{m.get('technique_id', 'T-UNK')} ({m.get('technique_name', 'Technique')})"
            for m in mitre_matches[:4]
        )
        add_signal(
            category="mitre_attack",
            source="MITRE Mapper",
            indicator="ATT&CK",
            detail=f"Matched {len(mitre_matches)} MITRE ATT&CK technique(s): {techniques}",
            points=mitre_points,
            confidence_boost=mitre_conf,
        )

    high_risk_terms = [
        "ransomware",
        "mimikatz",
        "lsass",
        "cobalt strike",
        "encodedcommand",
        "vssadmin",
    ]
    lowered = alert_text.lower()
    matched_terms = [term for term in high_risk_terms if term in lowered]
    if matched_terms:
        add_signal(
            category="behavioral",
            source="Alert Heuristic",
            indicator=", ".join(matched_terms),
            detail=f"High-severity behavioral indicators found: {', '.join(matched_terms)}",
            points=15,
            confidence_boost=12,
        )

    # Corroboration bonus when multiple independent signal types agree
    if len(signal_categories) >= 2:
        confidence += 10

    final_score = min(score, 100)
    confidence_score = min(max(confidence, 10), 100)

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
        "confidence_score": confidence_score,
        "confidence_level": _confidence_label(confidence_score),
        "evidence": evidence,
        "reasons": reasons if reasons else ["No malicious threat intelligence hits detected"],
    }