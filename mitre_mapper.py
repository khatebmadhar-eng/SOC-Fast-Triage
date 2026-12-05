import re
from typing import Dict, List


MITRE_RULES = [
    {
        "technique_id": "T1566.001",
        "technique_name": "Phishing: Spearphishing Attachment",
        "tactic": "Initial Access",
        "patterns": [r"phishing", r"attachment", r"\.iso\b", r"\.lnk\b", r"macro", r"invoice.*\.zip"],
    },
    {
        "technique_id": "T1566.002",
        "technique_name": "Phishing: Spearphishing Link",
        "tactic": "Initial Access",
        "patterns": [r"phishing", r"malicious url", r"credential harvest", r"login\.microsoft", r"hxxps?://"],
    },
    {
        "technique_id": "T1059.001",
        "technique_name": "Command and Scripting Interpreter: PowerShell",
        "tactic": "Execution",
        "patterns": [r"powershell", r"-enc\b", r"-encodedcommand", r"iex\s*\(", r"invoke-expression", r"downloadstring"],
    },
    {
        "technique_id": "T1059.003",
        "technique_name": "Command and Scripting Interpreter: Windows Command Shell",
        "tactic": "Execution",
        "patterns": [r"cmd\.exe", r"/c\s+", r"batch script", r"\.bat\b"],
    },
    {
        "technique_id": "T1110",
        "technique_name": "Brute Force",
        "tactic": "Credential Access",
        "patterns": [r"brute\s*force", r"failed login", r"multiple failed", r"event\s*id\s*4625", r"password spray"],
    },
    {
        "technique_id": "T1078",
        "technique_name": "Valid Accounts",
        "tactic": "Initial Access / Persistence",
        "patterns": [r"impossible travel", r"unusual sign-in", r"compromised account", r"event\s*id\s*4624", r"anomalous login"],
    },
    {
        "technique_id": "T1053.005",
        "technique_name": "Scheduled Task/Job: Scheduled Task",
        "tactic": "Persistence",
        "patterns": [r"schtasks", r"scheduled task", r"event\s*id\s*4698"],
    },
    {
        "technique_id": "T1547.001",
        "technique_name": "Boot or Logon Autostart Execution: Registry Run Keys",
        "tactic": "Persistence",
        "patterns": [r"currentversion\\run", r"reg add", r"autorun", r"startup folder"],
    },
    {
        "technique_id": "T1003.001",
        "technique_name": "OS Credential Dumping: LSASS Memory",
        "tactic": "Credential Access",
        "patterns": [r"lsass", r"mimikatz", r"sekurlsa", r"procdump.*lsass"],
    },
    {
        "technique_id": "T1071.001",
        "technique_name": "Application Layer Protocol: Web Protocols",
        "tactic": "Command and Control",
        "patterns": [r"c2\b", r"command and control", r"beacon", r"cobalt strike", r"outbound http", r"suspicious user-agent"],
    },
    {
        "technique_id": "T1041",
        "technique_name": "Exfiltration Over C2 Channel",
        "tactic": "Exfiltration",
        "patterns": [r"exfiltration", r"large outbound", r"data transfer", r"archive.*upload"],
    },
    {
        "technique_id": "T1486",
        "technique_name": "Data Encrypted for Impact",
        "tactic": "Impact",
        "patterns": [r"ransomware", r"vssadmin.*delete", r"shadow copy", r"encrypted files", r"ransom note"],
    },
]


def map_mitre_techniques(alert_text: str) -> List[Dict[str, str]]:
    matches: List[Dict[str, str]] = []
    lowered = alert_text.lower()

    for rule in MITRE_RULES:
        matched_keywords = []
        for pattern in rule["patterns"]:
            if re.search(pattern, lowered, flags=re.IGNORECASE):
                matched_keywords.append(pattern)

        if matched_keywords:
            matches.append({
                "technique_id": rule["technique_id"],
                "technique_name": rule["technique_name"],
                "tactic": rule["tactic"],
                "matched_indicators": ", ".join(matched_keywords),
            })

    return matches