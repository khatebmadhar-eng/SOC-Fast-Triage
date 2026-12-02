MITRE_RULES = [
    {
        "keywords": ["powershell", "encodedcommand", "iex", "invoke-expression", "cmd.exe", "wscript", "cscript"],
        "technique": "T1059 - Command and Scripting Interpreter",
        "tactic": "Execution",
        "url": "https://attack.mitre.org/techniques/T1059/",
    },
    {
        "keywords": ["downloadstring", "webclient", "certutil", "bitsadmin", "curl", "wget", "invoke-webrequest"],
        "technique": "T1105 - Ingress Tool Transfer",
        "tactic": "Command and Control",
        "url": "https://attack.mitre.org/techniques/T1105/",
    },
    {
        "keywords": ["c2", "command and control", "beacon", "callback"],
        "technique": "T1071 - Application Layer Protocol",
        "tactic": "Command and Control",
        "url": "https://attack.mitre.org/techniques/T1071/",
    },
    {
        "keywords": ["lsass", "mimikatz", "sekurlsa", "credential", "sam", "ntds.dit"],
        "technique": "T1003 - OS Credential Dumping",
        "tactic": "Credential Access",
        "url": "https://attack.mitre.org/techniques/T1003/",
    },
    {
        "keywords": ["schtasks", "scheduled task", "run key", "registry run", "startup"],
        "technique": "T1053 / T1547 - Scheduled Task or Boot/Logon Autostart Execution",
        "tactic": "Persistence",
        "url": "https://attack.mitre.org/techniques/T1053/",
    },
    {
        "keywords": ["psexec", "wmi", "rdp", "smb", "lateral movement"],
        "technique": "T1021 - Remote Services",
        "tactic": "Lateral Movement",
        "url": "https://attack.mitre.org/techniques/T1021/",
    },
    {
        "keywords": ["base64", "obfuscated", "amsi", "bypass", "defender"],
        "technique": "T1027 / T1562 - Obfuscated Files or Information / Impair Defenses",
        "tactic": "Defense Evasion",
        "url": "https://attack.mitre.org/techniques/T1027/",
    },
]


def map_mitre_techniques(text: str) -> list:
    """مطابقة كلمات الدلائل في نص التنبيه (والنصوص المفكوكة) مع تقنيات MITRE ATT&CK"""
    if not text:
        return []

    lower_text = text.lower()
    matches = []
    seen_techniques = set()

    for rule in MITRE_RULES:
        if any(kw in lower_text for kw in rule["keywords"]):
            tech = rule["technique"]
            if tech not in seen_techniques:
                seen_techniques.add(tech)
                matches.append({
                    "technique": tech,
                    "tactic": rule["tactic"],
                    "url": rule["url"],
                })

    return matches