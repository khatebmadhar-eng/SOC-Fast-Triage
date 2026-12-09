# 🛡️ SOC-Fast-Triage

**Automated Security Operations Center (SOC) Alert Triage, Threat Intelligence Enrichment & Incident Investigation Command Center**

`SOC-Fast-Triage` transforms raw SIEM/EDR alerts into structured, actionable incident investigations within seconds. It automates Indicator of Compromise (IOC) extraction, external threat intelligence enrichment, MITRE ATT&CK technique mapping, risk & confidence scoring, chronological timeline reconstruction, AI-assisted analyst case notes, and real-time visualization through a web-based SOC Command Dashboard.

---

## ✨ Key Capabilities

* **🔍 Automated IOC Extraction (`extractor.py`)**
  Extracts and classifies public/private IPv4 addresses, domains, URLs, email addresses, and file hashes (MD5, SHA-1, SHA-256) from unstructured raw alert logs.
* **🌐 Threat Intelligence Enrichment (`enricher.py`)**
  Queries external threat intelligence providers (such as VirusTotal and AbuseIPDB) to gather reputation scores, geolocation metadata, detection counts, and Tor exit-node indicators.
* **⚔️ MITRE ATT&CK Behavioral Mapping (`mitre_mapper.py`)**
  Correlates observed alert patterns and command behaviors with relevant MITRE ATT&CK Tactics and Techniques.
* **📊 Risk & Confidence Scoring Engine (`scorer.py`)**
  Calculates a weighted `0–100` **Risk Score** and **Confidence Score** backed by corroborated evidence signals and severity classification (`LOW`, `MEDIUM`, `HIGH`, `CRITICAL`).
* **🕒 Chronological Incident Timeline (`timeline.py`)**
  Reconstructs timestamps and attack stages into a clean sequence of events for rapid forensic review.
* **🤖 AI Analyst Case Note Generator (`ai_analyst.py`)**
  Generates structured L1/L2 SOC investigation summaries, impact assessments, and recommended containment actions.
* **🖥️ Interactive SOC Command Dashboard (`dashboard.py`)**
  * **Live Threat Map:** Powered by `D3.js` and `TopoJSON` with animated attack-vector arcs from malicious origins to the monitored SOC perimeter.
  * **Full-Page Focus Views:** Dedicated full-screen views for **AI Case Notes**, **IOC Intelligence**, **MITRE ATT&CK Mapping**, **Incident Timeline**, **Reports & Evidence**, and **New Alert Investigation**.
  * **Persistent Case Exports:** Automatically saves structured `.json` telemetry and `.md` case reports in the `reports/` directory.

---

## 🏗️ Project Architecture

```text
SOC-Fast-Triage/
├── main.py            # CLI orchestration pipeline (extract -> enrich -> map -> score -> AI -> save)
├── dashboard.py       # Flask web server & interactive SOC Command Center UI
├── extractor.py       # Regex-based IOC extraction engine
├── enricher.py        # Threat intelligence API integration (VirusTotal / AbuseIPDB)
├── mitre_mapper.py    # MITRE ATT&CK tactic & technique correlation
├── scorer.py          # Multi-signal risk & confidence scoring engine
├── timeline.py        # Log timestamp & attack-stage timeline parser
├── ai_analyst.py      # AI-driven SOC case note synthesis
├── requirements.txt   # Python dependencies
└── reports/           # Generated JSON & Markdown investigation reports