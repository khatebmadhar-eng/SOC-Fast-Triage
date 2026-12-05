# SOC Fast Triage

A Python command-line tool designed for SOC Tier-1 and Tier-2 analysts to accelerate initial alert triage. It automatically extracts and refangs Indicators of Compromise (IOCs), enriches them against threat intelligence APIs, maps alert behaviors to MITRE ATT&CK techniques, calculates a weighted risk score, and generates structured Markdown and JSON case notes.

## Features

- **IOC Extraction & Refanging:** Extracts public/private IPv4 addresses, domains, URLs, email addresses, and file hashes (MD5, SHA1, SHA256), automatically converting defanged indicators (`hxxp://`, `[.]`, `[@]`).
- **Threat Intelligence Enrichment:** Queries **VirusTotal** (IPs, domains, URLs, file hashes) and **AbuseIPDB** (IP reputation, confidence score, ISP, Tor status).
- **Local SQLite Caching:** Caches API responses for 24 hours in `triage_cache.db` to conserve API rate limits and speed up repeated lookups.
- **MITRE ATT&CK Mapping:** Maps alert keywords and command-line behaviors to relevant MITRE ATT&CK techniques and tactics.
- **Risk Scoring Engine:** Calculates a normalized `0-100` risk score (`LOW`, `MEDIUM`, `HIGH`, `CRITICAL`) with clear scoring justifications.
- **AI Case Summary (Optional):** Uses **Google Gemini** (`gemini-2.5-flash`) to generate an executive summary, containment actions, and follow-up investigation steps.
- **Automated Reporting:** Exports clean `.md` and `.json` triage reports into the `reports/` directory.

## Project Structure

```text
soc-fast-triage/
├── main.py                  # CLI entry point, terminal output, and report generation
├── extractor.py             # IOC extraction and defanged indicator normalization
├── enricher.py              # VirusTotal and AbuseIPDB API integrations
├── cache.py                 # SQLite caching layer for threat intelligence responses
├── mitre_mapper.py          # Rule-based MITRE ATT&CK technique mapper
├── scorer.py                # Risk scoring and severity classification engine
├── ai_analyst.py            # Gemini AI triage summary generator
├── requirements.txt         # Python dependencies
├── .env.example             # Environment variable template
├── sample_alert.txt         # Sample PowerShell/C2 alert for testing
└── phishing_auth_alert.txt  # Sample phishing/impossible travel alert for testing