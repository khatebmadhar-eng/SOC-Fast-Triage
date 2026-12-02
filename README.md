# SOC Fast Triage

A rule-based Python CLI tool built to speed up initial SOC alert triage by extracting and defanging IOCs, decoding Base64 strings, mapping MITRE ATT&CK techniques, enriching indicators via threat intelligence APIs with local SQLite caching, and generating Markdown and JSON case notes—with an optional Gemini AI triage assistant.

## Key Features

- **IOC Extraction & Noise Filtering:** Extracts public IPs, file hashes, and domains (including defanged formats like `hxxp://` and `[.]`) while filtering out non-actionable noise.
- **Base64 Decoding:** Detects and decodes encoded strings/commands for faster inspection of suspicious execution chains.
- **MITRE ATT&CK Mapping:** Maps observed behaviors and decoded context to relevant MITRE ATT&CK techniques and tactics.
- **Threat Intelligence Enrichment & SQLite Caching:** Queries **VirusTotal** and **AbuseIPDB** and caches results locally in SQLite to reduce redundant API calls.
- **Risk Scoring & Executive Summary:** Calculates a `0–100` risk score per indicator, assigns severity levels, recommends initial response actions, and highlights the highest-risk IOC upfront.
- **Dual Reporting (Markdown & JSON):** Exports structured analyst case notes (`.md`) and machine-readable reports (`.json`) into the `reports/` directory.
- **Optional AI Triage Assistant:** Optionally uses the Gemini API (`GEMINI_API_KEY`) to produce a concise case summary, behavior explanation, and prioritized next steps—falling back cleanly to rule-based triage when no key is set.

## Project Structure

```text
soc-fast-triage/
├── main.py            # CLI entrypoint, risk summary panel, and report exporters
├── extractor.py       # IOC extraction, defanging normalization, and Base64 decoding
├── enricher.py        # VirusTotal & AbuseIPDB lookups with SQLite caching
├── mitre_mapper.py    # MITRE ATT&CK keyword & context mapping
├── scorer.py          # Risk scoring, severity classification, and action guidance
├── ai_analyst.py      # Optional Gemini AI triage assistant
├── reports/           # Generated Markdown and JSON case notes
├── .env.example       # Environment variable template
└── requirements.txt   # Python dependencies