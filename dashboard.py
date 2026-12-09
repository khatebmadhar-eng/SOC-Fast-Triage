import json
from pathlib import Path
from flask import Flask, jsonify, render_template_string, request, send_from_directory
from dotenv import load_dotenv

from ai_analyst import generate_ai_analysis
from enricher import ThreatIntelEnricher
from extractor import extract_iocs
from main import save_reports
from mitre_mapper import map_mitre_techniques
from scorer import calculate_risk_score
from timeline import extract_timeline

load_dotenv()
app = Flask(__name__)
REPORTS_DIR = Path("reports")

COUNTRY_LONLAT = {
    "DE": {"name": "Germany", "lon": 10.45, "lat": 51.16},
    "US": {"name": "United States", "lon": -98.58, "lat": 39.83},
    "RU": {"name": "Russia", "lon": 90.0, "lat": 61.5},
    "CN": {"name": "China", "lon": 104.19, "lat": 35.86},
    "NL": {"name": "Netherlands", "lon": 5.29, "lat": 52.13},
    "GB": {"name": "United Kingdom", "lon": -1.17, "lat": 52.35},
    "FR": {"name": "France", "lon": 2.21, "lat": 46.23},
    "BR": {"name": "Brazil", "lon": -51.92, "lat": -14.23},
    "IN": {"name": "India", "lon": 78.96, "lat": 20.59},
    "JO": {"name": "Jordan (SOC)", "lon": 36.23, "lat": 31.24},
}


def get_latest_report() -> dict:
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    json_files = sorted(REPORTS_DIR.glob("case_note_*.json"), reverse=True)
    if not json_files:
        return {}
    return json.loads(json_files[0].read_text(encoding="utf-8"))


def get_all_reports_meta() -> list:
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    files = sorted(REPORTS_DIR.glob("case_note_*"), reverse=True)[:8]
    result = []
    for f in files:
        size_kb = max(1, round(f.stat().st_size / 1024, 1))
        ext = f.suffix.replace(".", "").upper()
        result.append({"name": f.name, "size": f"{size_kb} KB", "ext": ext})
    return result


HTML_TEMPLATE = """
<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>SOC-Fast-Triage | Next-Gen Cyber Threat Platform</title>
  <script src="https://cdn.jsdelivr.net/npm/d3@7/dist/d3.min.js"></script>
  <script src="https://cdn.jsdelivr.net/npm/topojson-client@3/dist/topojson-client.min.js"></script>
  <style>
    :root {
      --bg-0: #030712;
      --bg-1: #071124;
      --bg-2: rgba(10, 23, 49, 0.88);
      --border: rgba(56, 189, 248, 0.24);
      --border-hi: rgba(56, 189, 248, 0.55);
      --red: #ff3355;
      --cyan: #38bdf8;
      --blue: #3b82f6;
      --green: #22c55e;
      --amber: #f59e0b;
      --purple: #c084fc;
      --txt: #f1f7ff;
      --mut: #8aa4cb;
    }
    * { box-sizing: border-box; margin: 0; padding: 0; font-family: 'Segoe UI', system-ui, -apple-system, sans-serif; }
    body {
      background:
        radial-gradient(ellipse at 50% -10%, rgba(37, 99, 235, 0.32), transparent 55%),
        radial-gradient(ellipse at 90% 15%, rgba(255, 51, 85, 0.14), transparent 45%),
        var(--bg-0);
      color: var(--txt);
      min-height: 100vh;
      display: flex;
      flex-direction: column;
    }

    /* Top Command Bar */
    .topbar {
      display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 12px;
      padding: 12px 24px;
      background: linear-gradient(90deg, rgba(4, 10, 24, 0.96), rgba(11, 29, 61, 0.96), rgba(4, 10, 24, 0.96));
      border-bottom: 1px solid var(--border-hi);
      box-shadow: 0 8px 30px rgba(0, 0, 0, 0.65);
      position: sticky; top: 0; z-index: 40; backdrop-filter: blur(10px);
    }
    .brand { display: flex; align-items: center; gap: 12px; cursor: pointer; }
    .logo-box {
      width: 42px; height: 42px; border-radius: 12px;
      background: linear-gradient(135deg, #2563eb, #06b6d4);
      display: flex; align-items: center; justify-content: center; font-size: 21px;
      box-shadow: 0 0 20px rgba(56, 189, 248, 0.5);
    }
    .brand h1 { font-size: 20px; font-weight: 800; letter-spacing: 0.4px; }
    .brand span { font-size: 11px; color: var(--mut); display: block; }
    .pill-center {
      padding: 6px 22px; border-radius: 999px;
      background: rgba(14, 38, 78, 0.85); border: 1px solid rgba(56, 189, 248, 0.45);
      color: #7dd3fc; font-size: 12.5px; font-weight: 700;
      box-shadow: 0 0 18px rgba(56, 189, 248, 0.2);
    }
    .top-right { display: flex; align-items: center; gap: 14px; font-size: 12px; }
    .live-badge {
      display: inline-flex; align-items: center; gap: 7px;
      padding: 4px 11px; border-radius: 999px;
      background: rgba(34, 197, 94, 0.14); border: 1px solid rgba(34, 197, 94, 0.45);
      color: #4ade80; font-weight: 700;
    }
    .dot {
      width: 8px; height: 8px; border-radius: 50%; background: #4ade80;
      box-shadow: 0 0 10px #4ade80; animation: blink 1.5s infinite;
    }
    @keyframes blink { 0%, 100% { opacity: 1; transform: scale(1); } 50% { opacity: 0.45; transform: scale(1.4); } }

    /* Shell */
    .shell { display: flex; flex: 1; }
    .sidebar {
      width: 215px; background: rgba(5, 11, 24, 0.96);
      border-right: 1px solid var(--border);
      padding: 16px 10px; display: flex; flex-direction: column; gap: 6px;
    }
    .nav-item {
      padding: 10px 14px; border-radius: 10px; color: var(--mut);
      font-size: 13px; font-weight: 600; cursor: pointer;
      display: flex; align-items: center; gap: 10px; transition: 0.18s;
    }
    .nav-item:hover { background: rgba(30, 64, 175, 0.22); color: #fff; }
    .nav-item.active {
      background: linear-gradient(90deg, rgba(37, 99, 235, 0.36), rgba(6, 182, 212, 0.12));
      color: #fff; border-left: 3px solid var(--cyan);
      box-shadow: inset 0 0 14px rgba(56, 189, 248, 0.12);
    }

    .main { flex: 1; padding: 18px 20px; display: flex; flex-direction: column; gap: 16px; }

    /* Views: Dashboard Overview vs Full-Page Focus View */
    .view-section { display: none; animation: fadeIn 0.22s ease; }
    .view-section.active { display: flex; flex-direction: column; gap: 16px; }
    @keyframes fadeIn { from { opacity: 0; transform: translateY(6px); } to { opacity: 1; transform: translateY(0); } }

    /* KPIs */
    .kpi-grid { display: grid; grid-template-columns: repeat(4, 1fr); gap: 14px; }
    .kpi-card {
      background: linear-gradient(150deg, rgba(14, 31, 65, 0.92), rgba(6, 14, 30, 0.96));
      border: 1px solid var(--border); border-radius: 14px; padding: 15px 17px;
      display: flex; align-items: center; gap: 14px;
      box-shadow: 0 10px 26px rgba(0, 0, 0, 0.4), inset 0 1px 0 rgba(255, 255, 255, 0.07);
    }
    .kpi-card.danger { border-color: rgba(255, 51, 85, 0.55); box-shadow: 0 10px 28px rgba(255, 51, 85, 0.16); }
    .kpi-ico {
      width: 46px; height: 46px; border-radius: 12px;
      display: flex; align-items: center; justify-content: center; font-size: 21px; flex-shrink: 0;
    }
    .kpi-lbl { font-size: 12px; color: var(--mut); font-weight: 600; }
    .kpi-num { font-size: 25px; font-weight: 900; margin: 2px 0; }
    .kpi-sub { font-size: 11px; font-weight: 700; }

    /* Panels */
    .cmd-grid { display: grid; grid-template-columns: 1.12fr 1.44fr 0.94fr; gap: 14px; }
    .panel {
      background: var(--bg-2); border: 1px solid var(--border);
      border-radius: 14px; padding: 16px;
      display: flex; flex-direction: column; justify-content: space-between;
      box-shadow: 0 12px 30px rgba(0, 0, 0, 0.45), inset 0 1px 0 rgba(255, 255, 255, 0.05);
      transition: border-color 0.2s, transform 0.2s;
    }
    .panel.clickable:hover { border-color: var(--border-hi); transform: translateY(-2px); }
    .panel-head { display: flex; justify-content: space-between; align-items: center; gap: 8px; margin-bottom: 12px; }
    .panel-title { font-size: 15px; font-weight: 800; color: #f8fafc; }
    .expand-link {
      font-size: 11px; font-weight: 700; color: var(--cyan);
      background: rgba(56, 189, 248, 0.1); border: 1px solid rgba(56, 189, 248, 0.3);
      padding: 3px 9px; border-radius: 999px; cursor: pointer;
    }
    .expand-link:hover { background: rgba(56, 189, 248, 0.22); }

    .badge-crit {
      padding: 3px 10px; border-radius: 999px; font-size: 11px; font-weight: 800;
      background: rgba(255, 51, 85, 0.18); border: 1px solid var(--red); color: #ff758f;
      box-shadow: 0 0 12px rgba(255, 51, 85, 0.35);
    }

    .inc-row { display: flex; gap: 14px; align-items: center; }
    .risk-dial {
      min-width: 146px; padding: 14px 12px; border-radius: 12px; text-align: center;
      background: radial-gradient(circle at center, rgba(255, 51, 85, 0.3), rgba(26, 8, 16, 0.94));
      border: 1.5px solid #ff4d6d;
      box-shadow: 0 0 24px rgba(255, 51, 85, 0.32);
    }
    .risk-dial .big { font-size: 27px; font-weight: 900; color: #ff637d; margin-top: 3px; }
    .risk-dial .cap { font-size: 10.5px; color: #fecdd3; font-weight: 700; letter-spacing: 0.5px; }

    .meta-stack { display: flex; flex-direction: column; gap: 7px; font-size: 12.5px; }
    .meta-stack .k { color: var(--mut); display: inline-block; width: 78px; }
    .inc-copy { font-size: 12px; color: #cbd5e1; margin: 11px 0; line-height: 1.45; }

    .btn-bar { display: flex; gap: 8px; flex-wrap: wrap; }
    .btn {
      padding: 7px 12px; border-radius: 8px; font-size: 12px; font-weight: 700;
      color: #f1f7ff; background: rgba(21, 49, 96, 0.88);
      border: 1px solid rgba(59, 130, 246, 0.45); cursor: pointer; text-decoration: none;
      transition: 0.18s;
    }
    .btn:hover { background: rgba(31, 74, 145, 0.98); transform: translateY(-1px); }
    .btn-cyan { background: linear-gradient(135deg, #0284c7, #2563eb); border-color: #38bdf8; box-shadow: 0 0 14px rgba(56, 189, 248, 0.35); }
    .btn-red { background: linear-gradient(135deg, #e11d48, #be123c); border-color: #fb7185; box-shadow: 0 0 14px rgba(225, 29, 72, 0.38); }

    /* World Map */
    .map-box {
      border-radius: 11px; overflow: hidden;
      background: radial-gradient(circle at 50% 45%, #0e264d 0%, #040b18 82%);
      border: 1px solid rgba(56, 189, 248, 0.35);
      box-shadow: inset 0 0 32px rgba(56, 189, 248, 0.14);
    }
    .flow-line { fill: none; stroke-linecap: round; stroke-dasharray: 7 5; animation: flowAnim 1.3s linear infinite; }
    @keyframes flowAnim { to { stroke-dashoffset: -24; } }
    .map-bar { display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 8px; margin-top: 8px; font-size: 11px; color: var(--mut); }

    /* Attacker Profile */
    .actor-banner {
      height: 62px; border-radius: 10px; margin-bottom: 10px; padding: 0 14px;
      background: linear-gradient(125deg, rgba(225, 29, 72, 0.35), rgba(15, 23, 42, 0.92), rgba(37, 99, 235, 0.22));
      border: 1px solid rgba(255, 51, 85, 0.45);
      display: flex; align-items: center; justify-content: space-between;
    }
    .actor-banner .t { font-size: 12px; font-weight: 800; color: #fecdd3; letter-spacing: 0.5px; }
    .actor-banner .s { font-size: 11px; font-weight: 800; color: #7dd3fc; }
    .kv { width: 100%; border-collapse: collapse; font-size: 12px; }
    .kv td { padding: 5.5px 0; border-bottom: 1px solid rgba(56, 189, 248, 0.12); }
    .kv td:first-child { color: var(--mut); width: 105px; }

    /* Lower Grids */
    .grid-3 { display: grid; grid-template-columns: 1.05fr 1.2fr 1.05fr; gap: 14px; }
    .grid-2 { display: grid; grid-template-columns: 1.35fr 1fr; gap: 14px; }

    .ioc-5 { display: grid; grid-template-columns: repeat(5, 1fr); gap: 8px; margin: 8px 0 10px; }
    .ioc-box {
      background: rgba(5, 13, 28, 0.92); border: 1px solid rgba(56, 189, 248, 0.25);
      border-radius: 9px; padding: 9px 4px; text-align: center;
    }
    .ioc-box .n { font-size: 20px; font-weight: 900; color: var(--cyan); }
    .ioc-box .l { font-size: 10.5px; color: var(--mut); margin-top: 2px; font-weight: 600; }

    .item-row {
      padding: 7px 0; border-bottom: 1px solid rgba(56, 189, 248, 0.11);
      font-size: 12px; display: flex; justify-content: space-between; align-items: center; gap: 10px;
    }
    .item-row:last-child { border-bottom: none; }

    /* Full-Page Focus View */
    .focus-header {
      display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 12px;
      background: linear-gradient(90deg, rgba(13, 31, 64, 0.95), rgba(8, 19, 41, 0.95));
      border: 1px solid var(--border-hi); border-radius: 14px; padding: 14px 18px;
    }
    .focus-card {
      background: var(--bg-2); border: 1px solid var(--border);
      border-radius: 14px; padding: 20px;
      box-shadow: 0 14px 34px rgba(0, 0, 0, 0.5);
    }
    .focus-row {
      padding: 12px 14px; margin-bottom: 10px; border-radius: 10px;
      background: rgba(5, 13, 28, 0.85); border: 1px solid rgba(56, 189, 248, 0.18);
      font-size: 13px; display: flex; justify-content: space-between; align-items: center; gap: 14px;
    }
    textarea.full-area {
      width: 100%; min-height: 210px; background: #040914; color: #f1f7ff;
      border: 1px solid var(--border-hi); border-radius: 10px; padding: 14px; font-size: 13px; margin: 12px 0;
    }
    pre.ai-full {
      white-space: pre-wrap; font-size: 13.5px; line-height: 1.65; color: #e2e8f0;
      background: rgba(4, 10, 22, 0.75); border: 1px solid rgba(56, 189, 248, 0.18);
      border-radius: 12px; padding: 18px;
    }

    .footer {
      padding: 10px 24px; background: #050b17; border-top: 1px solid var(--border);
      display: flex; justify-content: space-between; flex-wrap: wrap; gap: 10px;
      font-size: 12px; color: var(--mut);
    }

    @media (max-width: 1150px) {
      .kpi-grid, .cmd-grid, .grid-3, .grid-2 { grid-template-columns: 1fr; }
      .sidebar { display: none; }
    }
  </style>
</head>
<body>
  <header class="topbar">
    <div class="brand" onclick="switchView('dashboard')">
      <div class="logo-box">🛡️</div>
      <div>
        <h1>SOC-Fast-Triage</h1>
        <span>Advanced SOC & Cyber Threat Investigation Platform</span>
      </div>
    </div>
    <div class="pill-center">⚡ Detect • Correlate • Preserve • Respond</div>
    <div class="top-right">
      <span class="live-badge"><span class="dot"></span> System Online</span>
      <span id="utc-clock">--</span>
      <span>👤 SOC Analyst (L1)</span>
    </div>
  </header>

  <div class="shell">
    <aside class="sidebar">
      <div class="nav-item active" data-view="dashboard" onclick="switchView('dashboard')">🏠 Dashboard</div>
      <div class="nav-item" data-view="ai" onclick="switchView('ai')">🤖 AI Case Note</div>
      <div class="nav-item" data-view="investigate" onclick="switchView('investigate')">🔎 New Investigation</div>
      <div class="nav-item" data-view="ioc" onclick="switchView('ioc')">🌐 IOC & Threat Intel</div>
      <div class="nav-item" data-view="mitre" onclick="switchView('mitre')">⚔️ MITRE ATT&CK</div>
      <div class="nav-item" data-view="timeline" onclick="switchView('timeline')">🕒 Incident Timeline</div>
      <div class="nav-item" data-view="reports" onclick="switchView('reports')">📁 Reports & Evidence</div>
    </aside>

    <main class="main">
      <!-- VIEW 1: MAIN COMMAND DASHBOARD -->
      <div class="view-section active" id="view-dashboard">
        <section class="kpi-grid">
          <div class="kpi-card danger">
            <div class="kpi-ico" style="background:rgba(255,51,85,0.18); color:#ff5c77;">🔥</div>
            <div>
              <div class="kpi-lbl">Risk Score</div>
              <div class="kpi-num" id="k-risk" style="color:#ff6b84;">0/100</div>
              <div class="kpi-sub" id="k-sev" style="color:#fda4af;">Severity: --</div>
            </div>
          </div>
          <div class="kpi-card">
            <div class="kpi-ico" style="background:rgba(56,189,248,0.18); color:#38bdf8;">🎯</div>
            <div>
              <div class="kpi-lbl">Confidence Score</div>
              <div class="kpi-num" id="k-conf" style="color:#7dd3fc;">0/100</div>
              <div class="kpi-sub" id="k-conf-lvl" style="color:#38bdf8;">Level: --</div>
            </div>
          </div>
          <div class="kpi-card">
            <div class="kpi-ico" style="background:rgba(192,132,252,0.18); color:#c084fc;">⚔️</div>
            <div>
              <div class="kpi-lbl">MITRE Techniques</div>
              <div class="kpi-num" id="k-mitre" style="color:#e9d5ff;">0</div>
              <div class="kpi-sub" style="color:#c084fc;">ATT&CK Mapped</div>
            </div>
          </div>
          <div class="kpi-card">
            <div class="kpi-ico" style="background:rgba(34,197,94,0.18); color:#4ade80;">🧬</div>
            <div>
              <div class="kpi-lbl">Evidence Signals</div>
              <div class="kpi-num" id="k-ev" style="color:#86efac;">0</div>
              <div class="kpi-sub" style="color:#4ade80;">Corroborated Signals</div>
            </div>
          </div>
        </section>

        <section class="cmd-grid">
          <div class="panel">
            <div>
              <div class="panel-head">
                <span class="panel-title" id="inc-title">Latest Case</span>
                <span class="badge-crit" id="inc-sev">CRITICAL</span>
              </div>
              <div class="inc-row">
                <div class="risk-dial">
                  <div style="font-size:22px;">🚨</div>
                  <div class="cap">RISK SCORE</div>
                  <div class="big" id="inc-score">0/100</div>
                </div>
                <div class="meta-stack">
                  <div><span class="k">Source IP</span> <b id="inc-ip">--</b></div>
                  <div><span class="k">Confidence</span> <span style="color:#7dd3fc; font-weight:700;" id="inc-conf">--</span></div>
                  <div><span class="k">Timestamp</span> <span id="inc-ts">--</span></div>
                </div>
              </div>
              <p class="inc-copy">
                Structured threat correlation combining reputation intelligence, MITRE ATT&CK behaviors, and timeline reconstruction.
              </p>
            </div>
            <div class="btn-bar">
              <button class="btn btn-cyan" onclick="switchView('ai')">🤖 Full AI Note</button>
              <button class="btn btn-red" onclick="switchView('investigate')">▶ Investigate</button>
              <a class="btn" id="btn-dl-latest" href="#" download>⬇ Report</a>
            </div>
          </div>

          <div class="panel">
            <div class="panel-head">
              <span class="panel-title">Global Threat Map</span>
              <span id="vec-badge" style="font-size:11px; font-weight:700; color:#ff758f; background:rgba(255,51,85,0.15); border:1px solid rgba(255,51,85,0.45); padding:2px 10px; border-radius:999px;">⚡ 0 Attack Vectors</span>
            </div>
            <div class="map-box">
              <svg id="world-map" viewBox="0 0 860 300" width="100%" height="192"></svg>
            </div>
            <div class="map-bar">
              <div style="display:flex; gap:14px;">
                <span><b style="color:#ff3355;">●</b> Malicious Source</span>
                <span><b style="color:#f59e0b;">●</b> Secondary Infrastructure</span>
                <span><b style="color:#38bdf8;">●</b> Monitored SOC Perimeter</span>
              </div>
              <span id="map-origins" style="color:#7dd3fc; font-weight:700;">--</span>
            </div>
          </div>

          <div class="panel">
            <div>
              <div class="panel-head">
                <span class="panel-title">Attacker Profile</span>
                <span class="badge-crit">HIGH RISK</span>
              </div>
              <div class="actor-banner">
                <span class="t">🎭 THREAT INFRASTRUCTURE</span>
                <span class="s">CORRELATED</span>
              </div>
              <table class="kv">
                <tr><td>Primary IP</td><td><b id="p-ip" style="color:#ff758f;">--</b></td></tr>
                <tr><td>Country</td><td id="p-cc">--</td></tr>
                <tr><td>Abuse Score</td><td id="p-abuse">--</td></tr>
                <tr><td>VT Detections</td><td id="p-vt">--</td></tr>
                <tr><td>Tor Exit Node</td><td id="p-tor">--</td></tr>
                <tr><td>ATT&CK TTPs</td><td id="p-ttps" style="color:#7dd3fc;">--</td></tr>
              </table>
            </div>
          </div>
        </section>

        <section class="grid-3">
          <div class="panel clickable" onclick="switchView('ioc')">
            <div>
              <div class="panel-head">
                <span class="panel-title">IOC Analysis</span>
                <span class="expand-link">Full Page ↗</span>
              </div>
              <div class="ioc-5">
                <div class="ioc-box"><div class="n" id="c-ip">0</div><div class="l">IPs</div></div>
                <div class="ioc-box"><div class="n" id="c-dom">0</div><div class="l">Domains</div></div>
                <div class="ioc-box"><div class="n" id="c-url">0</div><div class="l">URLs</div></div>
                <div class="ioc-box"><div class="n" id="c-eml">0</div><div class="l">Emails</div></div>
                <div class="ioc-box"><div class="n" id="c-hsh">0</div><div class="l">Hashes</div></div>
              </div>
            </div>
            <div id="ioc-sub" style="font-size:12px; color:var(--mut);"></div>
          </div>

          <div class="panel clickable" onclick="switchView('mitre')">
            <div>
              <div class="panel-head">
                <span class="panel-title">MITRE ATT&CK Mapping</span>
                <span class="expand-link">Full Page ↗</span>
              </div>
              <div id="mitre-mini"></div>
            </div>
          </div>

          <div class="panel clickable" onclick="switchView('ai')">
            <div>
              <div class="panel-head">
                <span class="panel-title">Evidence Breakdown</span>
                <span class="expand-link">Full Page ↗</span>
              </div>
              <div id="ev-mini"></div>
            </div>
          </div>
        </section>

        <section class="grid-2">
          <div class="panel clickable" onclick="switchView('timeline')">
            <div>
              <div class="panel-head">
                <span class="panel-title">Incident Timeline</span>
                <span class="expand-link">Full Page ↗</span>
              </div>
              <div id="tl-mini"></div>
            </div>
          </div>

          <div class="panel clickable" onclick="switchView('reports')">
            <div>
              <div class="panel-head">
                <span class="panel-title">Reports & Evidence</span>
                <span class="expand-link">Full Page ↗</span>
              </div>
              <div id="rep-mini"></div>
            </div>
          </div>
        </section>
      </div>

      <!-- VIEW 2: FULL-PAGE AI CASE NOTE -->
      <div class="view-section" id="view-ai">
        <div class="focus-header">
          <div>
            <h2 style="font-size:18px;">🤖 AI Analyst Case Note & Evidence</h2>
            <p style="font-size:12px; color:var(--mut);">Full investigation report generated from triage telemetry</p>
          </div>
          <button class="btn btn-cyan" onclick="switchView('dashboard')">← Back to Dashboard</button>
        </div>
        <div class="focus-card">
          <h3 style="font-size:15px; margin-bottom:10px; color:#7dd3fc;">Verified Risk & Confidence Evidence</h3>
          <div id="ev-full" style="margin-bottom:18px;"></div>
          <h3 style="font-size:15px; margin-bottom:10px; color:#7dd3fc;">AI Analyst Assessment</h3>
          <pre class="ai-full" id="ai-full">Loading...</pre>
        </div>
      </div>

      <!-- VIEW 3: FULL-PAGE NEW INVESTIGATION -->
      <div class="view-section" id="view-investigate">
        <div class="focus-header">
          <div>
            <h2 style="font-size:18px;">🔎 New Alert Investigation</h2>
            <p style="font-size:12px; color:var(--mut);">Run IOC extraction, threat intel enrichment, MITRE mapping, timeline & AI note</p>
          </div>
          <button class="btn btn-cyan" onclick="switchView('dashboard')">← Back to Dashboard</button>
        </div>
        <div class="focus-card">
          <label style="font-size:13px; font-weight:700; color:#7dd3fc;">Raw Alert / SIEM / EDR Log</label>
          <textarea class="full-area" id="full-alert-input" placeholder="Paste raw alert log here..."></textarea>
          <div style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:10px;">
            <span id="full-triage-status" style="font-size:13px; color:#38bdf8; font-weight:600;"></span>
            <button class="btn btn-red" onclick="runFullTriage()">▶ Execute Triage Engine</button>
          </div>
        </div>
      </div>

      <!-- VIEW 4: FULL-PAGE IOCs -->
      <div class="view-section" id="view-ioc">
        <div class="focus-header">
          <div>
            <h2 style="font-size:18px;">🌐 Extracted & Enriched IOCs</h2>
            <p style="font-size:12px; color:var(--mut);">All indicators identified in the active incident report</p>
          </div>
          <button class="btn btn-cyan" onclick="switchView('dashboard')">← Back to Dashboard</button>
        </div>
        <div class="focus-card" id="ioc-full"></div>
      </div>

      <!-- VIEW 5: FULL-PAGE MITRE ATT&CK -->
      <div class="view-section" id="view-mitre">
        <div class="focus-header">
          <div>
            <h2 style="font-size:18px;">⚔️ MITRE ATT&CK Techniques</h2>
            <p style="font-size:12px; color:var(--mut);">Mapped tactics and techniques observed in alert behavior</p>
          </div>
          <button class="btn btn-cyan" onclick="switchView('dashboard')">← Back to Dashboard</button>
        </div>
        <div class="focus-card" id="mitre-full"></div>
      </div>

      <!-- VIEW 6: FULL-PAGE TIMELINE -->
      <div class="view-section" id="view-timeline">
        <div class="focus-header">
          <div>
            <h2 style="font-size:18px;">🕒 Incident Timeline</h2>
            <p style="font-size:12px; color:var(--mut);">Chronological stages reconstructed from alert telemetry</p>
          </div>
          <button class="btn btn-cyan" onclick="switchView('dashboard')">← Back to Dashboard</button>
        </div>
        <div class="focus-card" id="tl-full"></div>
      </div>

      <!-- VIEW 7: FULL-PAGE REPORTS -->
      <div class="view-section" id="view-reports">
        <div class="focus-header">
          <div>
            <h2 style="font-size:18px;">📁 Reports & Evidence Files</h2>
            <p style="font-size:12px; color:var(--mut);">Download exported JSON and Markdown case notes</p>
          </div>
          <button class="btn btn-cyan" onclick="switchView('dashboard')">← Back to Dashboard</button>
        </div>
        <div class="focus-card" id="rep-full"></div>
      </div>
    </main>
  </div>

  <footer class="footer">
    <span>🛡️ <b>SOC-Fast-Triage</b> | Your First Line of Defense in Cybersecurity</span>
    <span>⚡ Detect • Correlate • Preserve • Respond</span>
  </footer>

  <script>
    const COUNTRY_LONLAT = {{ country_lonlat | tojson }};
    let worldTopoData = null;

    function tickClock() {
      document.getElementById('utc-clock').textContent = new Date().toUTCString().replace('GMT', 'UTC');
    }
    setInterval(tickClock, 1000);
    tickClock();

    function switchView(name) {
      document.querySelectorAll('.view-section').forEach(el => el.classList.remove('active'));
      document.getElementById(`view-${name}`)?.classList.add('active');
      document.querySelectorAll('.nav-item').forEach(el => {
        el.classList.toggle('active', el.dataset.view === name);
      });
      window.scrollTo({ top: 0, behavior: 'smooth' });
    }

    function countHashes(iocs) {
      for (const k of ['hashes', 'sha256', 'file_hashes', 'md5', 'sha1']) {
        if (Array.isArray(iocs[k]) && iocs[k].length > 0) return iocs[k].length;
      }
      return Array.isArray(iocs.hashes) ? iocs.hashes.length : 0;
    }

    async function initMapData() {
      if (worldTopoData) return worldTopoData;
      try {
        const r = await fetch('https://cdn.jsdelivr.net/npm/world-atlas@2/countries-110m.json');
        worldTopoData = await r.json();
      } catch (e) {
        worldTopoData = null;
      }
      return worldTopoData;
    }

    async function drawWorldMap(enrichment) {
      const svg = d3.select('#world-map');
      svg.selectAll('*').remove();

      const width = 860, height = 300;
      const defs = svg.append('defs');

      const glow = defs.append('filter').attr('id', 'neonGlow').attr('x', '-30%').attr('y', '-30%').attr('width', '160%').attr('height', '160%');
      glow.append('feGaussianBlur').attr('stdDeviation', '3.4').attr('result', 'blur');
      const merge = glow.append('feMerge');
      merge.append('feMergeNode').attr('in', 'blur');
      merge.append('feMergeNode').attr('in', 'SourceGraphic');

      const grad = defs.append('linearGradient').attr('id', 'arcGrad').attr('x1', '0%').attr('y1', '0%').attr('x2', '100%').attr('y2', '0%');
      grad.append('stop').attr('offset', '0%').attr('stop-color', '#ff3355');
      grad.append('stop').attr('offset', '100%').attr('stop-color', '#38bdf8');

      const grid = svg.append('g').attr('stroke', 'rgba(56, 189, 248, 0.08)').attr('stroke-width', 1);
      for (let x = 0; x <= width; x += 86) grid.append('line').attr('x1', x).attr('y1', 0).attr('x2', x).attr('y2', height);
      for (let y = 0; y <= height; y += 50) grid.append('line').attr('x1', 0).attr('y1', y).attr('x2', width).attr('y2', y);

      const projection = d3.geoNaturalEarth1().scale(152).translate([width / 2, height / 2 + 12]);
      const pathGen = d3.geoPath().projection(projection);

      const topo = await initMapData();
      if (topo && window.topojson) {
        const countries = topojson.feature(topo, topo.objects.countries);
        svg.append('g')
          .selectAll('path')
          .data(countries.features.filter(d => d.properties.name !== 'Antarctica'))
          .join('path')
          .attr('d', pathGen)
          .attr('fill', '#122c54')
          .attr('stroke', '#27589e')
          .attr('stroke-width', 0.75);
      }

      const targetObj = COUNTRY_LONLAT['JO'];
      const targetPt = projection([targetObj.lon, targetObj.lat]);
      const ipEntries = Object.entries(enrichment.ips || {});
      const origins = [];

      document.getElementById('vec-badge').textContent = `⚡ ${ipEntries.length} Attack Vector(s)`;

      ipEntries.forEach(([ip, info], idx) => {
        const cc = info?.abuseipdb?.country_code || 'UNK';
        origins.push(cc);
        const cObj = COUNTRY_LONLAT[cc] || { lon: 15 + idx * 25, lat: 45 - idx * 8 };
        const srcPt = projection([cObj.lon, cObj.lat]);
        if (!srcPt || !targetPt) return;

        const isPrimary = idx === 0;
        const color = isPrimary ? '#ff3355' : '#f59e0b';
        const stroke = isPrimary ? 'url(#arcGrad)' : '#f59e0b';

        const mx = (srcPt[0] + targetPt[0]) / 2;
        const my = Math.min(srcPt[1], targetPt[1]) - 42;
        const dStr = `M${srcPt[0]},${srcPt[1]} Q${mx},${my} ${targetPt[0]},${targetPt[1]}`;

        svg.append('path')
          .attr('d', dStr)
          .attr('class', 'flow-line')
          .attr('stroke', stroke)
          .attr('stroke-width', isPrimary ? 2.5 : 1.8)
          .attr('filter', 'url(#neonGlow)');

        svg.append('circle')
          .attr('cx', srcPt[0]).attr('cy', srcPt[1]).attr('r', 10)
          .attr('fill', 'none').attr('stroke', color).attr('stroke-width', 1.2).attr('opacity', 0.65);

        svg.append('circle')
          .attr('cx', srcPt[0]).attr('cy', srcPt[1]).attr('r', 5)
          .attr('fill', color).attr('filter', 'url(#neonGlow)');

        const labelX = Math.min(srcPt[0] + 8, width - 150);
        const labelY = Math.max(srcPt[1] - 8, 18);
        svg.append('rect')
          .attr('x', labelX).attr('y', labelY - 11).attr('width', 142).attr('height', 17)
          .attr('rx', 4).attr('fill', '#061124').attr('fill-opacity', 0.9)
          .attr('stroke', color).attr('stroke-opacity', 0.6);

        svg.append('text')
          .attr('x', labelX + 5).attr('y', labelY + 1)
          .attr('fill', '#f8fafc').attr('font-size', '10px').attr('font-weight', '700')
          .text(`${ip} (${cc})`);
      });

      if (targetPt) {
        svg.append('circle')
          .attr('cx', targetPt[0]).attr('cy', targetPt[1]).attr('r', 11)
          .attr('fill', 'none').attr('stroke', '#38bdf8').attr('stroke-width', 1.3).attr('opacity', 0.7);
        svg.append('circle')
          .attr('cx', targetPt[0]).attr('cy', targetPt[1]).attr('r', 5)
          .attr('fill', '#38bdf8').attr('filter', 'url(#neonGlow)');
        svg.append('text')
          .attr('x', targetPt[0] + 9).attr('y', targetPt[1] + 4)
          .attr('fill', '#7dd3fc').attr('font-size', '10.5px').attr('font-weight', '800')
          .text('SOC PERIMETER');
      }

      document.getElementById('map-origins').textContent =
        origins.length ? `Origins: ${origins.join(', ')}` : 'No external origins';
    }

    async function renderAll(data) {
      const risk = data.risk_assessment || {};
      const iocs = data.iocs || {};
      const enrichment = data.enrichment || {};
      const mitre = data.mitre_attack || [];
      const timeline = data.timeline || [];
      const evidence = risk.evidence || [];
      const files = data.report_files || [];

      const score = risk.score ?? 0;
      const conf = risk.confidence_score ?? 0;

      document.getElementById('k-risk').textContent = `${score}/100`;
      document.getElementById('k-sev').textContent = `Severity: ${risk.severity || 'N/A'}`;
      document.getElementById('k-conf').textContent = `${conf}/100`;
      document.getElementById('k-conf-lvl').textContent = `Level: ${risk.confidence_level || 'N/A'}`;
      document.getElementById('k-mitre').textContent = mitre.length;
      document.getElementById('k-ev').textContent = evidence.length;

      document.getElementById('inc-score').textContent = `${score}/100`;
      document.getElementById('inc-sev').textContent = risk.severity || 'INFO';
      document.getElementById('inc-conf').textContent = `${risk.confidence_level || 'LOW'} (${conf}%)`;
      document.getElementById('inc-ts').textContent = (timeline[0]?.timestamp) || data.generated_at || '--';

      const pubIps = iocs.public_ips || [];
      const primaryIp = pubIps[0] || 'N/A';
      document.getElementById('inc-ip').textContent = primaryIp;

      const mdFile = files.find(f => f.name.endsWith('.md'));
      if (mdFile) {
        document.getElementById('btn-dl-latest').href = `/reports/${mdFile.name}`;
        document.getElementById('inc-title').textContent = `Case #${mdFile.name.replace('case_note_', '').replace('.md', '')}`;
      }

      const ipRec = (enrichment.ips || {})[primaryIp] || {};
      const abuse = ipRec.abuseipdb || {};
      const vt = ipRec.virustotal || {};
      document.getElementById('p-ip').textContent = primaryIp;
      document.getElementById('p-cc').textContent = abuse.country_code || 'Unknown';
      document.getElementById('p-abuse').textContent = abuse.status === 'ok' ? `${abuse.abuse_confidence_score}%` : 'N/A';
      document.getElementById('p-vt').textContent = vt.status === 'ok' ? `${vt.malicious ?? 0} malicious` : (vt.status || 'N/A');
      document.getElementById('p-tor').textContent = abuse.is_tor ? 'Yes (Tor Exit)' : 'No';
      document.getElementById('p-ttps').textContent = mitre.map(m => m.technique_id).join(', ') || 'None';

      const hCount = countHashes(iocs);
      document.getElementById('c-ip').textContent = pubIps.length + (iocs.private_ips || []).length;
      document.getElementById('c-dom').textContent = (iocs.domains || []).length;
      document.getElementById('c-url').textContent = (iocs.urls || []).length;
      document.getElementById('c-eml').textContent = (iocs.emails || []).length;
      document.getElementById('c-hsh').textContent = hCount;
      document.getElementById('ioc-sub').textContent =
        `Public IPs: ${pubIps.length} | Private IPs: ${(iocs.private_ips || []).length} — Click to inspect all IOCs`;

      // Mini & Full lists
      document.getElementById('mitre-mini').innerHTML = mitre.length
        ? mitre.slice(0, 4).map(m => `<div class="item-row"><span>⚡ <b>${m.technique_id}</b> — ${m.technique_name}</span><span style="color:#7dd3fc;">${m.tactic}</span></div>`).join('')
        : '<div class="item-row">No MITRE techniques mapped.</div>';

      document.getElementById('mitre-full').innerHTML = mitre.length
        ? mitre.map(m => `<div class="focus-row"><div><b>${m.technique_id}</b> — ${m.technique_name}</div><span style="color:#7dd3fc; font-weight:700;">${m.tactic}</span></div>`).join('')
        : '<div class="focus-row">No MITRE ATT&CK techniques mapped.</div>';

      document.getElementById('ev-mini').innerHTML = evidence.length
        ? evidence.slice(0, 4).map(e => `<div class="item-row"><span><b>[${e.source}]</b> ${e.detail}</span><span style="color:#4ade80; font-weight:800;">+${e.score_impact}</span></div>`).join('')
        : '<div class="item-row">No evidence signals.</div>';

      const evFullHtml = evidence.length
        ? evidence.map(e => `<div class="focus-row"><div><b>[${e.source}]</b> ${e.detail} <small style="color:var(--mut);">(${e.indicator})</small></div><span style="color:#4ade80; font-weight:800;">+${e.score_impact}</span></div>`).join('')
        : '<div class="focus-row">No evidence signals recorded.</div>';
      document.getElementById('ev-full').innerHTML = evFullHtml;

      document.getElementById('tl-mini').innerHTML = timeline.length
        ? timeline.slice(0, 4).map(t => `<div class="item-row"><span style="color:#38bdf8; font-weight:700;">${t.timestamp}</span><span style="flex:1;"><b>[${t.stage}]</b> ${t.event}</span></div>`).join('')
        : '<div class="item-row">No timeline events.</div>';

      document.getElementById('tl-full').innerHTML = timeline.length
        ? timeline.map(t => `<div class="focus-row"><div><span style="color:#38bdf8; font-weight:700;">${t.timestamp}</span> — <b>[${t.stage}]</b> ${t.event}</div></div>`).join('')
        : '<div class="focus-row">No timeline events extracted.</div>';

      document.getElementById('rep-mini').innerHTML = files.length
        ? files.slice(0, 3).map(f => `<div class="item-row"><span><b>[${f.ext}]</b> ${f.name}</span><a class="btn" onclick="event.stopPropagation()" href="/reports/${f.name}" download>Download</a></div>`).join('')
        : '<div class="item-row">No report files yet.</div>';

      document.getElementById('rep-full').innerHTML = files.length
        ? files.map(f => `<div class="focus-row"><div><b>[${f.ext}]</b> ${f.name} <small style="color:var(--mut);">(${f.size})</small></div><a class="btn btn-cyan" href="/reports/${f.name}" download>⬇ Download</a></div>`).join('')
        : '<div class="focus-row">No saved report files found.</div>';

      // Full IOCs view
      const iocGroups = [
        ['Public IPs', iocs.public_ips || []],
        ['Private IPs', iocs.private_ips || []],
        ['Domains', iocs.domains || []],
        ['URLs', iocs.urls || []],
        ['Emails', iocs.emails || []],
        ['Hashes', iocs.hashes || iocs.sha256 || []],
      ];
      document.getElementById('ioc-full').innerHTML = iocGroups.map(([label, arr]) =>
        `<div style="margin-bottom:14px;"><h4 style="color:#7dd3fc; margin-bottom:6px;">${label} (${arr.length})</h4>` +
        (arr.length ? arr.map(v => `<div class="focus-row"><span>${v}</span></div>`).join('') : `<div class="focus-row" style="color:var(--mut);">None</div>`) +
        `</div>`
      ).join('');

      document.getElementById('ai-full').textContent = data.ai_analysis || 'No AI analysis available.';

      await drawWorldMap(enrichment);
    }

    async function loadLatest() {
      const res = await fetch('/api/latest');
      const data = await res.json();
      await renderAll(data);
    }

    async function runFullTriage() {
      const text = document.getElementById('full-alert-input').value.trim();
      if (!text) return;
      document.getElementById('full-triage-status').textContent = 'Running triage engine & AI analysis...';
      const res = await fetch('/api/triage', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ alert_text: text })
      });
      const out = await res.json();
      if (out.error) {
        document.getElementById('full-triage-status').textContent = out.error;
        return;
      }
      document.getElementById('full-triage-status').textContent = `Completed! Saved ${out.md_file}`;
      await loadLatest();
      switchView('dashboard');
    }

    loadLatest();
  </script>
</body>
</html>
"""


@app.route("/")
def index():
    return render_template_string(HTML_TEMPLATE, country_lonlat=COUNTRY_LONLAT)


@app.route("/api/latest")
def api_latest():
    data = get_latest_report()
    data["report_files"] = get_all_reports_meta()
    return jsonify(data)


@app.route("/api/triage", methods=["POST"])
def api_triage():
    body = request.get_json(force=True)
    alert_text = (body.get("alert_text") or "").strip()
    if not alert_text:
        return jsonify({"error": "Alert text is required"}), 400

    iocs = extract_iocs(alert_text)
    enrichment = ThreatIntelEnricher().enrich(iocs)
    mitre_matches = map_mitre_techniques(alert_text)
    timeline = extract_timeline(alert_text)
    risk = calculate_risk_score(alert_text, enrichment, mitre_matches)
    ai_summary = generate_ai_analysis(alert_text, iocs, enrichment, mitre_matches, risk)

    md_file, json_file = save_reports(
        str(REPORTS_DIR),
        alert_text,
        iocs,
        enrichment,
        mitre_matches,
        timeline,
        risk,
        ai_summary,
    )
    return jsonify({"md_file": md_file.name, "json_file": json_file.name})


@app.route("/reports/<path:filename>")
def download_report(filename):
    return send_from_directory(REPORTS_DIR.resolve(), filename, as_attachment=True)


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=True)