import argparse
import json
import sys
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List

from dotenv import load_dotenv
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from ai_analyst import generate_ai_analysis
from enricher import ThreatIntelEnricher
from extractor import extract_iocs
from mitre_mapper import map_mitre_techniques
from scorer import calculate_risk_score
from timeline import extract_timeline


console = Console()


def read_alert_input(file_path: str | None, raw_text: str | None) -> str:
    if raw_text:
        return raw_text.strip()
    if file_path:
        path = Path(file_path)
        if not path.exists():
            console.print(f"[bold red]Error:[/bold red] File not found: {file_path}")
            sys.exit(1)
        return path.read_text(encoding="utf-8", errors="replace").strip()
    if not sys.stdin.isatty():
        return sys.stdin.read().strip()

    console.print("[bold red]Error:[/bold red] Provide an alert using --file, --text, or standard input.")
    sys.exit(1)


def display_results(
    iocs: Dict[str, Any],
    enrichment: Dict[str, Any],
    mitre_matches: list,
    timeline: List[Dict[str, Any]],
    risk: Dict[str, Any],
    ai_summary: str,
) -> None:
    severity = risk["severity"]
    confidence_score = risk.get("confidence_score", 0)
    confidence_level = risk.get("confidence_level", "LOW")
    evidence_list = risk.get("evidence", [])

    color_map = {
        "CRITICAL": "bold red",
        "HIGH": "red",
        "MEDIUM": "yellow",
        "LOW": "green",
    }
    sev_style = color_map.get(severity, "white")

    panel_lines = [
        f"[{sev_style}]SEVERITY: {severity} ({risk['score']}/100) | CONFIDENCE: {confidence_level} ({confidence_score}/100)[/{sev_style}]"
    ]

    if evidence_list:
        panel_lines.append("\n[bold]Evidence:[/bold]")
        for ev in evidence_list:
            src = ev.get("source", "Engine")
            detail = ev.get("detail", "")
            pts = ev.get("score_impact", 0)
            panel_lines.append(f"- [{src}] {detail} (+{pts})")
    else:
        panel_lines.extend(f"- {r}" for r in risk["reasons"])

    console.print(
        Panel(
            "\n".join(panel_lines),
            title="SOC Fast Triage - Risk & Confidence Assessment",
            border_style=sev_style,
        )
    )

    ioc_table = Table(title="Extracted & Enriched Indicators of Compromise (IOCs)")
    ioc_table.add_column("Type", style="cyan", no_wrap=True)
    ioc_table.add_column("Indicator", style="white")
    ioc_table.add_column("Threat Intelligence Summary", style="magenta")

    for ip, data in enrichment.get("ips", {}).items():
        vt = data.get("virustotal", {})
        abuse = data.get("abuseipdb", {})
        vt_str = f"VT Malicious: {vt.get('malicious', 'N/A')}" if vt.get("status") == "ok" else f"VT: {vt.get('status')}"
        abuse_str = (
            f"AbuseIPDB: {abuse.get('abuse_confidence_score', 0)}% ({abuse.get('country_code', 'N/A')})"
            if abuse.get("status") == "ok"
            else f"AbuseIPDB: {abuse.get('status')}"
        )
        ioc_table.add_row("Public IP", ip, f"{vt_str} | {abuse_str}")

    for domain, data in enrichment.get("domains", {}).items():
        vt = data.get("virustotal", {})
        vt_str = f"VT Malicious: {vt.get('malicious', 'N/A')}" if vt.get("status") == "ok" else f"VT: {vt.get('status')}"
        ioc_table.add_row("Domain", domain, vt_str)

    for url, data in enrichment.get("urls", {}).items():
        vt = data.get("virustotal", {})
        vt_str = f"VT Malicious: {vt.get('malicious', 'N/A')}" if vt.get("status") == "ok" else f"VT: {vt.get('status')}"
        ioc_table.add_row("URL", url, vt_str)

    for file_hash, data in enrichment.get("hashes", {}).items():
        vt = data.get("virustotal", {})
        vt_str = f"VT Malicious: {vt.get('malicious', 'N/A')}" if vt.get("status") == "ok" else f"VT: {vt.get('status')}"
        ioc_table.add_row("Hash", file_hash, vt_str)

    for priv_ip in iocs.get("private_ips", []):
        ioc_table.add_row("Private IP", priv_ip, "Internal network address (enrichment skipped)")

    console.print(ioc_table)

    if mitre_matches:
        mitre_table = Table(title="MITRE ATT&CK Mapping")
        mitre_table.add_column("Technique ID", style="bold yellow")
        mitre_table.add_column("Name", style="white")
        mitre_table.add_column("Tactic", style="cyan")
        for item in mitre_matches:
            mitre_table.add_row(item["technique_id"], item["technique_name"], item["tactic"])
        console.print(mitre_table)

    if timeline:
        tl_table = Table(title="Incident Timeline")
        tl_table.add_column("Timestamp", style="cyan", no_wrap=True)
        tl_table.add_column("Stage", style="yellow", no_wrap=True)
        tl_table.add_column("Event", style="white")
        for entry in timeline:
            tl_table.add_row(entry["timestamp"], entry["stage"], entry["event"])
        console.print(tl_table)

    console.print(Panel(ai_summary, title="AI Analyst Case Note", border_style="blue"))


def save_reports(
    output_dir: str,
    alert_text: str,
    iocs: Dict[str, Any],
    enrichment: Dict[str, Any],
    mitre_matches: list,
    timeline: List[Dict[str, Any]],
    risk: Dict[str, Any],
    ai_summary: str,
) -> tuple[Path, Path]:
    reports_path = Path(output_dir)
    reports_path.mkdir(parents=True, exist_ok=True)

    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    md_file = reports_path / f"case_note_{timestamp}.md"
    json_file = reports_path / f"case_note_{timestamp}.json"

    payload = {
        "generated_at": datetime.now().isoformat(),
        "risk_assessment": risk,
        "iocs": iocs,
        "enrichment": enrichment,
        "mitre_attack": mitre_matches,
        "timeline": timeline,
        "ai_analysis": ai_summary,
        "raw_alert": alert_text,
    }
    json_file.write_text(json.dumps(payload, indent=2), encoding="utf-8")

    mitre_lines = (
        "\n".join(
            f"- **{m['technique_id']}** - {m['technique_name']} ({m['tactic']})"
            for m in mitre_matches
        )
        if mitre_matches
        else "- None matched"
    )

    timeline_lines = (
        "\n".join(
            f"- **{t['timestamp']}** | *{t['stage']}* — {t['event']}"
            for t in timeline
        )
        if timeline
        else "- No timeline events extracted"
    )

    evidence_list = risk.get("evidence", [])
    if evidence_list:
        evidence_lines = "\n".join(
            f"- **[{ev.get('source', 'Engine')}]** {ev.get('detail', '')} (+{ev.get('score_impact', 0)})"
            for ev in evidence_list
        )
    else:
        evidence_lines = "\n".join(f"- {r}" for r in risk["reasons"])

    confidence_score = risk.get("confidence_score", 0)
    confidence_level = risk.get("confidence_level", "LOW")

    md_content = (
        f"# SOC Fast Triage Case Note\n"
        f"- **Generated At:** {payload['generated_at']}\n"
        f"- **Severity:** {risk['severity']}\n"
        f"- **Risk Score:** {risk['score']}/100\n"
        f"- **Confidence:** {confidence_level} ({confidence_score}/100)\n\n"
        f"## Evidence & Risk Breakdown\n"
        f"{evidence_lines}\n\n"
        f"## MITRE ATT&CK Mapping\n"
        f"{mitre_lines}\n\n"
        f"## Incident Timeline\n"
        f"{timeline_lines}\n\n"
        f"## Extracted IOCs\n"
        f"```json\n"
        f"{json.dumps(iocs, indent=2)}\n"
        f"```\n"
    )

    md_file.write_text(md_content, encoding="utf-8")

    return md_file, json_file


def main():
    load_dotenv()

    parser = argparse.ArgumentParser(description="SOC Fast Triage Tool")
    parser.add_argument("--file", "-f", help="Path to alert file")
    parser.add_argument("--text", "-t", help="Raw alert text")
    parser.add_argument("--output", "-o", default="reports", help="Output directory for reports")
    parser.add_argument("--no-ai", action="store_true", help="Skip AI analysis")
    args = parser.parse_args()

    alert_text = read_alert_input(args.file, args.text)

    console.print("[bold cyan]Extracting IOCs...[/bold cyan]")
    iocs = extract_iocs(alert_text)

    console.print("[bold cyan]Enriching indicators...[/bold cyan]")
    enricher = ThreatIntelEnricher()
    enrichment = enricher.enrich(iocs)

    console.print("[bold cyan]Mapping MITRE ATT&CK techniques...[/bold cyan]")
    mitre_matches = map_mitre_techniques(alert_text)

    console.print("[bold cyan]Building incident timeline...[/bold cyan]")
    timeline = extract_timeline(alert_text)

    console.print("[bold cyan]Calculating risk score...[/bold cyan]")
    risk = calculate_risk_score(alert_text, enrichment, mitre_matches)

    if args.no_ai:
        ai_summary = "AI analysis skipped (--no-ai flag used)."
    else:
        console.print("[bold cyan]Generating AI analysis...[/bold cyan]")
        ai_summary = generate_ai_analysis(alert_text, iocs, enrichment, mitre_matches, risk)

    display_results(iocs, enrichment, mitre_matches, timeline, risk, ai_summary)

    md_file, json_file = save_reports(
        args.output,
        alert_text,
        iocs,
        enrichment,
        mitre_matches,
        timeline,
        risk,
        ai_summary,
    )

    console.print(f"\n[bold green]Reports saved:[/bold green]")
    console.print(f"  → Markdown: {md_file}")
    console.print(f"  → JSON    : {json_file}")


if __name__ == "__main__":
    main()