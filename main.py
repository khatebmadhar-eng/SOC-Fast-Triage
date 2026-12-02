import os
import sys
import json
from datetime import datetime, timezone
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from extractor import extract_iocs
from enricher import check_ip_abuseipdb, check_vt
from mitre_mapper import map_mitre_techniques
from scorer import evaluate_risk
from ai_analyst import analyze_incident_with_ai


def load_local_env(env_path: str = ".env") -> None:
    if not os.path.exists(env_path):
        return
    try:
        from dotenv import load_dotenv
        load_dotenv(env_path, override=False)
        return
    except ImportError:
        pass

    with open(env_path, "r", encoding="utf-8") as f:
        for line in f:
            stripped = line.strip()
            if not stripped or stripped.startswith("#") or "=" not in stripped:
                continue
            key, val = stripped.split("=", 1)
            key = key.strip()
            val = val.strip().strip('"').strip("'")
            if key and key not in os.environ:
                os.environ[key] = val


load_local_env()
console = Console()


def get_severity_style(severity: str) -> str:
    styles = {
        "CRITICAL": "bold white on red",
        "HIGH": "bold red",
        "MEDIUM": "bold yellow",
        "LOW / BENIGN": "bold green",
    }
    return styles.get(severity, "white")


def print_executive_summary(results: list, mitre_matches: list, base64_items: list) -> None:
    """عرض ملخص سريع بأعلى خطورة للمحلل قبل الجدول التفصيلي"""
    if not results:
        console.print(
            Panel(
                "No actionable external IOCs extracted.",
                title="Executive High-Risk Summary",
                border_style="yellow",
            )
        )
        return

    highest = max(results, key=lambda r: r.get("score", 0))
    high_or_crit = [r for r in results if r.get("score", 0) >= 70]
    top_score = highest.get("score", 0)

    lines = [
        f"[bold]Top Risk IOC:[/bold] {highest['ioc']} ({highest['type']}) — [bold]{top_score}/100[/bold] [{highest['severity']}]",
        f"[bold]Recommended First Action:[/bold] {highest['action']}",
        f"[bold]High/Critical Count:[/bold] {len(high_or_crit)} of {len(results)} IOC(s) | "
        f"[bold]MITRE Techniques:[/bold] {len(mitre_matches)} | "
        f"[bold]Decoded Base64:[/bold] {len(base64_items)}",
    ]

    if top_score >= 70:
        border = "red"
    elif top_score >= 35:
        border = "yellow"
    else:
        border = "green"

    console.print(Panel("\n".join(lines), title="Executive High-Risk Summary", border_style=border))


def generate_case_note(
    results: list,
    mitre_matches: list,
    base64_items: list,
    ai_insight: dict | None = None,
) -> str:
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    lines = [
        f"# SOC Triage Case Note - {now}",
        "",
        "## MITRE ATT&CK Mapping",
    ]

    if mitre_matches:
        for m in mitre_matches:
            lines.append(f"- **{m['technique']}** (*Tactic:* {m['tactic']}) - {m['url']}")
    else:
        lines.append("- No explicit MITRE technique keyword matched.")

    if base64_items:
        lines.extend(["", "## Decoded Base64 Strings"])
        for item in base64_items:
            single_line = item["decoded"].replace("\r", " ").replace("\n", " ")
            lines.append(f"- `{item['encoded']}` -> `{single_line}`")

    lines.extend(["", "## Enriched IOCs & Verdict"])
    if results:
        for r in results:
            lines.append(
                f"- `{r['ioc']}` ({r['type']}) | Score: **{r['score']}/100** | "
                f"Severity: **{r['severity']}** | Action: {r['action']}"
            )
    else:
        lines.append("- No public IOCs found for enrichment.")

    if ai_insight:
        lines.extend([
            "",
            "## AI Triage Assistant",
            f"- **Summary:** {ai_insight.get('executive_summary', '')}",
            f"- **Behavior Explanation:** {ai_insight.get('behavior_explanation', '')}",
        ])
        next_steps = ai_insight.get("next_steps", [])
        if next_steps:
            lines.append("- **Recommended Next Steps:**")
            for idx, step in enumerate(next_steps, 1):
                lines.append(f"  {idx}. {step}")

    lines.extend([
        "",
        "## Analyst Summary",
        "Automated enrichment and MITRE mapping completed. Validate high/critical indicators against endpoint and network telemetry before taking final action.",
    ])
    return "\n".join(lines)


def save_case_note(markdown_content: str, timestamp_str: str | None = None) -> str:
    os.makedirs("reports", exist_ok=True)
    ts = timestamp_str or datetime.now().strftime("%Y%m%d_%H%M%S")
    filename = f"case_note_{ts}.md"
    filepath = os.path.join("reports", filename)
    with open(filepath, "w", encoding="utf-8") as f:
        f.write(markdown_content)
    return filepath


def save_json_report(
    source_label: str,
    iocs: dict,
    results: list,
    mitre_matches: list,
    ai_insight: dict | None = None,
    timestamp_str: str | None = None,
) -> str:
    os.makedirs("reports", exist_ok=True)
    ts = timestamp_str or datetime.now().strftime("%Y%m%d_%H%M%S")
    filename = f"case_note_{ts}.json"
    filepath = os.path.join("reports", filename)

    highest = max(results, key=lambda r: r.get("score", 0), default=None)
    payload = {
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "source": source_label,
        "highest_risk_ioc": highest,
        "mitre_attack_techniques": mitre_matches,
        "decoded_base64": iocs.get("base64", []),
        "iocs_extracted": {
            "ips": iocs.get("ips", []),
            "hashes": iocs.get("hashes", []),
            "domains": iocs.get("domains", []),
        },
        "results": results,
        "ai_assistant": ai_insight,
    }
    with open(filepath, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2, ensure_ascii=False)
    return filepath


def run_triage(alert_text: str, source_label: str = "built-in sample"):
    console.print(
        Panel.fit(
            "[bold cyan]SOC Fast Triage Tool[/bold cyan]\n"
            "Automated Enrichment, Defang/Base64 Decoding, MITRE Mapping & Case Note",
            border_style="cyan",
        )
    )

    with console.status("[bold green]Extracting IOCs and decoding obfuscated strings..."):
        iocs = extract_iocs(alert_text)

    combined_context_text = alert_text + "\n" + "\n".join(
        item["decoded"] for item in iocs["base64"]
    )
    mitre_matches = map_mitre_techniques(combined_context_text)

    if iocs["base64"]:
        console.print("\n[bold yellow]Decoded Base64 Strings Detected:[/bold yellow]")
        for item in iocs["base64"]:
            console.print(f"  [dim]{item['encoded']}[/dim] -> [white]{item['decoded']}[/white]")

    if mitre_matches:
        console.print("\n[bold magenta]Mapped MITRE ATT&CK Techniques:[/bold magenta]")
        for m in mitre_matches:
            console.print(f"  • [bold]{m['technique']}[/bold] ([cyan]{m['tactic']}[/cyan])")
    else:
        console.print("\n[dim]No MITRE ATT&CK technique keywords matched.[/dim]")

    total_iocs = len(iocs["ips"]) + len(iocs["hashes"]) + len(iocs["domains"])
    results = []

    if total_iocs == 0:
        console.print("\n[yellow]No public IPs, Hashes, or Domains found in the provided alert.[/yellow]")
    else:
        console.print(
            f"\n[bold]Found {total_iocs} IOC(s):[/bold] "
            f"{len(iocs['ips'])} IPs, {len(iocs['hashes'])} Hashes, {len(iocs['domains'])} Domains.\n"
        )

        table = Table(title="Triage Analysis Results", show_lines=True)
        table.add_column("IOC", style="cyan", no_wrap=True)
        table.add_column("Type", style="magenta")
        table.add_column("VirusTotal (Mal/Susp)", justify="center")
        table.add_column("AbuseIPDB / Context", justify="left")
        table.add_column("Risk Score", justify="center")
        table.add_column("Severity & Action", justify="center")

        with console.status("[bold green]Querying Threat Intelligence APIs (with SQLite cache)..."):
            for ip in iocs["ips"]:
                vt_res = check_vt(ip, "ip")
                abuse_res = check_ip_abuseipdb(ip)
                score, severity, action = evaluate_risk(vt_res, abuse_res)

                if "error" not in vt_res:
                    vt_tag = " [cached]" if vt_res.get("from_cache") else ""
                    vt_str = f"{vt_res.get('malicious', 0)}/{vt_res.get('suspicious', 0)}{vt_tag}"
                else:
                    vt_str = vt_res["error"]

                if "error" not in abuse_res:
                    ab_tag = " [cached]" if abuse_res.get("from_cache") else ""
                    abuse_str = (
                        f"Score: {abuse_res.get('abuse_score')}% | "
                        f"{abuse_res.get('country')} ({abuse_res.get('isp')}){ab_tag}"
                    )
                else:
                    abuse_str = abuse_res["error"]

                style = get_severity_style(severity)
                table.add_row(
                    ip,
                    "IP",
                    vt_str,
                    abuse_str,
                    f"{score}/100",
                    f"[{style}]{severity}[/{style}]\n{action}",
                )
                results.append({
                    "ioc": ip,
                    "type": "IP",
                    "score": score,
                    "severity": severity,
                    "action": action,
                })

            for h in iocs["hashes"]:
                vt_res = check_vt(h, "hash")
                score, severity, action = evaluate_risk(vt_res)

                if "error" not in vt_res:
                    vt_tag = " [cached]" if vt_res.get("from_cache") else ""
                    vt_str = f"{vt_res.get('malicious', 0)}/{vt_res.get('suspicious', 0)}{vt_tag}"
                else:
                    vt_str = vt_res["error"]

                style = get_severity_style(severity)
                table.add_row(
                    h[:16] + "...",
                    "Hash",
                    vt_str,
                    "File Hash Check",
                    f"{score}/100",
                    f"[{style}]{severity}[/{style}]\n{action}",
                )
                results.append({
                    "ioc": h,
                    "type": "Hash",
                    "score": score,
                    "severity": severity,
                    "action": action,
                })

            for domain in iocs["domains"]:
                vt_res = check_vt(domain, "domain")
                score, severity, action = evaluate_risk(vt_res)

                if "error" not in vt_res:
                    vt_tag = " [cached]" if vt_res.get("from_cache") else ""
                    vt_str = f"{vt_res.get('malicious', 0)}/{vt_res.get('suspicious', 0)}{vt_tag}"
                else:
                    vt_str = vt_res["error"]

                style = get_severity_style(severity)
                table.add_row(
                    domain,
                    "Domain",
                    vt_str,
                    "Domain Reputation",
                    f"{score}/100",
                    f"[{style}]{severity}[/{style}]\n{action}",
                )
                results.append({
                    "ioc": domain,
                    "type": "Domain",
                    "score": score,
                    "severity": severity,
                    "action": action,
                })

        print_executive_summary(results, mitre_matches, iocs["base64"])
        console.print()
        console.print(table)

    ai_insight = analyze_incident_with_ai(alert_text, iocs, results, mitre_matches)
    if ai_insight:
        steps_formatted = "\n".join(
            f"  {idx + 1}. {step}" for idx, step in enumerate(ai_insight.get("next_steps", []))
        )
        ai_panel_text = (
            f"[bold]Summary:[/bold] {ai_insight.get('executive_summary', '')}\n\n"
            f"[bold]Behavior Explanation:[/bold] {ai_insight.get('behavior_explanation', '')}\n\n"
            f"[bold]Recommended Next Steps:[/bold]\n{steps_formatted}"
        )
        console.print()
        console.print(Panel(ai_panel_text, title="AI Triage Assistant", border_style="cyan"))

    run_ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    case_note_md = generate_case_note(results, mitre_matches, iocs["base64"], ai_insight)
    saved_md_path = save_case_note(case_note_md, run_ts)
    saved_json_path = save_json_report(source_label, iocs, results, mitre_matches, ai_insight, run_ts)

    console.print(f"\n[bold green]Analyst Case Note saved to:[/bold green] {saved_md_path}")
    console.print(f"[bold green]JSON Report saved to:[/bold green] {saved_json_path}")


if __name__ == "__main__":
    sample_alert = """
    Alert: Suspicious PowerShell execution and outbound connection to C2 infrastructure.
    Source IP: 10.0.0.15
    Destination IP: 185[.]220[.]101[.]34
    Malicious Domain: hxxp://update-windows-service[.]com
    Process Hash: 44d88612fea8a8f36de82e1278abb02f
    Encoded Command: aWV4IChOZXctT2JqZWN0IE5ldC5XZWJDbGllbnQpLkRvd25sb2FkU3RyaW5nKCdodHRwOi8vZXZpbC5jb20vc2hlbGwucHMxJyk=
    """

    if len(sys.argv) > 1:
        file_path = sys.argv[1]
        try:
            with open(file_path, "r", encoding="utf-8") as f:
                content = f.read()
            run_triage(content, source_label=file_path)
        except FileNotFoundError:
            console.print(f"[bold red]File not found:[/bold red] {file_path}")
    else:
        console.print(
            "[dim]Running with built-in sample alert. Pass a file path to analyze custom alerts.[/dim]\n"
        )
        run_triage(sample_alert, source_label="sample_alert")