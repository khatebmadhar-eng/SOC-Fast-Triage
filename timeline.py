import re
from datetime import datetime
from typing import Any, Dict, List


TIMESTAMP_PATTERNS = [
    r"\b\d{4}-\d{2}-\d{2}[T\s]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2}|\s*UTC)?\b",
    r"\b\d{2}/\w{3}/\d{4}:\d{2}:\d{2}:\d{2}(?:\s*[+-]\d{4})?\b",
]


def _parse_timestamp(raw_ts: str) -> datetime | None:
    cleaned = raw_ts.strip().replace("UTC", "").replace("Z", "+00:00").strip()
    for fmt in (
        "%Y-%m-%d %H:%M:%S.%f",
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%dT%H:%M:%S.%f",
        "%Y-%m-%dT%H:%M:%S",
        "%Y-%m-%d %H:%M:%S%z",
        "%Y-%m-%dT%H:%M:%S%z",
    ):
        try:
            dt = datetime.strptime(cleaned, fmt)
            if dt.tzinfo is not None:
                dt = dt.astimezone().replace(tzinfo=None)
            return dt
        except ValueError:
            continue
    return None


def _clean_bullet(line: str) -> str:
    return re.sub(r"^[-*•]\s*", "", line).strip()


def _extract_alert_events(alert_text: str) -> List[Dict[str, str]]:
    events: List[Dict[str, str]] = []
    lines = [_clean_bullet(line) for line in alert_text.splitlines() if line.strip()]

    for idx, line in enumerate(lines):
        lower = line.lower()

        if lower.startswith("process:"):
            if idx + 1 < len(lines) and lines[idx + 1].lower().startswith("commandline:"):
                cmd = lines[idx + 1].split(":", 1)[1].strip()
                cmd_preview = f"{cmd[:75]}..." if len(cmd) > 75 else cmd
                events.append(
                    {
                        "stage": "Execution",
                        "event": f"{line} | Cmd: {cmd_preview}",
                    }
                )
            else:
                events.append({"stage": "Execution", "event": line})

        elif (
            lower.startswith("destination ip:")
            or lower.startswith("destination domain:")
            or lower.startswith("url:")
        ):
            events.append({"stage": "Command & Control / Delivery", "event": line})

        elif lower.startswith("file created:"):
            file_path = line.split(":", 1)[1].strip()
            if not file_path and idx + 1 < len(lines):
                next_line = lines[idx + 1]
                if not next_line.lower().startswith("sha256:"):
                    file_path = next_line
            hash_info = ""
            for lookahead in (idx + 1, idx + 2):
                if lookahead < len(lines) and lines[lookahead].lower().startswith("sha256:"):
                    h = lines[lookahead].split(":", 1)[1].strip()
                    hash_info = f" (SHA256: {h[:16]}...)"
                    break
            desc = f"Created file {file_path}{hash_info}".strip()
            events.append({"stage": "Artifact Creation", "event": desc})

        elif lower.startswith("scheduled task created:"):
            events.append({"stage": "Persistence", "event": line})

        elif lower.startswith("persistence via registry:"):
            events.append({"stage": "Persistence", "event": line})

    return events


def extract_timeline(alert_text: str) -> List[Dict[str, Any]]:
    found_timestamps: List[tuple[str, datetime | None]] = []
    for pattern in TIMESTAMP_PATTERNS:
        for match in re.findall(pattern, alert_text):
            parsed = _parse_timestamp(match)
            found_timestamps.append((match.strip(), parsed))

    valid_dated = [(raw, dt) for raw, dt in found_timestamps if dt is not None]
    unique_dts = {dt for _, dt in valid_dated}
    if len(unique_dts) > 1:
        line_events: List[Dict[str, Any]] = []
        for line in alert_text.splitlines():
            stripped = _clean_bullet(line)
            if not stripped:
                continue
            for pattern in TIMESTAMP_PATTERNS:
                m = re.search(pattern, stripped)
                if m:
                    raw_ts = m.group(0).strip()
                    dt = _parse_timestamp(raw_ts)
                    desc = stripped.replace(m.group(0), "").strip(" -|:")
                    line_events.append(
                        {
                            "timestamp": raw_ts,
                            "_sort_key": dt or datetime.max,
                            "stage": "Observed Event",
                            "event": desc or stripped,
                        }
                    )
                    break
        line_events.sort(key=lambda item: item["_sort_key"])
        for item in line_events:
            item.pop("_sort_key", None)
        return line_events

    base_ts = found_timestamps[0][0] if found_timestamps else "N/A"
    structured = _extract_alert_events(alert_text)

    if structured:
        return [
            {
                "timestamp": base_ts,
                "stage": item["stage"],
                "event": item["event"],
            }
            for item in structured
        ]

    if found_timestamps:
        first_line = _clean_bullet(alert_text.splitlines()[0]) if alert_text.splitlines() else "Alert recorded"
        return [
            {
                "timestamp": base_ts,
                "stage": "Alert Detection",
                "event": first_line,
            }
        ]

    return []