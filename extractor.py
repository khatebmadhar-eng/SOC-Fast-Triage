import re
import base64
import ipaddress

PRIVATE_NETWORKS = [
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
]

FILE_EXTENSIONS_EXCLUDE = {
    "bin", "exe", "dll", "ps1", "bat", "cmd", "vbs", "js", "jar",
    "txt", "log", "csv", "json", "xml", "html", "htm", "pdf", "doc",
    "docx", "xls", "xlsx", "zip", "rar", "7z", "tar", "gz", "png", "jpg", "dit"
}


def defang_text(text: str) -> str:
    """إزالة تشويه المؤشرات مثل hxxp و [.] و (.)"""
    if not text:
        return ""
    cleaned = re.sub(
        r"hxxps?",
        lambda m: "https" if m.group(0).lower().endswith("s") else "http",
        text,
        flags=re.IGNORECASE,
    )
    cleaned = re.sub(r"\[\.\]|\(\.\)|\{\.\}", ".", cleaned)
    cleaned = re.sub(r"\[:\]|\(:\)|\{:\}", ":", cleaned)
    return cleaned


def _is_private_ip(ip_str: str) -> bool:
    try:
        ip_obj = ipaddress.ip_address(ip_str)
        return any(ip_obj in net for net in PRIVATE_NETWORKS)
    except ValueError:
        return True


def decode_base64_strings(text: str) -> list[dict]:
    """استخراج وفك سلاسل Base64 المحتملة مع تجاهل سلاسل الـ Hex الخالصة"""
    if not text:
        return []

    candidates = re.findall(r"\b[A-Za-z0-9+/]{16,}={0,2}\b", text)
    decoded_items = []
    seen = set()

    for token in candidates:
        if token in seen:
            continue
        seen.add(token)

        # تجاهل سلاسل الـ Hex البحتة (مثل Hashes بطول 32/40/64)
        if re.fullmatch(r"[0-9a-fA-F]{16,}", token) and len(token) % 2 == 0:
            continue

        padded = token + ("=" * ((4 - len(token) % 4) % 4))
        try:
            raw = base64.b64decode(padded, validate=True)
            decoded_str = raw.decode("utf-16le", errors="ignore").strip("\x00").strip()
            if not decoded_str or not any(ch.isprintable() for ch in decoded_str):
                decoded_str = raw.decode("utf-8", errors="ignore").strip()

            printable_ratio = sum(
                1 for c in decoded_str if c.isprintable() or c in "\r\n\t"
            ) / max(len(decoded_str), 1)
            if decoded_str and printable_ratio >= 0.85 and len(decoded_str) >= 4:
                decoded_items.append({"encoded": token, "decoded": decoded_str})
        except Exception:
            continue

    return decoded_items


def extract_iocs(text: str) -> dict:
    """استخراج IPs العامة، Hashes، Domains، وسلاسل Base64 المفكوكة بعد إزالة التشويه"""
    cleaned = defang_text(text)

    # 1. IPs
    raw_ips = re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", cleaned)
    ips = []
    for ip in raw_ips:
        parts = ip.split(".")
        if (
            all(0 <= int(p) <= 255 for p in parts)
            and not _is_private_ip(ip)
            and ip not in ips
        ):
            ips.append(ip)

    # 2. Hashes (MD5 / SHA1 / SHA256)
    raw_hashes = re.findall(
        r"\b(?:[A-Fa-f0-9]{64}|[A-Fa-f0-9]{40}|[A-Fa-f0-9]{32})\b", cleaned
    )
    hashes = []
    for h in raw_hashes:
        hl = h.lower()
        if hl not in hashes:
            hashes.append(hl)

    # 3. Domains (مع استبعاد IPs وامتدادات الملفات الشائعة)
    raw_domains = re.findall(r"\b(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}\b", cleaned)
    domains = []
    for d in raw_domains:
        dl = d.lower()
        if re.fullmatch(r"(?:\d{1,3}\.){3}\d{1,3}", dl):
            continue
        tld = dl.split(".")[-1]
        if tld in FILE_EXTENSIONS_EXCLUDE:
            continue
        if dl not in domains:
            domains.append(dl)

    # 4. Base64 decoded items
    base64_items = decode_base64_strings(cleaned)

    return {
        "ips": ips,
        "hashes": hashes,
        "domains": domains,
        "base64": base64_items,
    }