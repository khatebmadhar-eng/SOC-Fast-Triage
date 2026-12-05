import ipaddress
import re
from typing import Dict, List


DEFANG_REPLACEMENTS = [
    (r"hxxps://", "https://"),
    (r"hxxp://", "http://"),
    (r"\[\.\]", "."),
    (r"\(\.\)", "."),
    (r"\{\.\}", "."),
    (r"\[dot\]", "."),
    (r"\[@\]", "@"),
    (r"\[:\]", ":"),
]

IPV4_PATTERN = re.compile(r"\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b")
DOMAIN_PATTERN = re.compile(
    r"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+(?:[a-zA-Z]{2,24})\b"
)
URL_PATTERN = re.compile(r"https?://[^\s\"'<>\]\)]+", re.IGNORECASE)
MD5_PATTERN = re.compile(r"\b[a-fA-F0-9]{32}\b")
SHA1_PATTERN = re.compile(r"\b[a-fA-F0-9]{40}\b")
SHA256_PATTERN = re.compile(r"\b[a-fA-F0-9]{64}\b")
EMAIL_PATTERN = re.compile(r"\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,24}\b")

# Expanded list of file extensions to ignore as domains
IGNORED_FILE_EXTENSIONS = {
    "exe", "dll", "sys", "bat", "cmd", "ps1", "vbs", "js", "py", "sh",
    "txt", "log", "csv", "json", "xml", "yml", "yaml", "md", "pdf",
    "doc", "docx", "xls", "xlsx", "zip", "rar", "7z", "gz", "tar",
    "png", "jpg", "jpeg", "gif", "bmp", "ico", "svg", "html", "htm", "css",
    "bin", "dat", "tmp", "bak", "old", "msi", "scr", "com", "pif",
    "jar", "war", "ear", "apk", "ipa", "deb", "rpm"
}

# Common legitimate TLDs (to reduce username-like false positives)
COMMON_TLDS = {
    "com", "net", "org", "edu", "gov", "mil", "int",
    "io", "co", "me", "info", "biz", "name", "pro",
    "ae", "sa", "eg", "uk", "us", "ca", "de", "fr", "ru", "cn", "jp", "in",
    "au", "br", "it", "nl", "se", "no", "fi", "pl", "tr", "il", "pk", "bd"
}


def refang_text(text: str) -> str:
    cleaned = text
    for pattern, replacement in DEFANG_REPLACEMENTS:
        cleaned = re.sub(pattern, replacement, cleaned, flags=re.IGNORECASE)
    return cleaned


def is_public_ipv4(ip_str: str) -> bool:
    try:
        ip_obj = ipaddress.ip_address(ip_str)
        return (
            ip_obj.version == 4
            and not ip_obj.is_private
            and not ip_obj.is_loopback
            and not ip_obj.is_link_local
            and not ip_obj.is_multicast
            and not ip_obj.is_reserved
            and not ip_obj.is_unspecified
        )
    except ValueError:
        return False


def _is_valid_ipv4(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def is_likely_real_domain(domain: str) -> bool:
    """Filter out username-like and filename-like false positives."""
    domain = domain.lower().strip(".")
    parts = domain.split(".")

    if len(parts) < 2:
        return False

    tld = parts[-1]
    name = parts[0]

    # 1. Ignore file extensions
    if tld in IGNORED_FILE_EXTENSIONS:
        return False

    # 2. Strong rejection of username patterns (sara.ali, m.khateb, john.doe...)
    if len(parts) == 2:
        # Both parts are alphabetic and relatively short → very likely a username
        if name.isalpha() and tld.isalpha() and len(name) <= 12 and len(tld) <= 12:
            if tld not in COMMON_TLDS:
                return False

    # 3. Accept common TLDs
    if tld in COMMON_TLDS:
        return True

    # 4. Accept other reasonable domains
    if len(name) >= 5 and 2 <= len(tld) <= 8:
        return True

    return False



def extract_iocs(raw_text: str) -> Dict[str, List[str]]:
    text = refang_text(raw_text)

    public_ips = sorted({
        match for match in IPV4_PATTERN.findall(text)
        if is_public_ipv4(match)
    })

    private_ips = sorted({
        match for match in IPV4_PATTERN.findall(text)
        if not is_public_ipv4(match) and _is_valid_ipv4(match)
    })

    urls = sorted({match.rstrip(".,;:)") for match in URL_PATTERN.findall(text)})
    emails = sorted({match.lower() for match in EMAIL_PATTERN.findall(text)})

    sha256_hashes = sorted({match.lower() for match in SHA256_PATTERN.findall(text)})
    sha1_hashes = sorted({
        match.lower() for match in SHA1_PATTERN.findall(text)
        if not any(match.lower() in s for s in sha256_hashes)
    })
    md5_hashes = sorted({
        match.lower() for match in MD5_PATTERN.findall(text)
        if not any(match.lower() in s for s in sha256_hashes + sha1_hashes)
    })

    email_domains = {email.split("@", 1)[1] for email in emails}
    raw_domains = DOMAIN_PATTERN.findall(text)

    domains = sorted({
        d.lower() for d in raw_domains
        if is_likely_real_domain(d) and not _is_valid_ipv4(d)
    } | email_domains)

    return {
        "public_ips": public_ips,
        "private_ips": private_ips,
        "domains": domains,
        "urls": urls,
        "emails": emails,
        "hashes": {
            "md5": md5_hashes,
            "sha1": sha1_hashes,
            "sha256": sha256_hashes,
        },
    }