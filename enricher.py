import os
import requests
from dotenv import load_dotenv
from cache import get_cached, set_cached

load_dotenv()

VT_API_KEY = os.getenv("VT_API_KEY")
ABUSEIPDB_API_KEY = os.getenv("ABUSEIPDB_API_KEY")


def check_ip_abuseipdb(ip: str) -> dict:
    """فحص عنوان IP عبر AbuseIPDB مع التخزين المؤقت"""
    cached = get_cached(ip, "abuseipdb")
    if cached is not None:
        cached["from_cache"] = True
        return cached

    if not ABUSEIPDB_API_KEY:
        return {"error": "Missing AbuseIPDB API Key"}

    url = "https://api.abuseipdb.com/api/v2/check"
    headers = {"Accept": "application/json", "Key": ABUSEIPDB_API_KEY}
    params = {"ipAddress": ip, "maxAgeInDays": "90"}

    try:
        resp = requests.get(url, headers=headers, params=params, timeout=10)
        if resp.status_code == 200:
            data = resp.json().get("data", {})
            result = {
                "abuse_score": data.get("abuseConfidenceScore", 0),
                "country": data.get("countryCode", "N/A"),
                "isp": data.get("isp", "N/A"),
                "total_reports": data.get("totalReports", 0),
                "from_cache": False,
            }
            set_cached(ip, "abuseipdb", result)
            return result
        return {"error": f"HTTP {resp.status_code}"}
    except Exception as e:
        return {"error": str(e)}


def check_vt(ioc: str, ioc_type: str) -> dict:
    """فحص IP أو Hash أو Domain عبر VirusTotal مع التخزين المؤقت"""
    cache_source = f"vt_{ioc_type}"
    cached = get_cached(ioc, cache_source)
    if cached is not None:
        cached["from_cache"] = True
        return cached

    if not VT_API_KEY:
        return {"error": "Missing VT API Key"}

    endpoints = {
        "ip": f"https://www.virustotal.com/api/v3/ip_addresses/{ioc}",
        "hash": f"https://www.virustotal.com/api/v3/files/{ioc}",
        "domain": f"https://www.virustotal.com/api/v3/domains/{ioc}",
    }

    url = endpoints.get(ioc_type)
    if not url:
        return {"error": f"Unsupported IOC type: {ioc_type}"}

    headers = {"x-apikey": VT_API_KEY}

    try:
        resp = requests.get(url, headers=headers, timeout=10)
        if resp.status_code == 200:
            stats = resp.json()["data"]["attributes"]["last_analysis_stats"]
            result = {
                "malicious": stats.get("malicious", 0),
                "suspicious": stats.get("suspicious", 0),
                "harmless": stats.get("harmless", 0),
                "from_cache": False,
            }
            set_cached(ioc, cache_source, result)
            return result
        elif resp.status_code == 404:
            result = {
                "malicious": 0,
                "suspicious": 0,
                "harmless": 0,
                "note": "Not found in VT",
                "from_cache": False,
            }
            set_cached(ioc, cache_source, result)
            return result
        return {"error": f"HTTP {resp.status_code}"}
    except Exception as e:
        return {"error": str(e)}