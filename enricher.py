import base64
import os
from typing import Any, Dict, Optional

import requests

from cache import TriageCache


class ThreatIntelEnricher:
    def __init__(self, cache: Optional[TriageCache] = None, timeout: int = 12):
        self.vt_api_key = os.getenv("VT_API_KEY", "").strip()
        self.abuseipdb_api_key = os.getenv("ABUSEIPDB_API_KEY", "").strip()
        self.cache = cache or TriageCache()
        self.timeout = timeout

    def enrich(self, iocs: Dict[str, Any]) -> Dict[str, Any]:
        return self.enrich_all(iocs)

    def enrich_all(self, iocs: Dict[str, Any]) -> Dict[str, Any]:
        results: Dict[str, Any] = {
            "ips": {},
            "domains": {},
            "urls": {},
            "hashes": {},
        }

        for ip in iocs.get("public_ips", []):
            results["ips"][ip] = {
                "virustotal": self.query_vt_ip(ip),
                "abuseipdb": self.query_abuseipdb(ip),
            }

        for domain in iocs.get("domains", []):
            results["domains"][domain] = {
                "virustotal": self.query_vt_domain(domain),
            }

        for url in iocs.get("urls", []):
            results["urls"][url] = {
                "virustotal": self.query_vt_url(url),
            }

        hashes = iocs.get("hashes", {})
        all_hashes = (
            hashes.get("sha256", [])
            + hashes.get("sha1", [])
            + hashes.get("md5", [])
        )
        for file_hash in all_hashes:
            results["hashes"][file_hash] = {
                "virustotal": self.query_vt_hash(file_hash),
            }

        return results

    def query_abuseipdb(self, ip: str) -> Dict[str, Any]:
        if not self.abuseipdb_api_key:
            return {"status": "skipped", "reason": "ABUSEIPDB_API_KEY not configured"}

        cached = self.cache.get("abuseipdb", "ip", ip)
        if cached:
            cached["cached"] = True
            return cached

        url = "https://api.abuseipdb.com/api/v2/check"
        headers = {
            "Accept": "application/json",
            "Key": self.abuseipdb_api_key,
        }
        params = {
            "ipAddress": ip,
            "maxAgeInDays": 90,
            "verbose": "",
        }

        try:
            resp = requests.get(url, headers=headers, params=params, timeout=self.timeout)
            if resp.status_code != 200:
                return {"status": "error", "http_code": resp.status_code, "message": resp.text[:200]}

            data = resp.json().get("data", {})
            parsed = {
                "status": "ok",
                "abuse_confidence_score": data.get("abuseConfidenceScore", 0),
                "country_code": data.get("countryCode"),
                "isp": data.get("isp"),
                "domain": data.get("domain"),
                "usage_type": data.get("usageType"),
                "total_reports": data.get("totalReports", 0),
                "is_tor": data.get("isTor", False),
                "cached": False,
            }
            self.cache.set("abuseipdb", "ip", ip, parsed)
            return parsed
        except requests.RequestException as exc:
            return {"status": "error", "message": str(exc)}

    def query_vt_ip(self, ip: str) -> Dict[str, Any]:
        return self._query_vt(f"https://www.virustotal.com/api/v3/ip_addresses/{ip}", "ip", ip)

    def query_vt_domain(self, domain: str) -> Dict[str, Any]:
        return self._query_vt(f"https://www.virustotal.com/api/v3/domains/{domain}", "domain", domain)

    def query_vt_hash(self, file_hash: str) -> Dict[str, Any]:
        return self._query_vt(f"https://www.virustotal.com/api/v3/files/{file_hash}", "hash", file_hash)

    def query_vt_url(self, target_url: str) -> Dict[str, Any]:
        url_id = base64.urlsafe_b64encode(target_url.encode("utf-8")).decode("utf-8").strip("=")
        return self._query_vt(f"https://www.virustotal.com/api/v3/urls/{url_id}", "url", target_url)

    def _query_vt(self, endpoint: str, ioc_type: str, ioc_value: str) -> Dict[str, Any]:
        if not self.vt_api_key:
            return {"status": "skipped", "reason": "VT_API_KEY not configured"}

        cached = self.cache.get("virustotal", ioc_type, ioc_value)
        if cached:
            cached["cached"] = True
            return cached

        headers = {"x-apikey": self.vt_api_key}
        try:
            resp = requests.get(endpoint, headers=headers, timeout=self.timeout)
            if resp.status_code == 404:
                parsed = {"status": "not_found", "malicious": 0, "suspicious": 0, "cached": False}
                self.cache.set("virustotal", ioc_type, ioc_value, parsed)
                return parsed
            if resp.status_code != 200:
                return {"status": "error", "http_code": resp.status_code, "message": resp.text[:200]}

            attrs = resp.json().get("data", {}).get("attributes", {})
            stats = attrs.get("last_analysis_stats", {})
            parsed = {
                "status": "ok",
                "malicious": stats.get("malicious", 0),
                "suspicious": stats.get("suspicious", 0),
                "harmless": stats.get("harmless", 0),
                "undetected": stats.get("undetected", 0),
                "reputation": attrs.get("reputation", 0),
                "as_owner": attrs.get("as_owner"),
                "country": attrs.get("country"),
                "popular_threat_name": (
                    attrs.get("popular_threat_classification", {})
                    .get("suggested_threat_label")
                ),
                "cached": False,
            }
            self.cache.set("virustotal", ioc_type, ioc_value, parsed)
            return parsed
        except requests.RequestException as exc:
            return {"status": "error", "message": str(exc)}
