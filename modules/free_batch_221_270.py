"""50 zero-API-key OSINT modules (221-270): CVEs/Exploits, Supply Chain/Cloud & Corporate/Sanctions."""

from __future__ import annotations

import csv
import io
import ipaddress
import json
import re
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any, Callable
from urllib.parse import quote

from modules.free_batch_01 import make_result, safe_get, safe_head, safe_json, safe_post


SEC_USER_AGENT = "Hollowboat-KeryxOSINT/1.0 (osint@KeryxOSINT.local)"

_cache_lock = threading.Lock()
_ttl_cache: dict[str, dict[str, Any]] = {}


def _get_cached_resource(
    url: str,
    ttl_seconds: float,
    parser: Callable[[Any], Any],
    *,
    is_json: bool = True,
) -> tuple[Any, str | None, dict[str, Any]]:
    """Fetch and cache large public feeds/datasets in memory for ttl_seconds."""
    now = time.monotonic()
    with _cache_lock:
        entry = _ttl_cache.get(url)
        if entry and (now - entry["ts"] <= ttl_seconds):
            return entry["data"], None, {}

    resp, err, meta = safe_get(url, timeout=15)
    if err or resp is None:
        return None, err, meta
    if resp.status_code != 200:
        return None, f"HTTP {resp.status_code}", meta

    if is_json:
        raw, j_err = safe_json(resp)
        if j_err:
            return None, j_err, meta
    else:
        raw = resp.text or ""

    parsed = parser(raw)
    with _cache_lock:
        _ttl_cache[url] = {"ts": time.monotonic(), "data": parsed}
    return parsed, None, meta


def _clean_cve(cve_id: str) -> str:
    raw = (cve_id or "").strip().upper()
    return raw if re.fullmatch(r"CVE-\d{4}-\d{4,8}", raw) else ""


def _clean_ip(ip: str) -> str:
    try:
        return str(ipaddress.ip_address((ip or "").strip()))
    except ValueError:
        return ""


def _clean_slug(val: str) -> str:
    return re.sub(r"[^a-z0-9-]", "", (val or "").strip().lower()).strip("-")


# =============================================================================
# [CVEs, Exploits & Threat Feeds — 20 Modules]
# =============================================================================

def check_cisa_kev_catalog(query: str) -> dict[str, Any]:
    """221. Search CISA Known Exploited Vulnerabilities catalog (6h cache)."""
    module, category = "cisa_kev_catalog", "CVEs & Exploits"
    q = (query or "").strip()
    if not q:
        return make_result(module, category, q, error="Empty query")

    url = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
    vulns, err, meta = _get_cached_resource(
        url,
        6 * 3600.0,
        lambda d: [v for v in (d.get("vulnerabilities") or []) if isinstance(v, dict)] if isinstance(d, dict) else [],
    )
    if err or vulns is None:
        return make_result(module, category, q, data=meta, error=err)

    q_low = q.lower()
    hits = [
        {
            "cveID": v.get("cveID"),
            "vendorProject": v.get("vendorProject"),
            "product": v.get("product"),
            "vulnerabilityName": v.get("vulnerabilityName"),
            "dateAdded": v.get("dateAdded"),
            "dueDate": v.get("dueDate"),
            "knownRansomwareCampaignUse": v.get("knownRansomwareCampaignUse"),
        }
        for v in vulns
        if q_low in str(v.get("cveID") or "").lower()
        or q_low in str(v.get("vendorProject") or "").lower()
        or q_low in str(v.get("product") or "").lower()
        or q_low in str(v.get("vulnerabilityName") or "").lower()
    ][:15]
    return make_result(
        module,
        category,
        q,
        found=bool(hits),
        url="https://www.cisa.gov/known-exploited-vulnerabilities-catalog" if hits else None,
        data={"match_count": len(hits), "vulnerabilities": hits},
    )


def check_epss_exploit_score(cve_id: str) -> dict[str, Any]:
    """222. Query FIRST.org EPSS exploitation probability score for a CVE."""
    module, category = "epss_exploit_score", "CVEs & Exploits"
    cve = _clean_cve(cve_id)
    if not cve:
        return make_result(module, category, (cve_id or "").strip(), found=False)

    resp, err, meta = safe_get("https://api.first.org/data/v1/epss", params={"cve": cve})
    if err or resp is None:
        return make_result(module, category, cve, data=meta, error=err)
    if resp.status_code != 200:
        return make_result(module, category, cve, data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, dict):
        return make_result(module, category, cve, error=j_err or "Unexpected response")

    rows = payload.get("data") or []
    if not rows or not isinstance(rows[0], dict):
        return make_result(module, category, cve, found=False)

    row = rows[0]
    return make_result(
        module,
        category,
        cve,
        found=True,
        url=f"https://api.first.org/data/v1/epss?cve={cve}",
        data={
            "cve": row.get("cve"),
            "epss": row.get("epss"),
            "percentile": row.get("percentile"),
            "date": row.get("date"),
        },
    )


def check_osv_dev_vulns(package_name: str) -> dict[str, Any]:
    """223. Query OSV.dev open-source vulnerability database by package name."""
    module, category = "osv_dev_vulns", "CVEs & Exploits"
    pkg = (package_name or "").strip()
    if not pkg:
        return make_result(module, category, pkg, error="Empty package name")

    resp, err, meta = safe_post("https://api.osv.dev/v1/query", json_body={"package": {"name": pkg}})
    if err or resp is None:
        return make_result(module, category, pkg, data=meta, error=err)
    if resp.status_code != 200:
        return make_result(module, category, pkg, data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, dict):
        return make_result(module, category, pkg, error=j_err or "Unexpected response")

    vulns = [
        {
            "id": v.get("id"),
            "summary": v.get("summary"),
            "aliases": v.get("aliases") or [],
            "published": v.get("published"),
        }
        for v in (payload.get("vulns") or [])[:15] if isinstance(v, dict)
    ]
    return make_result(
        module,
        category,
        pkg,
        found=bool(vulns),
        url=f"https://osv.dev/list?q={quote(pkg, safe='')}" if vulns else None,
        data={"vuln_count": len(vulns), "vulns": vulns},
    )


def check_circl_cve_details(cve_id: str) -> dict[str, Any]:
    """224. Fetch CVE details from CIRCL CVE Search API."""
    module, category = "circl_cve_details", "CVEs & Exploits"
    cve = _clean_cve(cve_id)
    if not cve:
        return make_result(module, category, (cve_id or "").strip(), found=False)

    endpoint = f"https://cve.circl.lu/api/cve/{cve}"
    resp, err, meta = safe_get(endpoint)
    if err or resp is None:
        return make_result(module, category, cve, data=meta, error=err)
    if resp.status_code == 404:
        return make_result(module, category, cve, found=False)
    if resp.status_code != 200:
        return make_result(module, category, cve, data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, dict) or not (payload.get("id") or payload.get("cveMetadata")):
        return make_result(module, category, cve, found=False)

    return make_result(
        module,
        category,
        cve,
        found=True,
        url=f"https://cve.circl.lu/cve/{cve}",
        data={
            "id": payload.get("id") or cve,
            "cvss": payload.get("cvss"),
            "summary": (payload.get("summary") or "")[:400],
            "Published": payload.get("Published"),
            "references": (payload.get("references") or [])[:10],
        },
    )


def check_nvd_nist_cve(cve_id: str) -> dict[str, Any]:
    """225. Query NIST NVD v2.0 CVE API."""
    module, category = "nvd_nist_cve", "CVEs & Exploits"
    cve = _clean_cve(cve_id)
    if not cve:
        return make_result(module, category, (cve_id or "").strip(), found=False)

    resp, err, meta = safe_get("https://services.nvd.nist.gov/rest/json/cves/2.0", params={"cveId": cve})
    if err or resp is None:
        return make_result(module, category, cve, data=meta, error=err)
    if resp.status_code != 200:
        return make_result(module, category, cve, data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, dict):
        return make_result(module, category, cve, error=j_err or "Unexpected response")

    vulns = payload.get("vulnerabilities") or []
    if not vulns or not isinstance(vulns[0], dict):
        return make_result(module, category, cve, found=False)

    cve_obj = vulns[0].get("cve") or {}
    descs = cve_obj.get("descriptions") or []
    en_desc = next((d.get("value") for d in descs if isinstance(d, dict) and d.get("lang") == "en"), "")
    return make_result(
        module,
        category,
        cve,
        found=True,
        url=f"https://nvd.nist.gov/vuln/detail/{cve}",
        data={
            "id": cve_obj.get("id") or cve,
            "vulnStatus": cve_obj.get("vulnStatus"),
            "published": cve_obj.get("published"),
            "description": en_desc[:400],
        },
    )


def check_ghsa_advisories(cve_id: str) -> dict[str, Any]:
    """226. Query GitHub Security Advisories API by CVE ID."""
    module, category = "ghsa_advisories", "CVEs & Exploits"
    cve = _clean_cve(cve_id)
    if not cve:
        return make_result(module, category, (cve_id or "").strip(), found=False)

    resp, err, meta = safe_get(
        "https://api.github.com/advisories",
        params={"cve_id": cve},
        headers={"Accept": "application/vnd.github+json"},
    )
    if err or resp is None:
        return make_result(module, category, cve, data=meta, error=err)
    if resp.status_code != 200:
        return make_result(module, category, cve, data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, list):
        return make_result(module, category, cve, error=j_err or "Unexpected response")

    advisories = [
        {
            "ghsa_id": a.get("ghsa_id"),
            "severity": a.get("severity"),
            "summary": a.get("summary"),
            "html_url": a.get("html_url"),
        }
        for a in payload[:10] if isinstance(a, dict)
    ]
    return make_result(
        module,
        category,
        cve,
        found=bool(advisories),
        url=advisories[0].get("html_url") if advisories else None,
        data={"advisory_count": len(advisories), "advisories": advisories},
    )


def check_ubuntu_cve_tracker(cve_id: str) -> dict[str, Any]:
    """227. Query Ubuntu Security CVE Tracker JSON."""
    module, category = "ubuntu_cve_tracker", "CVEs & Exploits"
    cve = _clean_cve(cve_id)
    if not cve:
        return make_result(module, category, (cve_id or "").strip(), found=False)

    endpoint = f"https://ubuntu.com/security/cves/{cve}.json"
    resp, err, meta = safe_get(endpoint)
    if err or resp is None:
        return make_result(module, category, cve, data=meta, error=err)
    if resp.status_code == 404:
        return make_result(module, category, cve, found=False)
    if resp.status_code != 200:
        return make_result(module, category, cve, data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, dict) or not payload.get("id"):
        return make_result(module, category, cve, found=False)

    return make_result(
        module,
        category,
        cve,
        found=True,
        url=f"https://ubuntu.com/security/{cve}",
        data={
            "id": payload.get("id"),
            "priority": payload.get("priority"),
            "description": (payload.get("description") or "")[:300],
            "packages_count": len(payload.get("packages") or []),
        },
    )


def check_redhat_security_cve(cve_id: str) -> dict[str, Any]:
    """228. Query Red Hat Security Data API for a CVE."""
    module, category = "redhat_security_cve", "CVEs & Exploits"
    cve = _clean_cve(cve_id)
    if not cve:
        return make_result(module, category, (cve_id or "").strip(), found=False)

    endpoint = f"https://access.redhat.com/hydra/rest/securitydata/cve/{cve}.json"
    resp, err, meta = safe_get(endpoint)
    if err or resp is None:
        return make_result(module, category, cve, data=meta, error=err)
    if resp.status_code == 404:
        return make_result(module, category, cve, found=False)
    if resp.status_code != 200:
        return make_result(module, category, cve, data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, dict) or not payload.get("name"):
        return make_result(module, category, cve, found=False)

    return make_result(
        module,
        category,
        cve,
        found=True,
        url=f"https://access.redhat.com/security/cve/{cve}",
        data={
            "name": payload.get("name"),
            "threat_severity": payload.get("threat_severity"),
            "public_date": payload.get("public_date"),
            "statement": (payload.get("statement") or "")[:300],
        },
    )


def check_debian_security_pkg(package: str) -> dict[str, Any]:
    """229. Query Debian Security Tracker JSON feed for package CVEs (6h cache)."""
    module, category = "debian_security_pkg", "CVEs & Exploits"
    pkg = (package or "").strip().lower()
    if not pkg:
        return make_result(module, category, pkg, error="Empty package name")

    url = "https://security-tracker.debian.org/tracker/data/json"
    tracker, err, meta = _get_cached_resource(url, 6 * 3600.0, lambda d: d if isinstance(d, dict) else {})
    if err or tracker is None:
        return make_result(module, category, pkg, data=meta, error=err)

    pkg_data = tracker.get(pkg)
    if not isinstance(pkg_data, dict) or not pkg_data:
        return make_result(module, category, pkg, found=False)

    cves = list(pkg_data.keys())[:25]
    return make_result(
        module,
        category,
        pkg,
        found=True,
        url=f"https://security-tracker.debian.org/tracker/source-package/{quote(pkg, safe='')}",
        data={"cve_count": len(pkg_data), "cves": cves},
    )


def check_exploitdb_gitlab_csv(cve_id: str) -> dict[str, Any]:
    """230. Search Exploit-DB GitLab CSV mirror for exploits referencing CVE ID (6h cache)."""
    module, category = "exploitdb_gitlab_csv", "CVEs & Exploits"
    cve = _clean_cve(cve_id)
    if not cve:
        return make_result(module, category, (cve_id or "").strip(), found=False)

    url = "https://gitlab.com/api/v4/projects/40927511/repository/files/files_exploits.csv/raw?ref=main"

    def _parse_csv(text: str) -> list[dict[str, str]]:
        rows: list[dict[str, str]] = []
        reader = csv.DictReader(io.StringIO(text))
        for r in reader:
            if r.get("codes") and "CVE-" in r["codes"]:
                rows.append({
                    "id": r.get("id", ""),
                    "description": r.get("description", ""),
                    "type": r.get("type", ""),
                    "platform": r.get("platform", ""),
                    "codes": r.get("codes", ""),
                })
        return rows

    rows, err, meta = _get_cached_resource(url, 6 * 3600.0, _parse_csv, is_json=False)
    if err or rows is None:
        return make_result(module, category, cve, data=meta, error=err)

    matches = [r for r in rows if cve in r.get("codes", "").upper()][:10]
    return make_result(
        module,
        category,
        cve,
        found=bool(matches),
        url=f"https://www.exploit-db.com/exploits/{matches[0]['id']}" if matches else None,
        data={"exploit_count": len(matches), "exploits": matches},
    )


def check_nuclei_cves_json(cve_id: str) -> dict[str, Any]:
    """231. Check ProjectDiscovery Nuclei templates cves.json index (6h cache)."""
    module, category = "nuclei_cves_json", "CVEs & Exploits"
    cve = _clean_cve(cve_id)
    if not cve:
        return make_result(module, category, (cve_id or "").strip(), found=False)

    url = "https://raw.githubusercontent.com/projectdiscovery/nuclei-templates/main/cves.json"

    def _parse_ndjson(text: str) -> dict[str, dict[str, Any]]:
        index: dict[str, dict[str, Any]] = {}
        for ln in text.splitlines():
            ln = ln.strip()
            if not ln:
                continue
            try:
                obj = json.loads(ln)
                if isinstance(obj, dict) and obj.get("ID"):
                    index[str(obj["ID"]).upper()] = obj
            except Exception:
                continue
        return index

    index, err, meta = _get_cached_resource(url, 6 * 3600.0, _parse_ndjson, is_json=False)
    if err or index is None:
        return make_result(module, category, cve, data=meta, error=err)

    hit = index.get(cve)
    return make_result(
        module,
        category,
        cve,
        found=bool(hit),
        url=f"https://github.com/projectdiscovery/nuclei-templates/search?q={cve}" if hit else None,
        data=hit or {},
    )


def check_greynoise_community_ip(ip: str) -> dict[str, Any]:
    """232. Query GreyNoise Community API for IP noise/RIOT classification."""
    module, category = "greynoise_community_ip", "IP & Threat Intel"
    ip_clean = _clean_ip(ip)
    if not ip_clean:
        return make_result(module, category, (ip or "").strip(), error="Invalid IP address")

    endpoint = f"https://api.greynoise.io/v3/community/{ip_clean}"
    resp, err, meta = safe_get(endpoint)
    if err or resp is None:
        return make_result(module, category, ip_clean, data=meta, error=err)
    if resp.status_code == 404:
        return make_result(module, category, ip_clean, found=False)
    if resp.status_code != 200:
        return make_result(module, category, ip_clean, data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, dict):
        return make_result(module, category, ip_clean, error=j_err or "Unexpected response")

    found = bool(payload.get("noise") or payload.get("riot") or payload.get("classification"))
    return make_result(
        module,
        category,
        ip_clean,
        found=found,
        url=payload.get("link") or (f"https://viz.greynoise.io/ip/{ip_clean}" if found else None),
        data={
            "ip": payload.get("ip") or ip_clean,
            "noise": payload.get("noise"),
            "riot": payload.get("riot"),
            "classification": payload.get("classification"),
            "name": payload.get("name"),
            "last_seen": payload.get("last_seen"),
        },
    )


def check_pulsedive_indicator(indicator: str) -> dict[str, Any]:
    """233. Query Pulsedive public indicator API."""
    module, category = "pulsedive_indicator", "Threat Intel"
    ind = (indicator or "").strip()
    if not ind:
        return make_result(module, category, ind, error="Empty indicator")

    resp, err, meta = safe_get("https://pulsedive.com/api/info.php", params={"indicator": ind, "pretty": 1})
    if err or resp is None:
        return make_result(module, category, ind, data=meta, error=err)
    if resp.status_code == 404:
        return make_result(module, category, ind, found=False)
    if resp.status_code != 200:
        return make_result(module, category, ind, data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, dict) or payload.get("error") or not payload.get("iid"):
        return make_result(module, category, ind, found=False)

    return make_result(
        module,
        category,
        ind,
        found=True,
        url=f"https://pulsedive.com/indicator/?iid={payload['iid']}",
        data={
            "iid": payload.get("iid"),
            "type": payload.get("type"),
            "risk": payload.get("risk"),
            "threats": payload.get("threats") or [],
            "feeds": payload.get("feeds") or [],
        },
    )


def check_urlscan_ip_search(ip: str) -> dict[str, Any]:
    """234. Search urlscan.io historical scans matching page.ip:{ip}."""
    module, category = "urlscan_ip_search", "IP & Threat Intel"
    ip_clean = _clean_ip(ip)
    if not ip_clean:
        return make_result(module, category, (ip or "").strip(), error="Invalid IP address")

    resp, err, meta = safe_get("https://urlscan.io/api/v1/search/", params={"q": f"page.ip:{ip_clean}", "size": 10})
    if err or resp is None:
        return make_result(module, category, ip_clean, data=meta, error=err)
    if resp.status_code != 200:
        return make_result(module, category, ip_clean, data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, dict):
        return make_result(module, category, ip_clean, error=j_err or "Unexpected response")

    scans = [
        {
            "url": (r.get("task") or {}).get("url"),
            "domain": (r.get("page") or {}).get("domain"),
            "time": (r.get("task") or {}).get("time"),
            "report": r.get("result"),
        }
        for r in (payload.get("results") or [])[:10] if isinstance(r, dict)
    ]
    return make_result(
        module,
        category,
        ip_clean,
        found=bool(scans),
        url=f"https://urlscan.io/search/#page.ip:{ip_clean}" if scans else None,
        data={"total": payload.get("total", len(scans)), "scans": scans},
    )


def check_threatview_c2_feed(ip: str) -> dict[str, Any]:
    """235. Check IP against ThreatView High-Confidence C2 feed (1h cache)."""
    module, category = "threatview_c2_feed", "Threat Intel"
    ip_clean = _clean_ip(ip)
    if not ip_clean:
        return make_result(module, category, (ip or "").strip(), error="Invalid IP address")

    url = "https://threatview.io/Downloads/IP-High-Confidence-Feed.txt"
    ips, err, meta = _get_cached_resource(
        url,
        3600.0,
        lambda txt: {ln.strip() for ln in txt.splitlines() if ln.strip() and not ln.startswith("#")},
        is_json=False,
    )
    if err or ips is None:
        return make_result(module, category, ip_clean, data=meta, error=err)

    listed = ip_clean in ips
    return make_result(
        module,
        category,
        ip_clean,
        found=listed,
        url="https://threatview.io/" if listed else None,
        data={"listed": listed, "feed_size": len(ips)},
    )


def check_ipsum_threat_score(ip: str) -> dict[str, Any]:
    """236. Check IP in stamparm/ipsum multi-blacklist score list (2h cache)."""
    module, category = "ipsum_threat_score", "Threat Intel"
    ip_clean = _clean_ip(ip)
    if not ip_clean:
        return make_result(module, category, (ip or "").strip(), error="Invalid IP address")

    url = "https://raw.githubusercontent.com/stamparm/ipsum/master/ipsum.txt"

    def _parse(txt: str) -> dict[str, int]:
        out: dict[str, int] = {}
        for ln in txt.splitlines():
            ln = ln.strip()
            if not ln or ln.startswith("#"):
                continue
            parts = ln.split()
            if len(parts) >= 2 and parts[1].isdigit():
                out[parts[0]] = int(parts[1])
        return out

    scores, err, meta = _get_cached_resource(url, 2 * 3600.0, _parse, is_json=False)
    if err or scores is None:
        return make_result(module, category, ip_clean, data=meta, error=err)

    score = scores.get(ip_clean)
    return make_result(
        module,
        category,
        ip_clean,
        found=score is not None,
        url="https://github.com/stamparm/ipsum" if score is not None else None,
        data={"listed": score is not None, "blacklist_hits": score or 0, "feed_size": len(scores)},
    )


def check_firehol_level1(ip: str) -> dict[str, Any]:
    """237. Check IP against FireHOL Level 1 netset blocklist (2h cache)."""
    module, category = "firehol_level1", "Threat Intel"
    ip_clean = _clean_ip(ip)
    if not ip_clean:
        return make_result(module, category, (ip or "").strip(), error="Invalid IP address")

    url = "https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level1.netset"

    def _parse(txt: str) -> tuple[set[str], list[ipaddress.IPv4Network]]:
        exact: set[str] = set()
        nets: list[ipaddress.IPv4Network] = []
        for ln in txt.splitlines():
            ln = ln.strip()
            if not ln or ln.startswith("#"):
                continue
            if "/" in ln:
                try:
                    nets.append(ipaddress.ip_network(ln, strict=False))
                except ValueError:
                    pass
            else:
                exact.add(ln)
        return exact, nets

    parsed, err, meta = _get_cached_resource(url, 2 * 3600.0, _parse, is_json=False)
    if err or parsed is None:
        return make_result(module, category, ip_clean, data=meta, error=err)

    exact, nets = parsed
    listed = ip_clean in exact
    matched_cidr = None
    if not listed:
        try:
            ip_obj = ipaddress.ip_address(ip_clean)
            if ip_obj.version == 4:
                for net in nets:
                    if ip_obj in net:
                        listed = True
                        matched_cidr = str(net)
                        break
        except ValueError:
            pass

    return make_result(
        module,
        category,
        ip_clean,
        found=listed,
        url="https://iplists.firehol.org/" if listed else None,
        data={"listed": listed, "matched_cidr": matched_cidr, "net_count": len(exact) + len(nets)},
    )


def check_dshield_isc_ip(ip: str) -> dict[str, Any]:
    """238. Query SANS ISC DShield IP threat summary."""
    module, category = "dshield_isc_ip", "Threat Intel"
    ip_clean = _clean_ip(ip)
    if not ip_clean:
        return make_result(module, category, (ip or "").strip(), error="Invalid IP address")

    endpoint = f"https://isc.sans.edu/api/ip/{ip_clean}?json"
    resp, err, meta = safe_get(endpoint)
    if err or resp is None:
        return make_result(module, category, ip_clean, data=meta, error=err)
    if resp.status_code != 200:
        return make_result(module, category, ip_clean, data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, dict):
        return make_result(module, category, ip_clean, error=j_err or "Unexpected response")

    ip_obj = payload.get("ip") or {}
    count = int(ip_obj.get("count") or 0) if isinstance(ip_obj, dict) else 0
    attacks = int(ip_obj.get("attacks") or 0) if isinstance(ip_obj, dict) else 0
    found = count > 0 or attacks > 0
    return make_result(
        module,
        category,
        ip_clean,
        found=found,
        url=f"https://isc.sans.edu/ipinfo.html?ip={ip_clean}" if found else None,
        data=ip_obj if isinstance(ip_obj, dict) else {},
    )


def check_dshield_port_info(port: str) -> dict[str, Any]:
    """239. Query SANS ISC DShield port activity summary."""
    module, category = "dshield_port_info", "Threat Intel"
    p_clean = (port or "").strip()
    if not p_clean.isdigit() or not (1 <= int(p_clean) <= 65535):
        return make_result(module, category, p_clean, found=False)

    endpoint = f"https://isc.sans.edu/api/port/{p_clean}?json"
    resp, err, meta = safe_get(endpoint)
    if err or resp is None:
        return make_result(module, category, p_clean, data=meta, error=err)
    if resp.status_code != 200:
        return make_result(module, category, p_clean, data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, dict):
        return make_result(module, category, p_clean, error=j_err or "Unexpected response")

    port_data = payload.get("port") or {}
    return make_result(
        module,
        category,
        p_clean,
        found=bool(port_data),
        url=f"https://isc.sans.edu/port.html?port={p_clean}" if port_data else None,
        data=port_data if isinstance(port_data, dict) else {},
    )


def check_hibp_pwned_password_prefix(sha1_hash: str) -> dict[str, Any]:
    """240. Check SHA-1 password hash via HIBP k-anonymity range API."""
    module, category = "hibp_pwned_password_prefix", "Breaches"
    h = (sha1_hash or "").strip().upper()
    if len(h) < 5 or not re.fullmatch(r"[0-9A-F]{5,40}", h):
        return make_result(module, category, h, found=False)

    prefix, suffix = h[:5], h[5:]
    endpoint = f"https://api.pwnedpasswords.com/range/{prefix}"
    resp, err, meta = safe_get(endpoint)
    if err or resp is None:
        return make_result(module, category, prefix, data=meta, error=err)
    if resp.status_code != 200:
        return make_result(module, category, prefix, data=meta, error=f"HTTP {resp.status_code}")

    lines = [ln.strip() for ln in (resp.text or "").splitlines() if ":" in ln]
    if suffix and len(suffix) == 35:
        for ln in lines:
            suf, cnt = ln.split(":", 1)
            if suf.strip().upper() == suffix:
                return make_result(
                    module,
                    category,
                    h,
                    found=True,
                    url="https://haveibeenpwned.com/Passwords",
                    data={"prefix": prefix, "pwned_count": int(cnt.strip())},
                )
        return make_result(module, category, h, found=False, data={"prefix": prefix, "pwned_count": 0})

    return make_result(
        module,
        category,
        prefix,
        found=bool(lines),
        url="https://haveibeenpwned.com/Passwords" if lines else None,
        data={"prefix": prefix, "suffix_matches": len(lines)},
    )


# =============================================================================
# [Package Registries & Cloud Exposure — 15 Modules]
# =============================================================================

def check_pypi_package_meta(pkg: str) -> dict[str, Any]:
    """241. Fetch PyPI package metadata and maintainer contact info."""
    module, category = "pypi_package_meta", "Supply Chain"
    p = (pkg or "").strip()
    if not p:
        return make_result(module, category, p, error="Empty package")

    endpoint = f"https://pypi.org/pypi/{quote(p, safe='')}/json"
    resp, err, meta = safe_get(endpoint)
    if err or resp is None:
        return make_result(module, category, p, data=meta, error=err)
    if resp.status_code == 404:
        return make_result(module, category, p, found=False)
    if resp.status_code != 200:
        return make_result(module, category, p, data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, dict) or not payload.get("info"):
        return make_result(module, category, p, found=False)

    info = payload["info"]
    return make_result(
        module,
        category,
        p,
        found=True,
        url=info.get("package_url") or f"https://pypi.org/project/{quote(p, safe='')}/",
        data={
            "name": info.get("name"),
            "version": info.get("version"),
            "author": info.get("author"),
            "author_email": info.get("author_email"),
            "maintainer": info.get("maintainer"),
            "maintainer_email": info.get("maintainer_email"),
            "home_page": info.get("home_page"),
            "project_urls": info.get("project_urls") or {},
        },
    )


def check_pypistats_downloads(pkg: str) -> dict[str, Any]:
    """242. Fetch recent PyPI download statistics via pypistats.org."""
    module, category = "pypistats_downloads", "Supply Chain"
    p = (pkg or "").strip().lower()
    if not p:
        return make_result(module, category, p, error="Empty package")

    endpoint = f"https://pypistats.org/api/packages/{quote(p, safe='')}/recent"
    resp, err, meta = safe_get(endpoint)
    if err or resp is None:
        return make_result(module, category, p, data=meta, error=err)
    if resp.status_code == 404:
        return make_result(module, category, p, found=False)
    if resp.status_code != 200:
        return make_result(module, category, p, data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, dict) or not payload.get("data"):
        return make_result(module, category, p, found=False)

    return make_result(
        module,
        category,
        p,
        found=True,
        url=f"https://pypistats.org/packages/{quote(p, safe='')}",
        data=payload["data"],
    )


def check_npm_package_meta(pkg: str) -> dict[str, Any]:
    """243. Fetch npm package metadata and maintainers."""
    module, category = "npm_package_meta", "Supply Chain"
    p = (pkg or "").strip()
    if not p:
        return make_result(module, category, p, error="Empty package")

    endpoint = f"https://registry.npmjs.org/{quote(p, safe='@/')}"
    resp, err, meta = safe_get(endpoint)
    if err or resp is None:
        return make_result(module, category, p, data=meta, error=err)
    if resp.status_code == 404:
        return make_result(module, category, p, found=False)
    if resp.status_code != 200:
        return make_result(module, category, p, data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, dict) or not payload.get("name"):
        return make_result(module, category, p, found=False)

    return make_result(
        module,
        category,
        p,
        found=True,
        url=f"https://www.npmjs.com/package/{payload['name']}",
        data={
            "name": payload.get("name"),
            "latest": (payload.get("dist-tags") or {}).get("latest"),
            "description": payload.get("description"),
            "maintainers": payload.get("maintainers") or [],
            "homepage": payload.get("homepage"),
        },
    )


def check_crates_package_meta(crate: str) -> dict[str, Any]:
    """244. Fetch Rust crates.io crate metadata."""
    module, category = "crates_package_meta", "Supply Chain"
    c = (crate or "").strip()
    if not c:
        return make_result(module, category, c, error="Empty crate name")

    endpoint = f"https://crates.io/api/v1/crates/{quote(c, safe='')}"
    resp, err, meta = safe_get(endpoint)
    if err or resp is None:
        return make_result(module, category, c, data=meta, error=err)
    if resp.status_code == 404:
        return make_result(module, category, c, found=False)
    if resp.status_code != 200:
        return make_result(module, category, c, data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, dict) or not payload.get("crate"):
        return make_result(module, category, c, found=False)

    cr = payload["crate"]
    return make_result(
        module,
        category,
        c,
        found=True,
        url=f"https://crates.io/crates/{cr.get('id', c)}",
        data={
            "id": cr.get("id"),
            "max_version": cr.get("max_version"),
            "downloads": cr.get("downloads"),
            "repository": cr.get("repository"),
            "homepage": cr.get("homepage"),
        },
    )


def check_rubygems_gem_meta(gem: str) -> dict[str, Any]:
    """245. Fetch RubyGems gem metadata."""
    module, category = "rubygems_gem_meta", "Supply Chain"
    g = (gem or "").strip()
    if not g:
        return make_result(module, category, g, error="Empty gem name")

    endpoint = f"https://rubygems.org/api/v1/gems/{quote(g, safe='')}.json"
    resp, err, meta = safe_get(endpoint)
    if err or resp is None:
        return make_result(module, category, g, data=meta, error=err)
    if resp.status_code == 404:
        return make_result(module, category, g, found=False)
    if resp.status_code != 200:
        return make_result(module, category, g, data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, dict) or not payload.get("name"):
        return make_result(module, category, g, found=False)

    return make_result(
        module,
        category,
        g,
        found=True,
        url=payload.get("project_uri"),
        data={
            "name": payload.get("name"),
            "version": payload.get("version"),
            "downloads": payload.get("downloads"),
            "authors": payload.get("authors"),
            "source_code_uri": payload.get("source_code_uri"),
        },
    )


def check_packagist_composer_pkg(vendor_pkg: str) -> dict[str, Any]:
    """246. Fetch PHP Packagist Composer metadata (vendor/package)."""
    module, category = "packagist_composer_pkg", "Supply Chain"
    vp = (vendor_pkg or "").strip().lower()
    if "/" not in vp:
        return make_result(module, category, vp, found=False)

    endpoint = f"https://repo.packagist.org/p2/{vp}.json"
    resp, err, meta = safe_get(endpoint)
    if err or resp is None:
        return make_result(module, category, vp, data=meta, error=err)
    if resp.status_code == 404:
        return make_result(module, category, vp, found=False)
    if resp.status_code != 200:
        return make_result(module, category, vp, data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, dict):
        return make_result(module, category, vp, found=False)

    pkgs = (payload.get("packages") or {}).get(vp) or []
    if not pkgs:
        return make_result(module, category, vp, found=False)
    latest = pkgs[0] if isinstance(pkgs[0], dict) else {}
    return make_result(
        module,
        category,
        vp,
        found=True,
        url=f"https://packagist.org/packages/{vp}",
        data={"name": vp, "version": latest.get("version"), "description": latest.get("description"), "authors": latest.get("authors")},
    )


def check_nuget_package_search(query: str) -> dict[str, Any]:
    """247. Search NuGet registry for .NET packages."""
    module, category = "nuget_package_search", "Supply Chain"
    q = (query or "").strip()
    if not q:
        return make_result(module, category, q, error="Empty query")

    resp, err, meta = safe_get("https://azuresearch-usnc.nuget.org/query", params={"q": q, "take": 5})
    if err or resp is None:
        return make_result(module, category, q, data=meta, error=err)
    if resp.status_code != 200:
        return make_result(module, category, q, data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, dict):
        return make_result(module, category, q, error=j_err or "Unexpected response")

    items = [
        {"id": p.get("id"), "version": p.get("version"), "totalDownloads": p.get("totalDownloads"), "authors": p.get("authors")}
        for p in (payload.get("data") or [])[:5] if isinstance(p, dict)
    ]
    return make_result(
        module,
        category,
        q,
        found=bool(items),
        url=f"https://www.nuget.org/packages/{items[0]['id']}" if items else None,
        data={"totalHits": payload.get("totalHits", len(items)), "packages": items},
    )


def check_maven_central_search(query: str) -> dict[str, Any]:
    """248. Search Maven Central artifacts."""
    module, category = "maven_central_search", "Supply Chain"
    q = (query or "").strip()
    if not q:
        return make_result(module, category, q, error="Empty query")

    resp, err, meta = safe_get("https://search.maven.org/solrsearch/select", params={"q": q, "rows": 5, "wt": "json"})
    if err or resp is None:
        return make_result(module, category, q, data=meta, error=err)
    if resp.status_code != 200:
        return make_result(module, category, q, data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, dict):
        return make_result(module, category, q, error=j_err or "Unexpected response")

    docs = ((payload.get("response") or {}).get("docs")) or []
    artifacts = [{"id": d.get("id"), "g": d.get("g"), "a": d.get("a"), "latestVersion": d.get("latestVersion")} for d in docs[:5] if isinstance(d, dict)]
    return make_result(
        module,
        category,
        q,
        found=bool(artifacts),
        url=f"https://central.sonatype.com/search?q={quote(q, safe='')}" if artifacts else None,
        data={"numFound": (payload.get("response") or {}).get("numFound", len(artifacts)), "artifacts": artifacts},
    )


def check_go_proxy_module(module_path: str) -> dict[str, Any]:
    """249. Query Go module proxy for published versions."""
    module, category = "go_proxy_module", "Supply Chain"
    mp = (module_path or "").strip()
    if "/" not in mp:
        return make_result(module, category, mp, found=False)

    endpoint = f"https://proxy.golang.org/{mp}/@v/list"
    resp, err, meta = safe_get(endpoint)
    if err or resp is None:
        return make_result(module, category, mp, data=meta, error=err)
    if resp.status_code in (404, 410):
        return make_result(module, category, mp, found=False)
    if resp.status_code != 200:
        return make_result(module, category, mp, data=meta, error=f"HTTP {resp.status_code}")

    versions = [v.strip() for v in (resp.text or "").splitlines() if v.strip()]
    return make_result(
        module,
        category,
        mp,
        found=bool(versions),
        url=f"https://pkg.go.dev/{mp}" if versions else None,
        data={"version_count": len(versions), "versions": versions[:20]},
    )


def check_pub_dev_flutter_pkg(pkg: str) -> dict[str, Any]:
    """250. Fetch Dart/Flutter package metadata from pub.dev."""
    module, category = "pub_dev_flutter_pkg", "Supply Chain"
    p = (pkg or "").strip().lower()
    if not p:
        return make_result(module, category, p, error="Empty package")

    endpoint = f"https://pub.dev/api/packages/{quote(p, safe='')}"
    resp, err, meta = safe_get(endpoint)
    if err or resp is None:
        return make_result(module, category, p, data=meta, error=err)
    if resp.status_code == 404:
        return make_result(module, category, p, found=False)
    if resp.status_code != 200:
        return make_result(module, category, p, data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, dict) or not payload.get("name"):
        return make_result(module, category, p, found=False)

    latest = (payload.get("latest") or {}).get("pubspec") or {}
    return make_result(
        module,
        category,
        p,
        found=True,
        url=f"https://pub.dev/packages/{payload['name']}",
        data={"name": payload.get("name"), "version": latest.get("version"), "description": latest.get("description"), "homepage": latest.get("homepage")},
    )


def check_hex_pm_elixir_pkg(pkg: str) -> dict[str, Any]:
    """251. Fetch Elixir/Erlang package metadata from hex.pm."""
    module, category = "hex_pm_elixir_pkg", "Supply Chain"
    p = (pkg or "").strip().lower()
    if not p:
        return make_result(module, category, p, error="Empty package")

    endpoint = f"https://hex.pm/api/packages/{quote(p, safe='')}"
    resp, err, meta = safe_get(endpoint)
    if err or resp is None:
        return make_result(module, category, p, data=meta, error=err)
    if resp.status_code == 404:
        return make_result(module, category, p, found=False)
    if resp.status_code != 200:
        return make_result(module, category, p, data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, dict) or not payload.get("name"):
        return make_result(module, category, p, found=False)

    return make_result(
        module,
        category,
        p,
        found=True,
        url=payload.get("html_url") or f"https://hex.pm/packages/{payload['name']}",
        data={"name": payload.get("name"), "downloads": payload.get("downloads"), "meta": payload.get("meta") or {}},
    )


def check_conda_anaconda_user(username: str) -> dict[str, Any]:
    """252. Look up Anaconda Cloud user/channel profile."""
    module, category = "conda_anaconda_user", "Dev"
    uname = (username or "").strip().lstrip("@")
    if not uname:
        return make_result(module, category, uname, error="Empty username")

    endpoint = f"https://api.anaconda.org/users/{quote(uname, safe='')}"
    resp, err, meta = safe_get(endpoint)
    if err or resp is None:
        return make_result(module, category, uname, data=meta, error=err)
    if resp.status_code == 404:
        return make_result(module, category, uname, found=False)
    if resp.status_code != 200:
        return make_result(module, category, uname, data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, dict) or not payload.get("login"):
        return make_result(module, category, uname, found=False)

    return make_result(
        module,
        category,
        uname,
        found=True,
        url=f"https://anaconda.org/{quote(payload['login'], safe='')}",
        data={"login": payload.get("login"), "name": payload.get("name"), "company": payload.get("company"), "location": payload.get("location")},
    )


def check_dockerhub_repos_list(username: str) -> dict[str, Any]:
    """253. List public Docker Hub repositories for a namespace."""
    module, category = "dockerhub_repos_list", "Dev"
    uname = (username or "").strip().lstrip("@")
    if not uname:
        return make_result(module, category, uname, error="Empty username")

    endpoint = f"https://hub.docker.com/v2/repositories/{quote(uname, safe='')}/"
    resp, err, meta = safe_get(endpoint, params={"page_size": 15})
    if err or resp is None:
        return make_result(module, category, uname, data=meta, error=err)
    if resp.status_code == 404:
        return make_result(module, category, uname, found=False)
    if resp.status_code != 200:
        return make_result(module, category, uname, data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, dict):
        return make_result(module, category, uname, error=j_err or "Unexpected response")

    repos = [
        {"name": r.get("name"), "pull_count": r.get("pull_count"), "star_count": r.get("star_count"), "last_updated": r.get("last_updated")}
        for r in (payload.get("results") or [])[:15] if isinstance(r, dict)
    ]
    return make_result(
        module,
        category,
        uname,
        found=bool(repos),
        url=f"https://hub.docker.com/u/{quote(uname, safe='')}" if repos else None,
        data={"count": payload.get("count", len(repos)), "repositories": repos},
    )


def check_azure_blob_container(keyword: str) -> dict[str, Any]:
    """254. Probe Azure Blob Storage account/container listing endpoint."""
    module, category = "azure_blob_container", "Cloud Recon"
    slug = re.sub(r"[^a-z0-9]", "", (keyword or "").strip().lower())
    if len(slug) < 3:
        return make_result(module, category, slug, found=False)

    endpoint = f"https://{slug}.blob.core.windows.net/?comp=list"
    resp, err, meta = safe_head(endpoint)
    if err or resp is None:
        return make_result(module, category, slug, found=False, data=meta)

    exists = resp.status_code in (200, 400, 403)
    return make_result(
        module,
        category,
        slug,
        found=exists,
        url=endpoint if exists else None,
        data={"http_status": resp.status_code, "public": resp.status_code == 200},
    )


def check_firebase_rtdb_open(project_id: str) -> dict[str, Any]:
    """255. Check whether a Firebase Realtime Database instance is publicly readable."""
    module, category = "firebase_rtdb_open", "Cloud Recon"
    pid = _clean_slug(project_id)
    if len(pid) < 3:
        return make_result(module, category, pid, found=False)

    endpoint = f"https://{pid}-default-rtdb.firebaseio.com/.json?shallow=true"
    resp, err, meta = safe_get(endpoint)
    if err or resp is None:
        return make_result(module, category, pid, found=False, data=meta)
    if resp.status_code == 404:
        return make_result(module, category, pid, found=False)

    is_open = resp.status_code == 200
    is_protected = resp.status_code in (401, 403)
    found = is_open or is_protected
    keys: list[str] = []
    if is_open:
        payload, j_err = safe_json(resp)
        if not j_err and isinstance(payload, dict):
            keys = list(payload.keys())[:20]

    return make_result(
        module,
        category,
        pid,
        found=found,
        url=endpoint if found else None,
        data={"http_status": resp.status_code, "public_open": is_open, "top_keys": keys},
    )


# =============================================================================
# [Corporate, Offshore Leaks, Govt & Sanctions — 15 Modules]
# =============================================================================

def check_sec_edgar_fulltext(query: str) -> dict[str, Any]:
    """256. Search SEC EDGAR full-text filings index."""
    module, category = "sec_edgar_fulltext", "Corporate"
    q = (query or "").strip()
    if not q:
        return make_result(module, category, q, error="Empty query")

    endpoint = "https://efts.sec.gov/LATEST/search-index"
    resp, err, meta = safe_get(endpoint, params={"q": f'"{q}"'}, headers={"User-Agent": SEC_USER_AGENT})
    if err or resp is None:
        return make_result(module, category, q, data=meta, error=err)
    if resp.status_code != 200:
        return make_result(module, category, q, data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, dict):
        return make_result(module, category, q, error=j_err or "Unexpected response")

    hits_obj = payload.get("hits") or {}
    total = (hits_obj.get("total") or {}).get("value", 0) if isinstance(hits_obj, dict) else 0
    hits = [
        {
            "id": h.get("_id"),
            "form": (h.get("_source") or {}).get("form"),
            "file_date": (h.get("_source") or {}).get("file_date"),
            "display_names": (h.get("_source") or {}).get("display_names"),
        }
        for h in (hits_obj.get("hits") or [])[:5] if isinstance(h, dict)
    ]
    return make_result(
        module,
        category,
        q,
        found=bool(hits),
        url=f"https://www.sec.gov/edgar/search/#/q={quote(q, safe='')}" if hits else None,
        data={"total_hits": total, "filings": hits},
    )


def check_gleif_parent_children(lei: str) -> dict[str, Any]:
    """257. Query GLEIF LEI ultimate-parent ownership relationship."""
    module, category = "gleif_parent_children", "Corporate"
    lei_clean = (lei or "").strip().upper()
    if not re.fullmatch(r"[A-Z0-9]{20}", lei_clean):
        return make_result(module, category, lei_clean, found=False)

    endpoint = f"https://api.gleif.org/api/v1/lei-records/{lei_clean}/ultimate-parent"
    resp, err, meta = safe_get(endpoint)
    if err or resp is None:
        return make_result(module, category, lei_clean, data=meta, error=err)
    if resp.status_code == 404:
        return make_result(module, category, lei_clean, found=False)
    if resp.status_code != 200:
        return make_result(module, category, lei_clean, data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, dict) or not payload.get("data"):
        return make_result(module, category, lei_clean, found=False)

    d = payload["data"]
    attrs = (d.get("attributes") or {}) if isinstance(d, dict) else {}
    entity = attrs.get("entity") or {}
    return make_result(
        module,
        category,
        lei_clean,
        found=True,
        url=f"https://search.gleif.org/#/record/{d.get('id', lei_clean)}" if isinstance(d, dict) else None,
        data={
            "parent_lei": d.get("id") if isinstance(d, dict) else None,
            "legal_name": (entity.get("legalName") or {}).get("name"),
            "jurisdiction": entity.get("jurisdiction"),
            "status": entity.get("status"),
        },
    )


def check_usaspending_federal_contracts(company: str) -> dict[str, Any]:
    """258. Search USASpending.gov federal contract awards by recipient company."""
    module, category = "usaspending_federal_contracts", "Corporate"
    q = (company or "").strip()
    if not q:
        return make_result(module, category, q, error="Empty company name")

    endpoint = "https://api.usaspending.gov/api/v2/search/spending_by_award/"
    body = {
        "fields": ["Award ID", "Recipient Name", "Award Amount", "Awarding Agency", "Start Date"],
        "filters": {
            "recipient_search_text": [q],
            "award_type_codes": ["A", "B", "C", "D"],
        },
        "limit": 5,
        "page": 1,
    }
    resp, err, meta = safe_post(endpoint, json_body=body)
    if err or resp is None:
        return make_result(module, category, q, data=meta, error=err)
    if resp.status_code != 200:
        return make_result(module, category, q, data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, dict):
        return make_result(module, category, q, error=j_err or "Unexpected response")

    awards = (payload.get("results") or [])[:5]
    return make_result(
        module,
        category,
        q,
        found=bool(awards),
        url=f"https://www.usaspending.gov/search" if awards else None,
        data={"award_count": len(awards), "awards": awards},
    )


def check_opencorporates_officers(person_name: str) -> dict[str, Any]:
    """259. Search OpenCorporates corporate officers by person name."""
    module, category = "opencorporates_officers", "Corporate"
    q = (person_name or "").strip()
    if not q:
        return make_result(module, category, q, error="Empty person name")

    endpoint = "https://api.opencorporates.com/v0.4/officers/search"
    resp, err, meta = safe_get(endpoint, params={"q": q})
    if err or resp is None:
        return make_result(module, category, q, data=meta, error=err)
    if resp.status_code in (401, 403):
        return make_result(module, category, q, data={**meta, "rate_limited": True}, error=f"HTTP {resp.status_code}")
    if resp.status_code != 200:
        return make_result(module, category, q, data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, dict):
        return make_result(module, category, q, error=j_err or "Unexpected response")

    officers = []
    for item in (((payload.get("results") or {}).get("officers")) or [])[:5]:
        off = (item.get("officer") or {}) if isinstance(item, dict) else {}
        if off.get("name"):
            officers.append({
                "name": off.get("name"),
                "position": off.get("position"),
                "company": (off.get("company") or {}).get("name"),
                "jurisdiction": off.get("jurisdiction_code"),
                "url": off.get("opencorporates_url"),
            })
    return make_result(
        module,
        category,
        q,
        found=bool(officers),
        url=officers[0]["url"] if officers else None,
        data={"officer_count": len(officers), "officers": officers},
    )


def check_icij_offshore_leaks(query: str) -> dict[str, Any]:
    """260. Query ICIJ Offshore Leaks reconciliation API."""
    module, category = "icij_offshore_leaks", "Corporate"
    q = (query or "").strip()
    if not q:
        return make_result(module, category, q, error="Empty query")

    endpoint = "https://offshoreleaks.icij.org/api/v1/reconcile"
    resp, err, meta = safe_get(endpoint, params={"query": q})
    if err or resp is None:
        return make_result(module, category, q, data=meta, error=err)
    if resp.status_code != 200:
        return make_result(module, category, q, data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, dict):
        return make_result(module, category, q, error=j_err or "Unexpected response")

    results = (payload.get("result") or [])[:5]
    return make_result(
        module,
        category,
        q,
        found=bool(results),
        url=f"https://offshoreleaks.icij.org/search?q={quote(q, safe='')}" if results else None,
        data={"match_count": len(results), "results": results},
    )


def check_littlesis_power_map(query: str) -> dict[str, Any]:
    """261. Search LittleSis power/influence network database."""
    module, category = "littlesis_power_map", "Corporate"
    q = (query or "").strip()
    if not q:
        return make_result(module, category, q, error="Empty query")

    endpoint = "https://littlesis.org/api/entities/search"
    resp, err, meta = safe_get(endpoint, params={"q": q})
    if err or resp is None:
        return make_result(module, category, q, data=meta, error=err)
    if resp.status_code != 200:
        return make_result(module, category, q, data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, dict):
        return make_result(module, category, q, error=j_err or "Unexpected response")

    entities = [
        {
            "id": e.get("id"),
            "name": (e.get("attributes") or {}).get("name"),
            "blurb": (e.get("attributes") or {}).get("blurb"),
            "url": (e.get("links") or {}).get("self"),
        }
        for e in (payload.get("data") or [])[:5] if isinstance(e, dict)
    ]
    return make_result(
        module,
        category,
        q,
        found=bool(entities),
        url=entities[0].get("url") if entities else None,
        data={"entity_count": len(entities), "entities": entities},
    )


def check_fec_campaign_contributions(name: str) -> dict[str, Any]:
    """262. Search US FEC political campaign contributions (DEMO_KEY)."""
    module, category = "fec_campaign_contributions", "Legal & Gov"
    q = (name or "").strip()
    if not q:
        return make_result(module, category, q, error="Empty contributor name")

    endpoint = "https://api.open.fec.gov/v1/schedules/schedule_a/"
    resp, err, meta = safe_get(endpoint, params={"contributor_name": q, "api_key": "DEMO_KEY", "per_page": 5})
    if err or resp is None:
        return make_result(module, category, q, data=meta, error=err)
    if resp.status_code != 200:
        return make_result(module, category, q, data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, dict):
        return make_result(module, category, q, error=j_err or "Unexpected response")

    items = [
        {
            "contributor_name": r.get("contributor_name"),
            "contributor_employer": r.get("contributor_employer"),
            "contributor_state": r.get("contributor_state"),
            "contribution_receipt_amount": r.get("contribution_receipt_amount"),
            "committee_name": (r.get("committee") or {}).get("name"),
        }
        for r in (payload.get("results") or [])[:5] if isinstance(r, dict)
    ]
    return make_result(
        module,
        category,
        q,
        found=bool(items),
        url=f"https://www.fec.gov/data/receipts/individual-contributions/?contributor_name={quote(q, safe='')}" if items else None,
        data={"contribution_count": len(items), "contributions": items},
    )


def check_propublica_nonprofits(org_name: str) -> dict[str, Any]:
    """263. Search ProPublica Nonprofit Explorer IRS 990 database."""
    module, category = "propublica_nonprofits", "Corporate"
    q = (org_name or "").strip()
    if not q:
        return make_result(module, category, q, error="Empty organization name")

    endpoint = "https://projects.propublica.org/nonprofits/api/v2/search.json"
    resp, err, meta = safe_get(endpoint, params={"q": q})
    if err or resp is None:
        return make_result(module, category, q, data=meta, error=err)
    if resp.status_code != 200:
        return make_result(module, category, q, data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, dict):
        return make_result(module, category, q, error=j_err or "Unexpected response")

    orgs = [
        {"ein": o.get("ein"), "name": o.get("name"), "city": o.get("city"), "state": o.get("state"), "ntee_code": o.get("ntee_code")}
        for o in (payload.get("organizations") or [])[:5] if isinstance(o, dict)
    ]
    first_ein = orgs[0].get("ein") if orgs else None
    return make_result(
        module,
        category,
        q,
        found=bool(orgs),
        url=f"https://projects.propublica.org/nonprofits/organizations/{first_ein}" if first_ein else None,
        data={"total_results": payload.get("total_results", len(orgs)), "organizations": orgs},
    )


def check_uk_charity_commission(name: str) -> dict[str, Any]:
    """264. Search UK Charity Commission register by charity name."""
    module, category = "uk_charity_commission", "Corporate"
    q = (name or "").strip()
    if not q:
        return make_result(module, category, q, error="Empty charity name")

    endpoint = f"https://api.charitycommission.gov.uk/register/api/searchCharityName/{quote(q, safe='')}"
    resp, err, meta = safe_get(endpoint)
    if err or resp is None:
        return make_result(module, category, q, data=meta, error=err)
    if resp.status_code in (401, 403):
        return make_result(module, category, q, data={**meta, "rate_limited": True}, error=f"HTTP {resp.status_code}")
    if resp.status_code != 200:
        return make_result(module, category, q, data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, list):
        return make_result(module, category, q, found=False)

    charities = payload[:5]
    return make_result(
        module,
        category,
        q,
        found=bool(charities),
        url="https://register-of-charities.charitycommission.gov.uk/" if charities else None,
        data={"charity_count": len(charities), "charities": charities},
    )


def check_brreg_norway_company(name: str) -> dict[str, Any]:
    """265. Search Norway Brønnøysundregistrene corporate registry."""
    module, category = "brreg_norway_company", "Corporate"
    q = (name or "").strip()
    if not q:
        return make_result(module, category, q, error="Empty company name")

    endpoint = "https://data.brreg.no/enhetsregisteret/api/enheter"
    resp, err, meta = safe_get(endpoint, params={"navn": q, "size": 5})
    if err or resp is None:
        return make_result(module, category, q, data=meta, error=err)
    if resp.status_code != 200:
        return make_result(module, category, q, data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, dict):
        return make_result(module, category, q, error=j_err or "Unexpected response")

    enheter = ((payload.get("_embedded") or {}).get("enheter")) or []
    companies = [
        {"orgnr": c.get("organisasjonsnummer"), "navn": c.get("navn"), "hjemmeside": c.get("hjemmeside")}
        for c in enheter[:5] if isinstance(c, dict)
    ]
    return make_result(
        module,
        category,
        q,
        found=bool(companies),
        url=f"https://w2.brreg.no/enhet/sok/detalj.jsp?orgnr={companies[0]['orgnr']}" if companies else None,
        data={"company_count": len(companies), "companies": companies},
    )


def check_fda_drug_device_recalls(company: str) -> dict[str, Any]:
    """266. Query openFDA medical device recall reports by recalling firm."""
    module, category = "fda_drug_device_recalls", "Legal & Gov"
    q = (company or "").strip()
    if not q:
        return make_result(module, category, q, error="Empty company name")

    endpoint = "https://api.fda.gov/device/recall.json"
    resp, err, meta = safe_get(endpoint, params={"search": f'recalling_firm:"{q}"', "limit": 5})
    if err or resp is None:
        return make_result(module, category, q, data=meta, error=err)
    if resp.status_code == 404:
        return make_result(module, category, q, found=False)
    if resp.status_code != 200:
        return make_result(module, category, q, data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, dict):
        return make_result(module, category, q, error=j_err or "Unexpected response")

    recalls = [
        {"recalling_firm": r.get("recalling_firm"), "product_description": (r.get("product_description") or "")[:200], "event_date_initiated": r.get("event_date_initiated")}
        for r in (payload.get("results") or [])[:5] if isinstance(r, dict)
    ]
    return make_result(
        module,
        category,
        q,
        found=bool(recalls),
        url="https://www.accessdata.fda.gov/scripts/cdrh/cfdocs/cfRES/res.cfm" if recalls else None,
        data={"recall_count": len(recalls), "recalls": recalls},
    )


def check_clinicaltrials_gov(query: str) -> dict[str, Any]:
    """267. Search ClinicalTrials.gov v2 studies by sponsor, investigator, or term."""
    module, category = "clinicaltrials_gov", "Legal & Gov"
    q = (query or "").strip()
    if not q:
        return make_result(module, category, q, error="Empty query")

    endpoint = "https://clinicaltrials.gov/api/v2/studies"
    resp, err, meta = safe_get(endpoint, params={"query.term": q, "pageSize": 5})
    if err or resp is None:
        return make_result(module, category, q, data=meta, error=err)
    if resp.status_code != 200:
        return make_result(module, category, q, data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, dict):
        return make_result(module, category, q, error=j_err or "Unexpected response")

    studies = []
    for st in (payload.get("studies") or [])[:5]:
        idm = ((st.get("protocolSection") or {}).get("identificationModule")) or {}
        if idm.get("nctId"):
            studies.append({"nctId": idm.get("nctId"), "briefTitle": idm.get("briefTitle"), "org": (idm.get("organization") or {}).get("fullName")})
    return make_result(
        module,
        category,
        q,
        found=bool(studies),
        url=f"https://clinicaltrials.gov/study/{studies[0]['nctId']}" if studies else None,
        data={"study_count": len(studies), "studies": studies},
    )


def check_federal_register_mentions(query: str) -> dict[str, Any]:
    """268. Search US Federal Register official government notices."""
    module, category = "federal_register_mentions", "Legal & Gov"
    q = (query or "").strip()
    if not q:
        return make_result(module, category, q, error="Empty query")

    endpoint = "https://www.federalregister.gov/api/v1/documents.json"
    resp, err, meta = safe_get(endpoint, params={"conditions[term]": q, "per_page": 5})
    if err or resp is None:
        return make_result(module, category, q, data=meta, error=err)
    if resp.status_code != 200:
        return make_result(module, category, q, data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, dict):
        return make_result(module, category, q, error=j_err or "Unexpected response")

    docs = [
        {"title": d.get("title"), "type": d.get("type"), "publication_date": d.get("publication_date"), "html_url": d.get("html_url")}
        for d in (payload.get("results") or [])[:5] if isinstance(d, dict)
    ]
    return make_result(
        module,
        category,
        q,
        found=bool(docs),
        url=docs[0].get("html_url") if docs else None,
        data={"count": payload.get("count", len(docs)), "documents": docs},
    )


def check_ofac_sdn_list(name: str) -> dict[str, Any]:
    """269. Search US Treasury OFAC SDN sanctions CSV list (12h cache)."""
    module, category = "ofac_sdn_list", "Sanctions & Watchlists"
    q = (name or "").strip()
    if not q:
        return make_result(module, category, q, error="Empty query")

    url = "https://www.treasury.gov/ofac/downloads/sdn.csv"

    def _parse(txt: str) -> list[dict[str, str]]:
        rows: list[dict[str, str]] = []
        for row in csv.reader(io.StringIO(txt)):
            if len(row) >= 4 and row[1].strip():
                rows.append({"ent_num": row[0].strip(), "name": row[1].strip(), "sdn_type": row[2].strip(), "program": row[3].strip()})
        return rows

    entries, err, meta = _get_cached_resource(url, 12 * 3600.0, _parse, is_json=False)
    if err or entries is None:
        return make_result(module, category, q, data=meta, error=err)

    q_low = q.lower()
    hits = [e for e in entries if q_low in e["name"].lower()][:10]
    return make_result(
        module,
        category,
        q,
        found=bool(hits),
        url="https://sanctionssearch.ofac.treas.gov/" if hits else None,
        data={"match_count": len(hits), "matches": hits},
    )


def check_interpol_red_notices(name: str) -> dict[str, Any]:
    """270. Search Interpol public Red Notices API by name."""
    module, category = "interpol_red_notices", "Sanctions & Watchlists"
    q = (name or "").strip()
    if not q:
        return make_result(module, category, q, error="Empty name")

    endpoint = "https://ws-public.interpol.int/notices/v1/red"
    resp, err, meta = safe_get(endpoint, params={"name": q, "resultPerPage": 5})
    if err or resp is None:
        return make_result(module, category, q, data=meta, error=err)
    if resp.status_code != 200:
        return make_result(module, category, q, data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, dict):
        return make_result(module, category, q, error=j_err or "Unexpected response")

    notices = [
        {
            "entity_id": n.get("entity_id"),
            "name": f"{n.get('forename', '')} {n.get('name', '')}".strip(),
            "date_of_birth": n.get("date_of_birth"),
            "nationalities": n.get("nationalities") or [],
        }
        for n in (((payload.get("_embedded") or {}).get("notices")) or [])[:5] if isinstance(n, dict)
    ]
    return make_result(
        module,
        category,
        q,
        found=bool(notices),
        url="https://www.interpol.int/How-we-work/Notices/Red-Notices/View-Red-Notices" if notices else None,
        data={"total": payload.get("total", len(notices)), "notices": notices},
    )


# =============================================================================
# Orchestrator
# =============================================================================

_ROUTES_221_270: dict[str, tuple[Callable[[str], dict[str, Any]], ...]] = {
    "cve": (
        check_cisa_kev_catalog,
        check_epss_exploit_score,
        check_circl_cve_details,
        check_nvd_nist_cve,
        check_ghsa_advisories,
        check_ubuntu_cve_tracker,
        check_redhat_security_cve,
        check_exploitdb_gitlab_csv,
        check_nuclei_cves_json,
    ),
    "package": (
        check_osv_dev_vulns,
        check_debian_security_pkg,
        check_pypi_package_meta,
        check_pypistats_downloads,
        check_npm_package_meta,
        check_crates_package_meta,
        check_rubygems_gem_meta,
        check_packagist_composer_pkg,
        check_nuget_package_search,
        check_maven_central_search,
        check_go_proxy_module,
        check_pub_dev_flutter_pkg,
        check_hex_pm_elixir_pkg,
    ),
    "ip": (
        check_greynoise_community_ip,
        check_pulsedive_indicator,
        check_urlscan_ip_search,
        check_threatview_c2_feed,
        check_ipsum_threat_score,
        check_firehol_level1,
        check_dshield_isc_ip,
    ),
    "domain": (
        check_pulsedive_indicator,
    ),
    "port": (
        check_dshield_port_info,
    ),
    "hash": (
        check_hibp_pwned_password_prefix,
    ),
    "username": (
        check_conda_anaconda_user,
        check_dockerhub_repos_list,
    ),
    "lei": (
        check_gleif_parent_children,
    ),
    "company": (
        check_cisa_kev_catalog,
        check_azure_blob_container,
        check_firebase_rtdb_open,
        check_sec_edgar_fulltext,
        check_usaspending_federal_contracts,
        check_icij_offshore_leaks,
        check_littlesis_power_map,
        check_propublica_nonprofits,
        check_uk_charity_commission,
        check_brreg_norway_company,
        check_fda_drug_device_recalls,
        check_clinicaltrials_gov,
        check_federal_register_mentions,
        check_ofac_sdn_list,
    ),
    "person": (
        check_opencorporates_officers,
        check_icij_offshore_leaks,
        check_littlesis_power_map,
        check_fec_campaign_contributions,
        check_ofac_sdn_list,
        check_interpol_red_notices,
    ),
    "keyword": (
        check_cisa_kev_catalog,
        check_azure_blob_container,
        check_firebase_rtdb_open,
        check_sec_edgar_fulltext,
        check_icij_offshore_leaks,
        check_federal_register_mentions,
    ),
}


def run_batch_221_270(target_type: str, target_value: str) -> list[dict[str, Any]]:
    """Run all Batch 221-270 checks matching target_type via ThreadPoolExecutor(max_workers=6)."""
    t_type = (target_type or "").strip().lower()
    t_val = (target_value or "").strip()
    checks = _ROUTES_221_270.get(t_type)
    if not t_val or not checks:
        return []

    results: list[dict[str, Any]] = []
    with ThreadPoolExecutor(max_workers=6) as executor:
        future_map = {executor.submit(fn, t_val): fn.__name__ for fn in checks}
        for fut in as_completed(future_map):
            fn_name = future_map[fut]
            try:
                results.append(fut.result())
            except Exception as exc:
                results.append(make_result(fn_name, "Error", t_val, error=str(exc)))
    return results
