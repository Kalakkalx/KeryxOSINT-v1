"""Public domain reconnaissance: RDAP, crt.sh, DNS, and IP geolocation."""

from __future__ import annotations

import asyncio
import socket
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import quote

from recon_core.base import BaseCollector, BaseReport


@dataclass
class DomainReport(BaseReport):
    """Typed report produced by :class:`DomainReconModule`."""

    domain: str = ""
    rdap: dict[str, Any] = field(default_factory=dict)
    subdomains: list[str] = field(default_factory=list)
    dns_ips: list[str] = field(default_factory=list)
    geolocation: dict[str, Any] = field(default_factory=dict)


class DomainReconModule(BaseCollector):
    """Aggregates RDAP, Certificate Transparency, DNS, and IP geolocation."""

    name = "domain_recon"

    async def collect(
        self,
        target: str,
        *,
        sticky_key: str | None = None,
        **kwargs: Any,
    ) -> DomainReport:
        domain = str(target or "").strip().lower().rstrip(".")
        errors: list[str] = []

        # 1. Local DNS lookup (non-blocking threadpool)
        async def resolve_dns() -> list[str]:
            try:
                infos = await asyncio.to_thread(socket.getaddrinfo, domain, None)
                return sorted({item[4][0] for item in infos if item and item[4]})
            except OSError as exc:
                errors.append(f"DNS: {exc}")
                return []

        # 2. RDAP JSON + crt.sh Certificate Transparency concurrently
        rdap_task = self._http_get_json(
            f"https://rdap.org/domain/{quote(domain, safe='')}",
            sticky_key=sticky_key,
        )
        crt_task = self._http_get_json(
            f"https://crt.sh/?q=%.{quote(domain, safe='')}&output=json",
            sticky_key=sticky_key,
        )

        dns_ips, (rdap_res, rdap_json), (crt_res, crt_json) = await asyncio.gather(
            resolve_dns(), rdap_task, crt_task
        )

        rdap_summary: dict[str, Any] = {}
        if rdap_res.ok and isinstance(rdap_json, dict):
            rdap_summary = {
                "handle": rdap_json.get("handle"),
                "ldh_name": rdap_json.get("ldhName"),
                "status": rdap_json.get("status", []),
                "events": rdap_json.get("events", [])[:5],
            }
        elif rdap_res.error:
            errors.append(f"RDAP: {rdap_res.error}")

        subdomains: list[str] = []
        if crt_res.ok and isinstance(crt_json, list):
            seen: set[str] = set()
            for entry in crt_json:
                if not isinstance(entry, dict):
                    continue
                for line in str(entry.get("name_value", "")).splitlines():
                    clean = line.strip().lower().lstrip("*.")
                    if clean and clean.endswith(domain) and clean not in seen:
                        seen.add(clean)
                        subdomains.append(clean)
                if len(subdomains) >= 50:
                    break
        elif crt_res.error:
            errors.append(f"crt.sh: {crt_res.error}")

        # 3. IP Geolocation on primary resolved IP
        geo_summary: dict[str, Any] = {}
        if dns_ips:
            primary_ip = dns_ips[0]
            geo_res, geo_json = await self._http_get_json(
                f"https://ipwho.is/{quote(primary_ip, safe='')}",
                sticky_key=sticky_key,
            )
            if geo_res.ok and isinstance(geo_json, dict) and geo_json.get("success", True):
                geo_summary = {
                    "ip": primary_ip,
                    "country": geo_json.get("country"),
                    "region": geo_json.get("region"),
                    "city": geo_json.get("city"),
                    "asn": (geo_json.get("connection") or {}).get("asn")
                    if isinstance(geo_json.get("connection"), dict)
                    else None,
                    "org": (geo_json.get("connection") or {}).get("org")
                    if isinstance(geo_json.get("connection"), dict)
                    else None,
                }
            elif geo_res.error:
                errors.append(f"GeoIP: {geo_res.error}")

        return DomainReport(
            collector=self.name,
            target=domain,
            ok=bool(rdap_summary or subdomains or dns_ips),
            error="; ".join(errors) if errors else None,
            domain=domain,
            rdap=rdap_summary,
            subdomains=subdomains,
            dns_ips=dns_ips,
            geolocation=geo_summary,
        )
