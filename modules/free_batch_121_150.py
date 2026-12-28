"""30 zero-API-key OSINT modules (121-150): Extended Crypto, Corporate/Gov, Academic, Geo & Hygiene."""

from __future__ import annotations

import hashlib
import html
import re
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any, Callable
from urllib.parse import quote

from modules.free_batch_01 import (
    make_result,
    resolve_dns_records,
    safe_get,
    safe_json,
    safe_post,
)


_CACHE_TTL_SECONDS = 3600.0
_hibp_lock = threading.Lock()
_hibp_cache: dict[str, Any] = {"ts": 0.0, "breaches": []}
_nominatim_rev_lock = threading.Lock()
_nominatim_rev_ts = 0.0


def _parse_lat_lon(lat_lon: str) -> tuple[float, float] | None:
    raw = (lat_lon or "").strip()
    parts = [p.strip() for p in raw.split(",")]
    if len(parts) != 2:
        return None
    try:
        lat = float(parts[0])
        lon = float(parts[1])
    except ValueError:
        return None
    if not (-90.0 <= lat <= 90.0 and -180.0 <= lon <= 180.0):
        return None
    return lat, lon


def _check_evm_rpc_balance(
    module: str,
    address: str,
    rpc_url: str,
    chain_name: str,
    symbol: str,
    explorer_base: str,
) -> dict[str, Any]:
    category = "Crypto & Web3"
    addr = (address or "").strip()
    if not re.fullmatch(r"0x[a-fA-F0-9]{40}", addr):
        return make_result(module, category, addr, found=False)

    resp, err, meta = safe_post(
        rpc_url,
        json_body={"jsonrpc": "2.0", "id": 1, "method": "eth_getBalance", "params": [addr, "latest"]},
    )
    if err or resp is None:
        return make_result(module, category, addr, data=meta, error=err)
    if resp.status_code != 200:
        return make_result(module, category, addr, data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, dict):
        return make_result(module, category, addr, error=j_err or "Unexpected RPC response format")
    if payload.get("error"):
        return make_result(module, category, addr, error=str(payload["error"]))

    bal_hex = payload.get("result")
    if not isinstance(bal_hex, str):
        return make_result(module, category, addr, error="Missing eth_getBalance result")

    wei = int(bal_hex, 16)
    found = wei > 0
    return make_result(
        module,
        category,
        addr,
        found=found,
        url=f"{explorer_base}/{addr}" if found else None,
        data={
            "chain": chain_name,
            "symbol": symbol,
            "address": addr,
            "balance_wei": str(wei),
            f"balance_{symbol.lower()}": round(wei / 1e18, 8),
        },
    )


def _check_blockcypher_balance(
    module: str,
    address: str,
    coin_slug: str,
    symbol: str,
    pattern: str,
    explorer_base: str,
) -> dict[str, Any]:
    category = "Crypto & Web3"
    addr = (address or "").strip()
    if not re.fullmatch(pattern, addr):
        return make_result(module, category, addr, found=False)

    endpoint = f"https://api.blockcypher.com/v1/{coin_slug}/main/addrs/{quote(addr, safe='')}/balance"
    resp, err, meta = safe_get(endpoint)
    if err or resp is None:
        return make_result(module, category, addr, data=meta, error=err)
    if resp.status_code in (400, 404):
        return make_result(module, category, addr, found=False)
    if resp.status_code != 200:
        return make_result(module, category, addr, data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, dict):
        return make_result(module, category, addr, error=j_err or "Unexpected response format")

    total_received = int(payload.get("total_received") or 0)
    balance = int(payload.get("final_balance") or 0)
    n_tx = int(payload.get("n_tx") or 0)
    found = total_received > 0 or balance > 0 or n_tx > 0

    return make_result(
        module,
        category,
        addr,
        found=found,
        url=f"{explorer_base}/{quote(addr, safe='')}" if found else None,
        data={
            "address": payload.get("address") or addr,
            "balance_satoshis": balance,
            f"balance_{symbol.lower()}": round(balance / 1e8, 8),
            "total_received": total_received,
            "n_tx": n_tx,
        },
    )


# =============================================================================
# [Modules 121-150]
# =============================================================================

def check_blockstream_btc(address: str) -> dict[str, Any]:
    """121. Query Blockstream Esplora API for Bitcoin address stats."""
    module, category = "blockstream_btc", "Crypto & Web3"
    addr = (address or "").strip()
    if not re.fullmatch(r"(?:bc1|[13])[a-zA-HJ-NP-Z0-9]{25,62}", addr):
        return make_result(module, category, addr, found=False)

    endpoint = f"https://blockstream.info/api/address/{quote(addr, safe='')}"
    resp, err, meta = safe_get(endpoint)
    if err or resp is None:
        return make_result(module, category, addr, data=meta, error=err)
    if resp.status_code in (400, 404):
        return make_result(module, category, addr, found=False)
    if resp.status_code != 200:
        return make_result(module, category, addr, data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, dict):
        return make_result(module, category, addr, error=j_err or "Unexpected response format")

    chain = payload.get("chain_stats") or {}
    funded = int(chain.get("funded_txo_sum") or 0)
    spent = int(chain.get("spent_txo_sum") or 0)
    tx_count = int(chain.get("tx_count") or 0)
    balance = funded - spent
    found = funded > 0 or tx_count > 0

    return make_result(
        module,
        category,
        addr,
        found=found,
        url=f"https://blockstream.info/address/{quote(addr, safe='')}" if found else None,
        data={
            "address": payload.get("address") or addr,
            "funded_satoshis": funded,
            "spent_satoshis": spent,
            "balance_satoshis": balance,
            "balance_btc": round(balance / 1e8, 8),
            "tx_count": tx_count,
        },
    )


def check_blockcypher_ltc(address: str) -> dict[str, Any]:
    """122. Query BlockCypher Litecoin address balance."""
    return _check_blockcypher_balance(
        "blockcypher_ltc",
        address,
        "ltc",
        "LTC",
        r"(?:ltc1|[LM3])[a-zA-HJ-NP-Z0-9]{25,62}",
        "https://live.blockcypher.com/ltc/address",
    )


def check_blockcypher_doge(address: str) -> dict[str, Any]:
    """123. Query BlockCypher Dogecoin address balance."""
    return _check_blockcypher_balance(
        "blockcypher_doge",
        address,
        "doge",
        "DOGE",
        r"[DA9][a-km-zA-HJ-NP-Z1-9]{25,34}",
        "https://live.blockcypher.com/doge/address",
    )


def check_polygon_rpc_balance(address: str) -> dict[str, Any]:
    """124. Query Polygon PoS JSON-RPC for MATIC/POL balance."""
    return _check_evm_rpc_balance(
        "polygon_rpc_balance", address, "https://polygon-rpc.com", "Polygon", "POL", "https://polygonscan.com/address"
    )


def check_bsc_rpc_balance(address: str) -> dict[str, Any]:
    """125. Query BNB Smart Chain JSON-RPC for BNB balance."""
    return _check_evm_rpc_balance(
        "bsc_rpc_balance", address, "https://bsc-dataseed.binance.org", "BSC", "BNB", "https://bscscan.com/address"
    )


def check_arbitrum_rpc_balance(address: str) -> dict[str, Any]:
    """126. Query Arbitrum One JSON-RPC for ETH balance."""
    return _check_evm_rpc_balance(
        "arbitrum_rpc_balance", address, "https://arb1.arbitrum.io/rpc", "Arbitrum", "ETH", "https://arbiscan.io/address"
    )


def check_base_rpc_balance(address: str) -> dict[str, Any]:
    """127. Query Base mainnet JSON-RPC for ETH balance."""
    return _check_evm_rpc_balance(
        "base_rpc_balance", address, "https://mainnet.base.org", "Base", "ETH", "https://basescan.org/address"
    )


def check_optimism_rpc_balance(address: str) -> dict[str, Any]:
    """128. Query Optimism mainnet JSON-RPC for ETH balance."""
    return _check_evm_rpc_balance(
        "optimism_rpc_balance", address, "https://mainnet.optimism.io", "Optimism", "ETH", "https://optimistic.etherscan.io/address"
    )


def check_avalanche_rpc_balance(address: str) -> dict[str, Any]:
    """129. Query Avalanche C-Chain JSON-RPC for AVAX balance."""
    return _check_evm_rpc_balance(
        "avalanche_rpc_balance", address, "https://api.avax.network/ext/bc/C/rpc", "Avalanche C-Chain", "AVAX", "https://snowtrace.io/address"
    )


def check_tron_trongrid_account(address: str) -> dict[str, Any]:
    """130. Query TronGrid API for TRON account balance."""
    module, category = "tron_trongrid_account", "Crypto & Web3"
    addr = (address or "").strip()
    if not re.fullmatch(r"T[1-9A-HJ-NP-Za-km-z]{33}", addr):
        return make_result(module, category, addr, found=False)

    endpoint = f"https://api.trongrid.io/v1/accounts/{quote(addr, safe='')}"
    resp, err, meta = safe_get(endpoint)
    if err or resp is None:
        return make_result(module, category, addr, data=meta, error=err)
    if resp.status_code in (400, 404):
        return make_result(module, category, addr, found=False)
    if resp.status_code != 200:
        return make_result(module, category, addr, data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, dict):
        return make_result(module, category, addr, error=j_err or "Unexpected response format")

    items = payload.get("data") or []
    if not items or not isinstance(items[0], dict):
        return make_result(module, category, addr, found=False)

    acct = items[0]
    sun = int(acct.get("balance") or 0)
    return make_result(
        module,
        category,
        addr,
        found=True,
        url=f"https://tronscan.org/#/address/{addr}",
        data={
            "address": addr,
            "balance_sun": sun,
            "balance_trx": round(sun / 1e6, 6),
            "create_time": acct.get("create_time"),
        },
    )


def check_stellar_horizon_account(address: str) -> dict[str, Any]:
    """131. Query Stellar Horizon API for XLM account balances."""
    module, category = "stellar_horizon_account", "Crypto & Web3"
    addr = (address or "").strip()
    if not re.fullmatch(r"G[A-Z2-7]{55}", addr):
        return make_result(module, category, addr, found=False)

    endpoint = f"https://horizon.stellar.org/accounts/{quote(addr, safe='')}"
    resp, err, meta = safe_get(endpoint)
    if err or resp is None:
        return make_result(module, category, addr, data=meta, error=err)
    if resp.status_code == 404:
        return make_result(module, category, addr, found=False)
    if resp.status_code != 200:
        return make_result(module, category, addr, data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, dict) or not payload.get("id"):
        return make_result(module, category, addr, found=False)

    return make_result(
        module,
        category,
        addr,
        found=True,
        url=f"https://stellar.expert/explorer/public/account/{addr}",
        data={
            "id": payload.get("id"),
            "sequence": payload.get("sequence"),
            "home_domain": payload.get("home_domain"),
            "balances": payload.get("balances") or [],
        },
    )


def check_algorand_indexer_account(address: str) -> dict[str, Any]:
    """132. Query AlgoNode Algorand Indexer for ALGO account info."""
    module, category = "algorand_indexer_account", "Crypto & Web3"
    addr = (address or "").strip()
    if not re.fullmatch(r"[A-Z2-7]{58}", addr):
        return make_result(module, category, addr, found=False)

    endpoint = f"https://mainnet-idx.algonode.cloud/v2/accounts/{quote(addr, safe='')}"
    resp, err, meta = safe_get(endpoint)
    if err or resp is None:
        return make_result(module, category, addr, data=meta, error=err)
    if resp.status_code == 404:
        return make_result(module, category, addr, found=False)
    if resp.status_code != 200:
        return make_result(module, category, addr, data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, dict):
        return make_result(module, category, addr, error=j_err or "Unexpected response format")

    acct = payload.get("account") or {}
    if not isinstance(acct, dict) or not acct.get("address"):
        return make_result(module, category, addr, found=False)

    micro = int(acct.get("amount") or 0)
    return make_result(
        module,
        category,
        addr,
        found=True,
        url=f"https://allo.info/account/{addr}",
        data={
            "address": acct.get("address"),
            "amount_microalgos": micro,
            "balance_algo": round(micro / 1e6, 6),
            "status": acct.get("status"),
            "assets_count": len(acct.get("assets") or []),
        },
    )


def check_cardano_koios_address(address: str) -> dict[str, Any]:
    """133. Query Cardano Koios API for ADA address balance."""
    module, category = "cardano_koios_address", "Crypto & Web3"
    addr = (address or "").strip()
    if not re.fullmatch(r"(?:addr1|DdzFF)[a-zA-Z0-9]{20,}", addr):
        return make_result(module, category, addr, found=False)

    endpoint = "https://api.koios.rest/api/v1/address_info"
    resp, err, meta = safe_post(endpoint, json_body={"_addresses": [addr]})
    if err or resp is None:
        return make_result(module, category, addr, data=meta, error=err)
    if resp.status_code != 200:
        return make_result(module, category, addr, data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, list) or not payload or not isinstance(payload[0], dict):
        return make_result(module, category, addr, found=False)

    info = payload[0]
    lovelace = int(info.get("balance") or 0)
    found = lovelace > 0 or bool(info.get("utxo_set"))
    return make_result(
        module,
        category,
        addr,
        found=found,
        url=f"https://cardanoscan.io/address/{addr}" if found else None,
        data={
            "address": info.get("address") or addr,
            "balance_lovelace": lovelace,
            "balance_ada": round(lovelace / 1e6, 6),
            "utxo_count": len(info.get("utxo_set") or []),
        },
    )


def check_cosmos_lcd_account(address: str) -> dict[str, Any]:
    """134. Query Cosmos Hub LCD REST API for ATOM balances."""
    module, category = "cosmos_lcd_account", "Crypto & Web3"
    addr = (address or "").strip()
    if not re.fullmatch(r"cosmos1[a-z0-9]{38}", addr):
        return make_result(module, category, addr, found=False)

    endpoint = f"https://cosmos-rest.publicnode.com/cosmos/bank/v1beta1/balances/{quote(addr, safe='')}"
    resp, err, meta = safe_get(endpoint)
    if err or resp is None:
        return make_result(module, category, addr, data=meta, error=err)
    if resp.status_code in (400, 404):
        return make_result(module, category, addr, found=False)
    if resp.status_code != 200:
        return make_result(module, category, addr, data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, dict):
        return make_result(module, category, addr, error=j_err or "Unexpected response format")

    balances = payload.get("balances") or []
    if not balances:
        return make_result(module, category, addr, found=False)

    return make_result(
        module,
        category,
        addr,
        found=True,
        url=f"https://www.mintscan.io/cosmos/address/{addr}",
        data={"address": addr, "balances": balances},
    )


def check_hibp_all_breaches_search(keyword: str) -> dict[str, Any]:
    """135. Search HIBP public breaches catalog (1-hour cache) by domain or title."""
    module, category = "hibp_all_breaches_search", "Breaches"
    kw = (keyword or "").strip()
    if not kw:
        return make_result(module, category, kw, error="Empty keyword")

    now = time.monotonic()
    with _hibp_lock:
        if now - _hibp_cache["ts"] > _CACHE_TTL_SECONDS or not _hibp_cache["breaches"]:
            endpoint = "https://haveibeenpwned.com/api/v3/breaches"
            resp, err, meta = safe_get(endpoint)
            if err or resp is None:
                return make_result(module, category, kw, data=meta, error=err)
            if resp.status_code != 200:
                return make_result(module, category, kw, data=meta, error=f"HTTP {resp.status_code}")
            payload, j_err = safe_json(resp)
            if j_err or not isinstance(payload, list):
                return make_result(module, category, kw, error=j_err or "Unexpected response format")
            _hibp_cache["breaches"] = [b for b in payload if isinstance(b, dict)]
            _hibp_cache["ts"] = now
        breaches = _hibp_cache["breaches"]

    kw_low = kw.lower()
    matches = [
        {
            "name": b.get("Name"),
            "title": b.get("Title"),
            "domain": b.get("Domain"),
            "breach_date": b.get("BreachDate"),
            "pwn_count": b.get("PwnCount"),
            "data_classes": b.get("DataClasses") or [],
        }
        for b in breaches
        if kw_low in str(b.get("Domain") or "").lower()
        or kw_low in str(b.get("Title") or "").lower()
        or kw_low in str(b.get("Name") or "").lower()
    ][:15]

    return make_result(
        module,
        category,
        kw,
        found=bool(matches),
        url="https://haveibeenpwned.com/PwnedWebsites" if matches else None,
        data={"match_count": len(matches), "breaches": matches},
    )


def check_email_gravatar_avatar_hash(email: str) -> dict[str, Any]:
    """136. Fetch Gravatar avatar image bytes via MD5 and compute SHA-256 fingerprint."""
    module, category = "email_gravatar_avatar_hash", "Identity"
    email_clean = (email or "").strip().lower()
    if not email_clean or "@" not in email_clean:
        return make_result(module, category, email_clean, error="Invalid email")

    md5_hex = hashlib.md5(email_clean.encode("utf-8")).hexdigest()
    avatar_url = f"https://www.gravatar.com/avatar/{md5_hex}?d=404"
    resp, err, meta = safe_get(avatar_url)
    if err or resp is None:
        return make_result(module, category, email_clean, data={**meta, "md5": md5_hex}, error=err)
    if resp.status_code == 404:
        return make_result(module, category, email_clean, found=False, data={"md5": md5_hex})
    if resp.status_code != 200 or not resp.content:
        return make_result(module, category, email_clean, data=meta, error=f"HTTP {resp.status_code}")

    sha256_hex = hashlib.sha256(resp.content).hexdigest()
    return make_result(
        module,
        category,
        email_clean,
        found=True,
        url=avatar_url,
        data={
            "md5": md5_hex,
            "avatar_url": avatar_url,
            "avatar_sha256": sha256_hex,
            "byte_size": len(resp.content),
        },
    )


def check_email_provider_fingerprint(email: str) -> dict[str, Any]:
    """137. Resolve email domain MX records and classify the mail hosting provider."""
    module, category = "email_provider_fingerprint", "Email Infrastructure"
    email_clean = (email or "").strip().lower()
    if "@" not in email_clean:
        return make_result(module, category, email_clean, error="Invalid email")
    domain = email_clean.split("@", 1)[1].strip()
    if not domain or "." not in domain:
        return make_result(module, category, email_clean, error="Invalid email domain")

    raw, err = resolve_dns_records(domain, "MX")
    mx_hosts = [str(r.exchange).rstrip(".").lower() for r in raw]
    if not mx_hosts:
        return make_result(
            module,
            category,
            email_clean,
            found=False,
            data={"domain": domain, "mx_hosts": [], "provider": None},
            error=err,
        )

    joined = " ".join(mx_hosts)
    provider = "Self-Hosted / Custom MX"
    signatures = (
        ("Google Workspace", ("aspmx.l.google.com", "googlemail.com", "smtp.google.com")),
        ("Microsoft 365", ("mail.protection.outlook.com", "olc.protection.outlook.com")),
        ("ProtonMail", ("protonmail.ch", "proton.ch")),
        ("Zoho Mail", ("zoho.com", "zoho.eu", "zoho.in")),
        ("Fastmail", ("messagingengine.com",)),
        ("Yandex Mail", ("mx.yandex.net", "mx.yandex.ru")),
        ("iCloud Mail", ("mail.icloud.com",)),
        ("Yahoo Mail", ("yahoodns.net",)),
        ("Mimecast", ("mimecast.com",)),
        ("Proofpoint", ("pphosted.com",)),
    )
    for label, patterns in signatures:
        if any(pat in joined for pat in patterns):
            provider = label
            break

    return make_result(
        module,
        category,
        email_clean,
        found=True,
        url=f"https://{domain}",
        data={"domain": domain, "provider": provider, "mx_hosts": mx_hosts},
    )


def check_semantic_scholar_author(name: str) -> dict[str, Any]:
    """138. Search Semantic Scholar author profiles."""
    module, category = "semantic_scholar_author", "Academic"
    q = (name or "").strip()
    if not q:
        return make_result(module, category, q, error="Empty author name")

    endpoint = "https://api.semanticscholar.org/graph/v1/author/search"
    resp, err, meta = safe_get(
        endpoint,
        params={"query": q, "fields": "name,affiliations,paperCount,citationCount,hIndex", "limit": 5},
    )
    if err or resp is None:
        return make_result(module, category, q, data=meta, error=err)
    if resp.status_code != 200:
        return make_result(module, category, q, data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, dict):
        return make_result(module, category, q, error=j_err or "Unexpected response format")

    authors = [
        {
            "authorId": a.get("authorId"),
            "name": a.get("name"),
            "affiliations": a.get("affiliations") or [],
            "paperCount": a.get("paperCount"),
            "citationCount": a.get("citationCount"),
            "hIndex": a.get("hIndex"),
        }
        for a in (payload.get("data") or [])[:5] if isinstance(a, dict)
    ]
    first_id = authors[0].get("authorId") if authors else None
    return make_result(
        module,
        category,
        q,
        found=bool(authors),
        url=f"https://www.semanticscholar.org/author/{first_id}" if first_id else None,
        data={"total": payload.get("total", len(authors)), "authors": authors},
    )


def check_crossref_works_author(name: str) -> dict[str, Any]:
    """139. Search Crossref scholarly publications by author name."""
    module, category = "crossref_works_author", "Academic"
    q = (name or "").strip()
    if not q:
        return make_result(module, category, q, error="Empty author name")

    endpoint = "https://api.crossref.org/works"
    resp, err, meta = safe_get(endpoint, params={"query.author": q, "rows": 5})
    if err or resp is None:
        return make_result(module, category, q, data=meta, error=err)
    if resp.status_code != 200:
        return make_result(module, category, q, data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, dict):
        return make_result(module, category, q, error=j_err or "Unexpected response format")

    msg = payload.get("message") or {}
    works = [
        {
            "doi": w.get("DOI"),
            "title": (w.get("title") or [""])[0],
            "publisher": w.get("publisher"),
            "type": w.get("type"),
            "url": w.get("URL"),
        }
        for w in (msg.get("items") or [])[:5] if isinstance(w, dict)
    ]
    return make_result(
        module,
        category,
        q,
        found=bool(works),
        url=works[0]["url"] if works else None,
        data={"total_results": msg.get("total-results", len(works)), "works": works},
    )


def check_dblp_author(name: str) -> dict[str, Any]:
    """140. Search DBLP computer science bibliography for authors."""
    module, category = "dblp_author", "Academic"
    q = (name or "").strip()
    if not q:
        return make_result(module, category, q, error="Empty author name")

    endpoint = "https://dblp.org/search/author/api"
    resp, err, meta = safe_get(endpoint, params={"q": q, "format": "json", "h": 5})
    if err or resp is None:
        return make_result(module, category, q, data=meta, error=err)
    if resp.status_code != 200:
        return make_result(module, category, q, data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, dict):
        return make_result(module, category, q, error=j_err or "Unexpected response format")

    hits = ((payload.get("result") or {}).get("hits") or {}).get("hit") or []
    authors = [
        {
            "author": (h.get("info") or {}).get("author"),
            "url": (h.get("info") or {}).get("url"),
        }
        for h in hits[:5] if isinstance(h, dict)
    ]
    return make_result(
        module,
        category,
        q,
        found=bool(authors),
        url=authors[0]["url"] if authors else None,
        data={"author_count": len(authors), "authors": authors},
    )


def check_europepmc_author(name: str) -> dict[str, Any]:
    """141. Search Europe PMC life sciences literature by author."""
    module, category = "europepmc_author", "Academic"
    q = (name or "").strip()
    if not q:
        return make_result(module, category, q, error="Empty author name")

    endpoint = "https://www.ebi.ac.uk/europepmc/webservices/rest/search"
    resp, err, meta = safe_get(
        endpoint,
        params={"query": f'AUTH:"{q}"', "format": "json", "pageSize": 5},
    )
    if err or resp is None:
        return make_result(module, category, q, data=meta, error=err)
    if resp.status_code != 200:
        return make_result(module, category, q, data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, dict):
        return make_result(module, category, q, error=j_err or "Unexpected response format")

    results = ((payload.get("resultList") or {}).get("result")) or []
    articles = [
        {
            "id": r.get("id"),
            "pmid": r.get("pmid"),
            "title": r.get("title"),
            "pubYear": r.get("pubYear"),
            "journalTitle": r.get("journalTitle"),
        }
        for r in results[:5] if isinstance(r, dict)
    ]
    first_id = articles[0].get("pmid") or articles[0].get("id") if articles else None
    return make_result(
        module,
        category,
        q,
        found=bool(articles),
        url=f"https://europepmc.org/article/MED/{first_id}" if first_id else None,
        data={"hit_count": payload.get("hitCount", len(articles)), "articles": articles},
    )


def check_wikipedia_search(query: str) -> dict[str, Any]:
    """142. Search English Wikipedia articles matching query."""
    module, category = "wikipedia_search", "Knowledge Graph"
    q = (query or "").strip()
    if not q:
        return make_result(module, category, q, error="Empty query")

    endpoint = "https://en.wikipedia.org/w/api.php"
    resp, err, meta = safe_get(
        endpoint,
        params={"action": "query", "list": "search", "srsearch": q, "format": "json", "srlimit": 5},
    )
    if err or resp is None:
        return make_result(module, category, q, data=meta, error=err)
    if resp.status_code != 200:
        return make_result(module, category, q, data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, dict):
        return make_result(module, category, q, error=j_err or "Unexpected response format")

    items = [
        {
            "title": s.get("title"),
            "pageid": s.get("pageid"),
            "snippet": re.sub(r"<[^>]+>", "", s.get("snippet") or ""),
            "url": f"https://en.wikipedia.org/wiki/{quote(str(s.get('title') or '').replace(' ', '_'), safe='_')}",
        }
        for s in (((payload.get("query") or {}).get("search")) or [])[:5] if isinstance(s, dict)
    ]
    return make_result(
        module,
        category,
        q,
        found=bool(items),
        url=items[0]["url"] if items else None,
        data={"result_count": len(items), "results": items},
    )


def check_wikimedia_commons_files(query: str) -> dict[str, Any]:
    """143. Search Wikimedia Commons media files (namespace 6) matching query."""
    module, category = "wikimedia_commons_files", "Media"
    q = (query or "").strip()
    if not q:
        return make_result(module, category, q, error="Empty query")

    endpoint = "https://commons.wikimedia.org/w/api.php"
    resp, err, meta = safe_get(
        endpoint,
        params={"action": "query", "list": "search", "srsearch": q, "srnamespace": 6, "format": "json", "srlimit": 5},
    )
    if err or resp is None:
        return make_result(module, category, q, data=meta, error=err)
    if resp.status_code != 200:
        return make_result(module, category, q, data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, dict):
        return make_result(module, category, q, error=j_err or "Unexpected response format")

    files = [
        {
            "title": s.get("title"),
            "pageid": s.get("pageid"),
            "url": f"https://commons.wikimedia.org/wiki/{quote(str(s.get('title') or '').replace(' ', '_'), safe=':_')}",
        }
        for s in (((payload.get("query") or {}).get("search")) or [])[:5] if isinstance(s, dict)
    ]
    return make_result(
        module,
        category,
        q,
        found=bool(files),
        url=files[0]["url"] if files else None,
        data={"file_count": len(files), "files": files},
    )


def check_osm_reverse_geocode(lat_lon: str) -> dict[str, Any]:
    """144. Reverse-geocode 'lat,lon' via OpenStreetMap Nominatim (1 req/sec guarded)."""
    module, category = "osm_reverse_geocode", "Geolocation"
    coords = _parse_lat_lon(lat_lon)
    if coords is None:
        return make_result(module, category, (lat_lon or "").strip(), found=False)

    lat, lon = coords
    ident = f"{lat},{lon}"
    global _nominatim_rev_ts
    with _nominatim_rev_lock:
        elapsed = time.monotonic() - _nominatim_rev_ts
        if elapsed < 1.0:
            time.sleep(1.0 - elapsed)
        resp, err, meta = safe_get(
            "https://nominatim.openstreetmap.org/reverse",
            params={"lat": lat, "lon": lon, "format": "json"},
        )
        _nominatim_rev_ts = time.monotonic()

    if err or resp is None:
        return make_result(module, category, ident, data=meta, error=err)
    if resp.status_code != 200:
        return make_result(module, category, ident, data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, dict) or payload.get("error"):
        return make_result(module, category, ident, found=False)

    return make_result(
        module,
        category,
        ident,
        found=bool(payload.get("display_name")),
        url=f"https://www.openstreetmap.org/?mlat={lat}&mlon={lon}#map=16/{lat}/{lon}",
        data={
            "display_name": payload.get("display_name"),
            "address": payload.get("address") or {},
            "lat": payload.get("lat"),
            "lon": payload.get("lon"),
        },
    )


def check_osm_overpass_nearby(lat_lon: str) -> dict[str, Any]:
    """145. Query OpenStreetMap Overpass API for named POIs within 250m of 'lat,lon'."""
    module, category = "osm_overpass_nearby", "Geolocation"
    coords = _parse_lat_lon(lat_lon)
    if coords is None:
        return make_result(module, category, (lat_lon or "").strip(), found=False)

    lat, lon = coords
    ident = f"{lat},{lon}"
    query = f'[out:json][timeout:8];node(around:250,{lat},{lon})["name"];out 15;'
    resp, err, meta = safe_post("https://overpass-api.de/api/interpreter", raw_data={"data": query})
    if err or resp is None:
        return make_result(module, category, ident, data=meta, error=err)
    if resp.status_code != 200:
        return make_result(module, category, ident, data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, dict):
        return make_result(module, category, ident, error=j_err or "Unexpected response format")

    pois = []
    for el in (payload.get("elements") or [])[:15]:
        if not isinstance(el, dict):
            continue
        tags = el.get("tags") or {}
        if tags.get("name"):
            pois.append({
                "name": tags.get("name"),
                "amenity": tags.get("amenity") or tags.get("shop") or tags.get("tourism"),
                "lat": el.get("lat"),
                "lon": el.get("lon"),
            })

    return make_result(
        module,
        category,
        ident,
        found=bool(pois),
        url=f"https://www.openstreetmap.org/?mlat={lat}&mlon={lon}#map=17/{lat}/{lon}" if pois else None,
        data={"poi_count": len(pois), "pois": pois},
    )


def check_faa_aircraft_nnumber(n_number: str) -> dict[str, Any]:
    """146. Query FAA Aircraft Registry by US N-number."""
    module, category = "faa_aircraft_nnumber", "Aviation"
    n_clean = (n_number or "").strip().upper().lstrip("N")
    if not n_clean or not re.fullmatch(r"[0-9A-Z]{1,5}", n_clean):
        return make_result(module, category, (n_number or "").strip(), error="Invalid FAA N-Number")

    endpoint = "https://registry.faa.gov/AircraftInquiry/Search/NNumberResult"
    resp, err, meta = safe_get(endpoint, params={"nNumberTxt": n_clean}, headers={"Accept": "text/html"})
    if err or resp is None:
        return make_result(module, category, f"N{n_clean}", data=meta, error=err)
    if resp.status_code == 404:
        return make_result(module, category, f"N{n_clean}", found=False)
    if resp.status_code != 200:
        return make_result(module, category, f"N{n_clean}", data=meta, error=f"HTTP {resp.status_code}")

    text = resp.text or ""
    if "no records found" in text.lower() or "not found" in text.lower():
        return make_result(module, category, f"N{n_clean}", found=False)

    def _td(label: str) -> str | None:
        m = re.search(rf"{re.escape(label)}.*?<td[^>]*>(.*?)</td>", text, re.IGNORECASE | re.DOTALL)
        if not m:
            return None
        val = html.unescape(re.sub(r"<[^>]+>", " ", m.group(1)))
        return re.sub(r"\s+", " ", val).strip() or None

    manufacturer = _td("Manufacturer Name")
    model = _td("Model")
    owner = _td("Name")
    state = _td("State")
    found = bool(manufacturer or model or owner)

    return make_result(
        module,
        category,
        f"N{n_clean}",
        found=found,
        url=f"{endpoint}?nNumberTxt={quote(n_clean, safe='')}" if found else None,
        data={
            "n_number": f"N{n_clean}",
            "manufacturer": manufacturer,
            "model": model,
            "owner_name": owner,
            "state": state,
        },
    )


def check_eu_vies_vat(vat_number: str) -> dict[str, Any]:
    """147. Validate an EU VAT number via the European Commission VIES REST API."""
    module, category = "eu_vies_vat", "Corporate"
    raw = re.sub(r"[\s.-]", "", (vat_number or "").strip().upper())
    if len(raw) < 4 or not raw[:2].isalpha():
        return make_result(module, category, raw, found=False)

    cc, num = raw[:2], raw[2:]
    endpoint = "https://ec.europa.eu/taxation_customs/vies/rest-api/check-vat-number"
    resp, err, meta = safe_post(endpoint, json_body={"countryCode": cc, "vatNumber": num})
    if err or resp is None:
        return make_result(module, category, raw, data=meta, error=err)
    if resp.status_code != 200:
        return make_result(module, category, raw, data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, dict):
        return make_result(module, category, raw, error=j_err or "Unexpected response format")

    is_valid = bool(payload.get("valid"))
    return make_result(
        module,
        category,
        raw,
        found=is_valid,
        url="https://ec.europa.eu/taxation_customs/vies/#/vat-validation" if is_valid else None,
        data={
            "country_code": cc,
            "vat_number": num,
            "valid": is_valid,
            "name": payload.get("name"),
            "address": payload.get("address"),
            "request_date": payload.get("requestDate"),
        },
    )


def check_uk_companies_house_web(company_name: str) -> dict[str, Any]:
    """148. Search UK Companies House public web search for company number, status, and office."""
    module, category = "uk_companies_house_web", "Corporate"
    q = (company_name or "").strip()
    if not q:
        return make_result(module, category, q, error="Empty company name")

    endpoint = "https://find-and-update.company-information.service.gov.uk/search/companies"
    resp, err, meta = safe_get(endpoint, params={"q": q}, headers={"Accept": "text/html"})
    if err or resp is None:
        return make_result(module, category, q, data=meta, error=err)
    if resp.status_code != 200:
        return make_result(module, category, q, data=meta, error=f"HTTP {resp.status_code}")

    text = resp.text or ""
    companies = []
    blocks = re.findall(r'<li class="type-company">(.*?)</li>', text, re.DOTALL | re.IGNORECASE)
    for blk in blocks[:5]:
        link_m = re.search(r'href="(/company/([A-Z0-9]+))"[^>]*>(.*?)</a>', blk, re.DOTALL | re.IGNORECASE)
        if not link_m:
            continue
        p_tags = re.findall(r"<p[^>]*>(.*?)</p>", blk, re.DOTALL | re.IGNORECASE)
        cleaned_ps = [re.sub(r"\s+", " ", html.unescape(re.sub(r"<[^>]+>", " ", p))).strip() for p in p_tags]
        companies.append({
            "company_number": link_m.group(2),
            "name": re.sub(r"\s+", " ", html.unescape(re.sub(r"<[^>]+>", "", link_m.group(3)))).strip(),
            "url": f"https://find-and-update.company-information.service.gov.uk{link_m.group(1)}",
            "details": [p for p in cleaned_ps if p],
        })

    return make_result(
        module,
        category,
        q,
        found=bool(companies),
        url=companies[0]["url"] if companies else None,
        data={"company_count": len(companies), "companies": companies},
    )


def check_codeforces_user(username: str) -> dict[str, Any]:
    """149. Look up competitive programmer profile on Codeforces API."""
    module, category = "codeforces_user", "Dev"
    user_clean = (username or "").strip().lstrip("@")
    if not user_clean:
        return make_result(module, category, user_clean, error="Empty username")

    endpoint = "https://codeforces.com/api/user.info"
    resp, err, meta = safe_get(endpoint, params={"handles": user_clean})
    if err or resp is None:
        return make_result(module, category, user_clean, data=meta, error=err)
    if resp.status_code == 400:
        return make_result(module, category, user_clean, found=False)
    if resp.status_code != 200:
        return make_result(module, category, user_clean, data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, dict) or payload.get("status") != "OK":
        return make_result(module, category, user_clean, found=False)

    items = payload.get("result") or []
    if not items or not isinstance(items[0], dict):
        return make_result(module, category, user_clean, found=False)

    u = items[0]
    handle = u.get("handle") or user_clean
    return make_result(
        module,
        category,
        user_clean,
        found=True,
        url=f"https://codeforces.com/profile/{quote(handle, safe='')}",
        data={
            "handle": handle,
            "rating": u.get("rating"),
            "maxRating": u.get("maxRating"),
            "rank": u.get("rank"),
            "maxRank": u.get("maxRank"),
            "organization": u.get("organization"),
            "city": u.get("city"),
            "country": u.get("country"),
            "avatar_url": u.get("titlePhoto") or u.get("avatar"),
        },
    )


def check_speedrun_user(username: str) -> dict[str, Any]:
    """150. Look up Speedrun.com user profile via v1 API."""
    module, category = "speedrun_user", "Gaming"
    user_clean = (username or "").strip().lstrip("@")
    if not user_clean:
        return make_result(module, category, user_clean, error="Empty username")

    endpoint = f"https://www.speedrun.com/api/v1/users/{quote(user_clean, safe='')}"
    resp, err, meta = safe_get(endpoint)
    if err or resp is None:
        return make_result(module, category, user_clean, data=meta, error=err)
    if resp.status_code == 404:
        return make_result(module, category, user_clean, found=False)
    if resp.status_code != 200:
        return make_result(module, category, user_clean, data=meta, error=f"HTTP {resp.status_code}")

    payload, j_err = safe_json(resp)
    if j_err or not isinstance(payload, dict):
        return make_result(module, category, user_clean, error=j_err or "Unexpected response format")

    d = payload.get("data") or {}
    if not isinstance(d, dict) or not d.get("id"):
        return make_result(module, category, user_clean, found=False)

    names = d.get("names") or {}
    assets = d.get("assets") or {}
    avatar = ((assets.get("image") or {}).get("uri")) if isinstance(assets, dict) else None
    return make_result(
        module,
        category,
        user_clean,
        found=True,
        url=d.get("weblink") or f"https://www.speedrun.com/users/{quote(user_clean, safe='')}",
        data={
            "id": d.get("id"),
            "name": names.get("international") or user_clean,
            "signup": d.get("signup"),
            "location": (((d.get("location") or {}).get("country") or {}).get("names") or {}).get("international"),
            "avatar_url": avatar,
        },
    )


# =============================================================================
# Orchestrator
# =============================================================================

_ROUTES_121_150: dict[str, tuple[Callable[[str], dict[str, Any]], ...]] = {
    "crypto": (
        check_blockstream_btc,
        check_blockcypher_ltc,
        check_blockcypher_doge,
        check_polygon_rpc_balance,
        check_bsc_rpc_balance,
        check_arbitrum_rpc_balance,
        check_base_rpc_balance,
        check_optimism_rpc_balance,
        check_avalanche_rpc_balance,
        check_tron_trongrid_account,
        check_stellar_horizon_account,
        check_algorand_indexer_account,
        check_cardano_koios_address,
        check_cosmos_lcd_account,
    ),
    "email": (
        check_email_gravatar_avatar_hash,
        check_email_provider_fingerprint,
    ),
    "domain": (
        check_hibp_all_breaches_search,
    ),
    "keyword": (
        check_hibp_all_breaches_search,
        check_wikipedia_search,
        check_wikimedia_commons_files,
    ),
    "company": (
        check_hibp_all_breaches_search,
        check_wikipedia_search,
        check_wikimedia_commons_files,
        check_eu_vies_vat,
        check_uk_companies_house_web,
    ),
    "person": (
        check_semantic_scholar_author,
        check_crossref_works_author,
        check_dblp_author,
        check_europepmc_author,
        check_wikipedia_search,
        check_wikimedia_commons_files,
    ),
    "location": (
        check_osm_reverse_geocode,
        check_osm_overpass_nearby,
        check_wikipedia_search,
    ),
    "aircraft": (
        check_faa_aircraft_nnumber,
    ),
    "vat": (
        check_eu_vies_vat,
    ),
    "username": (
        check_codeforces_user,
        check_speedrun_user,
    ),
}


def run_batch_121_150(target_type: str, target_value: str) -> list[dict[str, Any]]:
    """Run all Batch 121-150 checks matching target_type via ThreadPoolExecutor(max_workers=6)."""
    t_type = (target_type or "").strip().lower()
    t_val = (target_value or "").strip()
    checks = _ROUTES_121_150.get(t_type)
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
