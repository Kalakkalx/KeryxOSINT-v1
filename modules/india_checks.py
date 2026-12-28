import os
import random
import asyncio
import logging
import httpx

logger = logging.getLogger("KeryxOSINT_india_checks")

# Registry of modular checks
_MODULE_REGISTRY = []


def register_check(name: str, category: str, identifier_types: list[str]):
    """Decorator to register a custom modular check."""
    def decorator(func):
        _MODULE_REGISTRY.append({
            "name": name,
            "category": category,
            "types": [t.lower() for t in identifier_types],
            "func": func
        })
        return func
    return decorator


def get_default_proxy() -> str | None:
    """Reads KERYXOSINT_PROXY_URL from environment if set."""
    p = os.getenv("KERYXOSINT_PROXY_URL", "").strip()
    return p if p else None


async def jitter_sleep(min_sec: float = 0.4, max_sec: float = 1.8):
    """Adds randomized jitter to prevent burst patterns and anti-bot triggering."""
    delay = random.uniform(min_sec, max_sec)
    await asyncio.sleep(delay)


# ==============================================================================
# TEMPLATE 1: Swiggy India (Phone / Email Account Verification)
# ==============================================================================
@register_check(name="Swiggy", category="Food & Quick Commerce", identifier_types=["phone", "email"])
async def check_swiggy(identifier: str, id_type: str, client: httpx.AsyncClient) -> dict:
    """Swiggy Indian food delivery and Instamart account check template."""
    await jitter_sleep(0.4, 1.2)
    url = "https://www.swiggy.com/dapi/auth/sms-otp"
    headers = {
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
        "Referer": "https://www.swiggy.com/",
        "Content-Type": "application/json"
    }
    clean_val = identifier.replace("+91", "").replace("-", "").strip()

    try:
        # Passive existence or check endpoint probe
        payload = {"mobile": clean_val} if id_type == "phone" else {"email": clean_val}
        res = await client.post(url, json=payload, headers=headers, timeout=6.0)

        if res.status_code in (429, 403):
            return {
                "site": "Swiggy",
                "category": "Food & Quick Commerce",
                "exists": False,
                "url": "https://www.swiggy.com",
                "extra": {"note": "Cloudflare / Rate limit encountered"},
                "rate_limited": True
            }

        data = res.json() if res.status_code == 200 else {}
        exists = bool(data.get("statusCode") == 0 or "user" in data)
        return {
            "site": "Swiggy",
            "category": "Food & Quick Commerce",
            "exists": exists,
            "url": "https://www.swiggy.com",
            "extra": {"service": "Food & Instamart", "region": "India"},
            "rate_limited": False
        }
    except Exception as e:
        logger.debug(f"Swiggy check error: {e}")
        return {
            "site": "Swiggy",
            "category": "Food & Quick Commerce",
            "exists": False,
            "url": "https://www.swiggy.com",
            "extra": {"error": str(e)},
            "rate_limited": False
        }


# ==============================================================================
# TEMPLATE 2: Zomato India (Phone / Email Presence)
# ==============================================================================
@register_check(name="Zomato", category="Food & Dining", identifier_types=["phone", "email"])
async def check_zomato(identifier: str, id_type: str, client: httpx.AsyncClient) -> dict:
    """Zomato Indian dining and food delivery account presence check."""
    await jitter_sleep(0.5, 1.5)
    url = "https://www.zomato.com/webroutes/auth/init"
    headers = {
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
        "Referer": "https://www.zomato.com/",
        "Content-Type": "application/json"
    }
    clean_val = identifier.replace("+91", "").replace("-", "").strip()

    try:
        payload = {"number": clean_val, "country_id": 1} if id_type == "phone" else {"email": clean_val}
        res = await client.post(url, json=payload, headers=headers, timeout=6.0)

        if res.status_code in (429, 403):
            return {
                "site": "Zomato",
                "category": "Food & Dining",
                "exists": False,
                "url": "https://www.zomato.com",
                "extra": {"note": "Cloudflare shield triggered"},
                "rate_limited": True
            }

        return {
            "site": "Zomato",
            "category": "Food & Dining",
            "exists": res.status_code == 200 and "status" in res.text,
            "url": "https://www.zomato.com",
            "extra": {"service": "Dining & Delivery", "region": "India"},
            "rate_limited": False
        }
    except Exception as e:
        logger.debug(f"Zomato check error: {e}")
        return {
            "site": "Zomato",
            "category": "Food & Dining",
            "exists": False,
            "url": "https://www.zomato.com",
            "extra": {"error": str(e)},
            "rate_limited": False
        }


# ==============================================================================
# TEMPLATE 3: Truecaller Caller Intelligence (Phone)
# ==============================================================================
@register_check(name="Truecaller India", category="Caller Directory & Identity", identifier_types=["phone"])
async def check_truecaller(identifier: str, id_type: str, client: httpx.AsyncClient) -> dict:
    """Truecaller phone presence verification template."""
    await jitter_sleep(0.4, 1.3)
    clean_num = identifier.replace(" ", "").replace("-", "")
    if not clean_num.startswith("+"):
        clean_num = "+91" + clean_num.lstrip("0")

    # Public web search probe for verified Truecaller index
    url = f"https://www.truecaller.com/search/in/{clean_num.replace('+', '')}"
    headers = {
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
    }
    try:
        res = await client.get(url, headers=headers, timeout=7.0)
        if res.status_code in (429, 403):
            return {
                "site": "Truecaller India",
                "category": "Caller Directory & Identity",
                "exists": False,
                "url": url,
                "extra": {"note": "Anti-bot rate limited"},
                "rate_limited": True,
                "evidence_type": "rate_limited"
            }

        # ERR-02: Require parsed subscriber name/profile fields before marking Truecaller as successful
        # Never mark generic HTTP 200 containing "search results" as verified match!
        exists = False
        subscriber_name = ""
        carrier_info = ""

        if res.status_code == 200 and "search results" not in res.text.lower():
            # Check for structured profile containers
            import re
            name_m = re.search(r'<h1[^>]*class=["\'][^"\']*name[^"\']*["\'][^>]*>([^<]+)</h1>', res.text, re.IGNORECASE)
            if not name_m:
                name_m = re.search(r'"name":\s*"([^"]+)"', res.text)
            if name_m:
                candidate = name_m.group(1).strip()
                if candidate and candidate.lower() not in ("truecaller", "search", "search results", "directory"):
                    subscriber_name = candidate
                    exists = True

        return {
            "site": "Truecaller India",
            "category": "Caller Directory & Identity",
            "exists": exists,
            "url": url,
            "extra": {
                "directory": "National Mobile Registry",
                "subscriber_name": subscriber_name
            },
            "evidence_type": "public_profile" if exists else "not_found",
            "rate_limited": False
        }
    except Exception as e:
        logger.debug(f"Truecaller check error: {e}")
        return {
            "site": "Truecaller India",
            "category": "Caller Directory & Identity",
            "exists": False,
            "url": url,
            "extra": {"error": str(e)},
            "rate_limited": False
        }


# ==============================================================================
# TEMPLATE 4: JioCinema / Jio Telecom OTT (Phone)
# ==============================================================================
@register_check(name="Jio Digital", category="Telecom & OTT", identifier_types=["phone"])
async def check_jio(identifier: str, id_type: str, client: httpx.AsyncClient) -> dict:
    """Reliance Jio telecom digital identity verification template."""
    await jitter_sleep(0.4, 1.4)
    clean_num = identifier.replace("+91", "").replace(" ", "").replace("-", "").strip()
    url = "https://prod.media.jio.com/apis/common/v3/user/isRegistered"
    headers = {
        "User-Agent": "JioCinema/4.3.0 (Linux; Android 12)",
        "Content-Type": "application/json"
    }
    try:
        res = await client.post(url, json={"mobile": clean_num}, headers=headers, timeout=6.0)
        if res.status_code in (429, 403):
            return {
                "site": "Jio Digital",
                "category": "Telecom & OTT",
                "exists": False,
                "url": "https://www.jiocinema.com",
                "extra": {"note": "Rate limit exceeded"},
                "rate_limited": True
            }
        is_reg = False
        if res.status_code == 200:
            d = res.json()
            is_reg = bool(d.get("isRegistered") is True or d.get("status") == "USER_FOUND")
        return {
            "site": "Jio Digital",
            "category": "Telecom & OTT",
            "exists": is_reg,
            "url": "https://www.jiocinema.com",
            "extra": {"carrier": "Reliance Jio Infocomm"},
            "rate_limited": False
        }
    except Exception as e:
        logger.debug(f"Jio check error: {e}")
        return {
            "site": "Jio Digital",
            "category": "Telecom & OTT",
            "exists": False,
            "url": "https://www.jiocinema.com",
            "extra": {"error": str(e)},
            "rate_limited": False
        }


# ==============================================================================
# TEMPLATE 5: Razorpay (Payment & Merchant Presence)
# ==============================================================================
@register_check(name="Razorpay", category="Financial & Payments", identifier_types=["email", "phone"])
async def check_razorpay(identifier: str, id_type: str, client: httpx.AsyncClient) -> dict:
    """Razorpay Indian fintech payment contact verification template."""
    await jitter_sleep(0.5, 1.6)
    url = "https://api.razorpay.com/v1/checkout/contact/validate"
    headers = {
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
        "Content-Type": "application/json"
    }
    clean_val = identifier.replace(" ", "").strip()
    payload = {"contact": clean_val} if id_type == "phone" else {"email": clean_val}
    try:
        res = await client.post(url, json=payload, headers=headers, timeout=6.0)
        if res.status_code in (429, 403):
            return {
                "site": "Razorpay",
                "category": "Financial & Payments",
                "exists": False,
                "url": "https://razorpay.com",
                "extra": {"note": "Fintech WAF rate limit"},
                "rate_limited": True
            }
        exists = res.status_code == 200 and res.json().get("valid") is True
        return {
            "site": "Razorpay",
            "category": "Financial & Payments",
            "exists": exists,
            "url": "https://razorpay.com",
            "extra": {"network": "UPI & Cards Ecosystem"},
            "rate_limited": False
        }
    except Exception as e:
        logger.debug(f"Razorpay check error: {e}")
        return {
            "site": "Razorpay",
            "category": "Financial & Payments",
            "exists": False,
            "url": "https://razorpay.com",
            "extra": {"error": str(e)},
            "rate_limited": False
        }


# ==============================================================================
# Custom Plugin Suite Runner
# ==============================================================================
async def run_india_checks(identifier: str, id_type: str, proxy: str | None = None) -> list[dict]:
    """Runs all registered custom Indian platform checks for phone or email."""
    target_type = id_type.strip().lower()
    applicable_modules = [m for m in _MODULE_REGISTRY if target_type in m["types"]]
    if not applicable_modules:
        return []

    proxy_url = proxy or get_default_proxy()
    transport = httpx.AsyncHTTPTransport(proxy=proxy_url) if proxy_url else None

    results = []
    async with httpx.AsyncClient(timeout=8.0, transport=transport, follow_redirects=True) as client:
        tasks = [mod["func"](identifier, target_type, client) for mod in applicable_modules]
        raw_results = await asyncio.gather(*tasks, return_exceptions=True)
        for r in raw_results:
            if isinstance(r, dict):
                results.append(r)
            else:
                logger.debug(f"Custom check error: {r}")

    return results
