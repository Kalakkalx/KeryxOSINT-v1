import os
import socket
import ipaddress
import secrets
from urllib.parse import urlparse
import logging

logger = logging.getLogger("KeryxOSINT_security")

# Token file for standalone local persistence
TOKEN_FILE = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), ".local_api_token")

BLOCKED_NETWORKS = [
    ipaddress.ip_network("127.0.0.0/8"),      # IPv4 loopback
    ipaddress.ip_network("10.0.0.0/8"),       # Private RFC1918
    ipaddress.ip_network("172.16.0.0/12"),    # Private RFC1918
    ipaddress.ip_network("192.168.0.0/16"),   # Private RFC1918
    ipaddress.ip_network("169.254.0.0/16"),   # Link-local / Cloud metadata (AWS/GCP/Azure)
    ipaddress.ip_network("100.64.0.0/10"),    # Carrier-grade NAT
    ipaddress.ip_network("0.0.0.0/8"),        # This host / unspecified
    ipaddress.ip_network("::1/128"),          # IPv6 loopback
    ipaddress.ip_network("fc00::/7"),         # IPv6 unique local
    ipaddress.ip_network("fe80::/10"),        # IPv6 link-local
    ipaddress.ip_network("::/128"),           # IPv6 unspecified
]


def is_safe_url(url: str) -> bool:
    """SSRF Protection: Validates that submitted URL is public and not pointing to

    localhost, loopback, private RFC1918, link-local, or reserved network addresses.
    Re-resolves DNS to prevent DNS rebinding.
    """
    if not url or not isinstance(url, str):
        return False
    try:
        parsed = urlparse(url.strip())
        if parsed.scheme not in ("http", "https"):
            return False
        hostname = parsed.hostname
        if not hostname:
            return False
        host_lower = hostname.lower()
        if host_lower in ("localhost", "127.0.0.1", "::1", "0.0.0.0"):
            return False

        # Attempt to parse as raw IP literal first
        try:
            ip = ipaddress.ip_address(host_lower)
            for net in BLOCKED_NETWORKS:
                if ip in net:
                    logger.warning(f"SSRF blocked IP literal {ip} in {net}")
                    return False
        except ValueError:
            # It's a hostname, resolve via DNS
            addr_info = socket.getaddrinfo(hostname, None)
            for item in addr_info:
                ip_str = item[4][0]
                resolved_ip = ipaddress.ip_address(ip_str)
                for net in BLOCKED_NETWORKS:
                    if resolved_ip in net:
                        logger.warning(f"SSRF blocked resolved IP {resolved_ip} for {hostname} in {net}")
                        return False

        return True
    except Exception as e:
        logger.debug(f"SSRF validation exception for {url}: {e}")
        return False


def get_or_create_api_token() -> str:
    """Returns local API token from env or creates a persistent token file."""
    env_token = os.getenv("KERYXOSINT_API_KEY", "").strip()
    if env_token:
        return env_token
    if os.path.exists(TOKEN_FILE):
        try:
            with open(TOKEN_FILE, "r", encoding="utf-8") as f:
                token = f.read().strip()
                if token:
                    return token
        except Exception:
            pass
    token = secrets.token_hex(32)
    try:
        with open(TOKEN_FILE, "w", encoding="utf-8") as f:
            f.write(token)
    except Exception:
        pass
    return token


def validate_auth_token(request) -> bool:
    """Validates authorization token for destructive endpoints (DELETE, Clear Vault).

    Allows localhost requests automatically in local standalone mode, or validates token.
    """
    expected_token = get_or_create_api_token()
    token = request.headers.get("X-API-Key")
    if not token and request.headers.get("Authorization"):
        auth_hdr = request.headers.get("Authorization")
        if auth_hdr.startswith("Bearer "):
            token = auth_hdr[7:].strip()
    if token and secrets.compare_digest(token, expected_token):
        return True

    # Standalone mode check: if client is local machine (127.0.0.1 or ::1) and no explicit API key is required
    client_ip = request.remote_addr or ""
    if client_ip in ("127.0.0.1", "::1", "localhost") and not os.getenv("KERYXOSINT_REQUIRE_AUTH"):
        return True

    return False
