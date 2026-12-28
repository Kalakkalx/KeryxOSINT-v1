import hashlib
import json
import uuid
from datetime import datetime, timezone
from dataclasses import dataclass, field, asdict
from typing import Any


TRUST_TIERS: tuple[str, ...] = (
    "direct_evidence",
    "corroborated",
    "derived_inference",
    "weak_lead",
    "negative_result",
    "unavailable",
)

COLLECTOR_STATES: tuple[str, ...] = (
    "success",
    "empty",
    "unavailable",
    "rate_limited",
    "error",
)

_RATE_LIMIT_TOKENS = (
    "429",
    "rate limit",
    "rate-limit",
    "rate_limit",
    "too many requests",
    "throttl",
)

_UNAVAILABLE_TOKENS = (
    "timeout",
    "timed out",
    "connection",
    "unreachable",
    "dns",
    "unavailable",
    "forbidden",
    "blocked",
    "captcha",
    "cloudflare",
    "challenge",
    "403",
    "500",
    "502",
    "503",
    "504",
)

_UNAVAILABLE_HTTP_STATUSES = frozenset({
    401, 403, 408, 451, 500, 502, 503, 504, 520, 521, 522, 523, 524, 525, 526,
})


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def make_evidence_id(source: str, identifier: str, url: str | None = None) -> str:
    """Return a deterministic short SHA-256 evidence identifier (`ev_<16hex>`)."""
    src = (source or "").strip().lower()
    ident = (identifier or "").strip()
    target_url = (url or "").strip()
    payload = f"{src}|{ident}|{target_url}"
    digest = hashlib.sha256(payload.encode("utf-8")).hexdigest()[:16]
    return f"ev_{digest}"


def normalize_collector_state(
    found: bool,
    error: str | None = None,
    http_status: int | None = None,
) -> str:
    """Normalize a collector outcome into COLLECTOR_STATES.

    Failed, blocked, timed-out, or rate-limited sources are never collapsed
    into `empty` (negative finding).
    """
    if http_status == 429:
        return "rate_limited"

    if error:
        err_lower = str(error).strip().lower()
        if any(tok in err_lower for tok in _RATE_LIMIT_TOKENS):
            return "rate_limited"
        if any(tok in err_lower for tok in _UNAVAILABLE_TOKENS):
            return "unavailable"
        return "error"

    if http_status is not None:
        if http_status in _UNAVAILABLE_HTTP_STATUSES or http_status >= 500:
            return "unavailable"
        if 400 <= http_status < 500 and http_status not in (404, 410) and not found:
            return "error"

    return "success" if found else "empty"


def attach_provenance(
    finding: dict[str, Any],
    source: str,
    collection_method: str = "public_http",
    trust_tier: str = "direct_evidence",
    source_timestamp: str | None = None,
) -> dict[str, Any]:
    """Return a copy of `finding` enriched with provenance and trust metadata.

    Preserves all existing keys and values in `finding` without mutating it.
    """
    if trust_tier not in TRUST_TIERS:
        raise ValueError(f"Invalid trust_tier {trust_tier!r}; expected one of {TRUST_TIERS}")

    out: dict[str, Any] = dict(finding)

    identifier = str(
        out.get("identifier")
        or out.get("target")
        or out.get("username")
        or out.get("email")
        or out.get("domain")
        or out.get("ip")
        or out.get("id")
        or ""
    )
    source_url = out.get("source_url") if out.get("source_url") is not None else out.get("url")

    status = out.get("status")
    if status not in COLLECTOR_STATES:
        status = normalize_collector_state(
            found=bool(out.get("found", False)),
            error=out.get("error"),
            http_status=out.get("http_status"),
        )

    effective_tier = trust_tier
    if effective_tier == "direct_evidence":
        if status in ("unavailable", "rate_limited", "error"):
            effective_tier = "unavailable"
        elif status == "empty":
            effective_tier = "negative_result"

    out.setdefault("evidence_id", make_evidence_id(source, identifier, source_url))
    out.setdefault("collected_at", _utc_now_iso())
    out.setdefault("source", source)
    out.setdefault("source_url", source_url)
    out.setdefault("source_timestamp", source_timestamp)
    out.setdefault("collection_method", collection_method)
    out.setdefault("trust_tier", effective_tier)
    out.setdefault("status", status)
    return out


@dataclass
class Observation:
    """Standardized Module Output Record for all KeryxOSINT v4 scrapers and APIs.

    Collection modules must not compute final identity confidence scores.
    """
    observation_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    entity_type: str = "profile"  # profile | email | phone | domain | image
    platform: str = "unknown"
    source_url: str = ""
    observed_at: str = field(default_factory=lambda: datetime.utcnow().isoformat() + "Z")
    attributes: dict[str, Any] = field(default_factory=dict)
    local_artifact_path: str | None = None
    evidence_type: str = "public_profile"  # public_profile | password_reset_probe | bio_extracted_email | web_image | dhash_match | uri_vector_available
    source_status: str = "successful"  # successful | not_found | rate_limited | blocked | error
    confidence: int | None = None  # None for raw collection modules; populated during entity resolution
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict) -> "Observation":
        clean_data = {k: v for k, v in data.items() if k in cls.__dataclass_fields__}
        return cls(**clean_data)


def observation_to_legacy_match(obs: Observation) -> dict:
    """Converts a v4 Observation to the UI-compatible match dictionary."""
    attrs = obs.attributes or {}
    return {
        "observation_id": obs.observation_id,
        "platform": obs.platform,
        "category": attrs.get("category", "Public Profile"),
        "url": obs.source_url,
        "http_status": 200 if obs.source_status == "successful" else (429 if obs.source_status == "rate_limited" else 404),
        "avatar": obs.local_artifact_path or attrs.get("avatar_url") or attrs.get("avatar"),
        "avatars": [obs.local_artifact_path] if obs.local_artifact_path else (attrs.get("avatars") or []),
        "banner": attrs.get("banner_url") or attrs.get("banner"),
        "banners": attrs.get("banners") or [],
        "ids_data": attrs,
        "evidence_type": obs.evidence_type,
        "source_status": obs.source_status,
        "source_engine": attrs.get("source_engine", obs.platform),
        "rate_limited": obs.source_status in ("rate_limited", "blocked"),
        "pivots": attrs.get("pivots", [])
    }



def evidence_digest(dossier: dict) -> str:
    """Hash ordered observations and their source data independently of review decisions."""
    digest = hashlib.sha256()
    encoder = json.JSONEncoder(sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    digest.update(b"KeryxOSINT:observations:v1\n")
    header = [dossier.get("query"), dossier.get("scan_type")]
    digest.update(encoder.encode(header).encode("ascii"))
    fields = (
        "evidence_id", "platform", "category", "module", "collector_version",
        "observed_at", "url", "source_engine", "http_status", "evidence_type",
        "ids_data", "data", "avatar", "banner", "title", "handle",
    )
    for match in dossier.get("matches") or []:
        record = {k: match[k] for k in fields if k in match} if isinstance(match, dict) else match
        digest.update(b"\n")
        digest.update(encoder.encode(record).encode("ascii"))
    return digest.hexdigest()


def seal_observations(dossier: dict) -> None:
    dossier["evidence_hash"] = evidence_digest(dossier)
    dossier["evidence_hash_scope"] = "observations-v1"


def observation_integrity(dossier: dict) -> str:
    if dossier.get("evidence_hash_scope") != "observations-v1":
        return "unknown"
    return "consistent" if evidence_digest(dossier) == dossier.get("evidence_hash") else "mismatch"
