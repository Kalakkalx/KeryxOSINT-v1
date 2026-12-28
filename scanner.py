import os
import re
import copy
import json
import uuid
import hashlib
import asyncio
import logging
import threading
from datetime import datetime
from time import monotonic
from urllib.parse import urlparse
from concurrent.futures import ThreadPoolExecutor
from dotenv import load_dotenv

load_dotenv()

import httpx
import maigret
from maigret import MaigretDatabase
from maigret.maigret import maigret as maigret_search

from telecom import parse_and_classify_phone, perform_live_hlr_lookup, check_messaging_presence
from resolution import calculate_confidence_score, resolve_entities
from public_records import (
    search_keybase_identity,
    search_opensanctions_pep,
    search_wikidata_entities,
    search_github_developer_profile,
    search_freelancer_profile
)
from git_forensics import analyze_github_commit_forensics
from temporal import analyze_temporal_footprint
from image_hasher import correlate_profile_avatars
from cert_transparency import query_certificate_transparency
from forensics import compute_sha256
from database import (
    save_investigation,
    get_investigation_dossier,
    exclude_item,
    get_excluded_items,
    is_item_excluded,
    save_keyword_pivots,
    get_keyword_pivots,
    merge_child_into_parent,
    get_pinned_cards
)
from parsers.profile_enricher import enrich_profile, enrich_profile_sync
import collectors
from ai_briefing import generate_about_briefing, fetch_web_search_intelligence
from core.job_manager import job_manager
from core.evidence import Observation, observation_to_legacy_match
from core.pivot_engine import harvest_all_bio_pivots, harvest_bio_emails_from_text
from modules.images.instagram_avatar import extract_instagram_profile_avatar
from modules.images.web_image_search import search_public_web_images
from modules.images.dhash import compute_dhash, hamming_distance
from modules.instagram_media import collect_instagram_media
from modules.domain_lookup import perform_domain_osint, normalize_domain_input
from core.normalization import extract_handle_from_url

import trio
from redis_manager import (
    normalize_profile_url,
    check_and_add_result,
    merge_result_metadata,
    add_visited,
    is_visited
)
from modules.india_checks import run_india_checks
from modules.free_batch_01 import (
    run_all_free_modules,
    run_batch_01,
    extract_priority_from_pinned_cards,
    apply_pinned_corroboration_boost,
    get_total_intelligence_vectors,
)
from modules.free_batch_21_60 import run_batch_21_60
from modules.email_harvester import harvest_emails_everywhere
from modules.email_phone_deep import run_deep_email_osint, run_deep_phone_osint
from modules.lmstudio_analyst import generate_optional_ai_brief
from core.finding_quality import batch_outcome, response_status, usable_card
from core.evidence import make_evidence_id, seal_observations

try:
    from user_scanner.core.engine import check_all as user_scanner_check_all
    HAS_USER_SCANNER = True
except ImportError:
    HAS_USER_SCANNER = False

try:
    from holehe.core import import_submodules as holehe_import, get_functions as holehe_funcs, launch_module as holehe_launch
    HAS_HOLEHE = True
except ImportError:
    HAS_HOLEHE = False

try:
    from ignorant.core import import_submodules as ignorant_import, get_functions as ignorant_funcs, launch_module as ignorant_launch
    HAS_IGNORANT = True
except ImportError:
    HAS_IGNORANT = False

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("KeryxOSINT_scanner")


def run_holehe_trio(email: str, proxy: str | None = None) -> list[dict]:
    """Runs Holehe across 120+ sites in an isolated trio runner with a hard deadline to prevent hanging."""
    out = []
    if not HAS_HOLEHE:
        return out

    async def _runner():
        client_kwargs = {"timeout": 8.0}
        if proxy:
            client_kwargs["proxy"] = proxy
        async with httpx.AsyncClient(**client_kwargs) as client:
            modules = holehe_import("holehe.modules")
            funcs = holehe_funcs(modules)
            with trio.move_on_after(45.0):  # Cap total Holehe execution at 45s
                async with trio.open_nursery() as nursery:
                    for fn in funcs:
                        nursery.start_soon(holehe_launch, fn, email, client, out)

    try:
        trio.run(_runner)
    except Exception as e:
        logger.warning(f"Holehe trio runner error: {e}")
    return out


def run_ignorant_trio(phone: str, country_code: str, proxy: str | None = None) -> list[dict]:
    """Runs Ignorant across phone sites in an isolated trio runner with a hard deadline."""
    out = []
    if not HAS_IGNORANT:
        return out

    async def _runner():
        client_kwargs = {"timeout": 8.0}
        if proxy:
            client_kwargs["proxy"] = proxy
        async with httpx.AsyncClient(**client_kwargs) as client:
            modules = ignorant_import("ignorant.modules")
            funcs = ignorant_funcs(modules)
            with trio.move_on_after(35.0):  # Cap total Ignorant execution at 35s
                async with trio.open_nursery() as nursery:
                    for fn in funcs:
                        nursery.start_soon(ignorant_launch, fn, phone, country_code, client, out)

    try:
        trio.run(_runner)
    except Exception as e:
        logger.warning(f"Ignorant trio runner error: {e}")
    return out


_BATCH_01_PLATFORM_NAMES = {
    "xposedornot_email": "XposedOrNot",
    "xposedornot_analytics": "XposedOrNot Analytics",
    "hudsonrock_email": "Hudson Rock Cavalier",
    "hudsonrock_username": "Hudson Rock Cavalier",
    "gravatar": "Gravatar",
    "email_mx_disposable": "Email MX & Disposable Check",
    "github_profile": "GitHub",
    "github_ssh_keys": "GitHub SSH Keys",
    "github_patch_emails": "GitHub Commit Emails",
    "keybase": "Keybase",
    "bluesky_profile": "Bluesky",
    "reddit_json": "Reddit",
    "hn_user": "Hacker News",
    "devto_user": "DEV Community",
    "gitlab_user": "GitLab",
    "chesscom_user": "Chess.com",
    "lichess_user": "Lichess",
    "minecraft_mojang": "Minecraft (Mojang)",
    "roblox_user": "Roblox",
    "steam_xml": "Steam",
    "domain_rdap": "RDAP Domain Registration",
    "dns_a_aaaa": "DNS A/AAAA Records",
    "dns_mx_ns_soa": "DNS MX/NS/SOA Records",
    "dns_txt_spf_dmarc": "DNS TXT / SPF / DMARC",
    "crtsh_subdomains": "crt.sh Certificate Transparency",
    "urlscan_domain": "urlscan.io",
    "wayback_cdx": "Wayback Machine CDX",
    "robots_security_txt": "robots.txt & security.txt",
    "http_headers_tech": "HTTP Headers & Tech Fingerprint",
    "ssl_cert_socket": "TLS/SSL Certificate",
    "shodan_internetdb": "Shodan InternetDB",
    "ip_rdap": "RDAP IP Registration",
    "ripestat_network_info": "RIPEstat Network Info",
    "ripestat_as_overview": "RIPEstat AS Overview",
    "ripestat_announced_prefixes": "RIPEstat Announced Prefixes",
    "ip_geolocation": "IP Geolocation (ip-api)",
    "reverse_ptr": "Reverse DNS (PTR)",
    "threatfox_ioc": "ThreatFox IOC",
    "urlhaus_host": "URLhaus Host Intel",
    "feodo_ip_blocklist": "Feodo Tracker Blocklist",
    "btc_mempool": "Bitcoin (Mempool.space)",
    "btc_recent_txs": "Bitcoin Recent Transactions",
    "eth_rpc_balance": "Ethereum RPC Balance",
    "ens_resolve": "ENS Resolve",
    "sol_rpc_balance": "Solana RPC Balance",
    "xrp_rpc_account": "XRPL Account Info",
    "ton_address": "TON Center Address",
    "gleif_lei": "GLEIF LEI Registry",
    "opensanctions_entity": "OpenSanctions",
    "sec_edgar_tickers": "SEC EDGAR Tickers",
    "nhtsa_vin": "NHTSA VIN Decoder",
    "opensky_icao24": "OpenSky Network ADS-B",
    "wikidata_entity": "Wikidata",
    "openalex_author": "OpenAlex",
    "orcid_search": "ORCID",
    "arxiv_author": "arXiv",
    "openlibrary_author": "Open Library",
    "mastodon_webfinger": "Mastodon",
    "medium_rss": "Medium RSS",
    "osm_nominatim": "OpenStreetMap Nominatim",
    "github_gists": "GitHub Gists",
    "github_orgs": "GitHub Organizations",
    "pypi_user": "PyPI",
    "npm_user": "npm",
    "dockerhub_user": "Docker Hub",
    "crates_user": "crates.io",
    "rubygems_user": "RubyGems",
    "huggingface_user": "Hugging Face",
    "replit_user": "Replit",
    "codepen_rss": "CodePen",
    "hashnode_rss": "Hashnode",
    "substack_rss": "Substack",
    "wordpress_rss": "WordPress.com",
    "tumblr_rss": "Tumblr",
    "pinterest_rss": "Pinterest",
    "vimeo_oembed": "Vimeo",
    "soundcloud_oembed": "SoundCloud",
    "telegram_public_channel": "Telegram Channel",
    "youtube_handle_meta": "YouTube",
    "twitch_meta": "Twitch",
    "linktree_links": "Linktree",
    "komi_links": "Komi",
    "pillar_links": "Pillar",
    "lnk_bio_links": "Lnk.Bio",
    "linkme_links": "Link.me",
    "beacons_links": "Beacons.ai",
    "carrd_site": "Carrd",
    "aboutme_profile": "about.me",
    "scratch_user": "Scratch",
    "modrinth_user": "Modrinth",
    "anubis_subdomains": "AnubisDB Subdomains",
    "hackertarget_hostsearch": "HackerTarget HostSearch",
    "hackertarget_dnslookup": "HackerTarget DNS Lookup",
    "hackertarget_pagelinks": "HackerTarget PageLinks",
    "otx_domain_general": "AlienVault OTX Domain",
    "otx_domain_passive_dns": "AlienVault OTX Passive DNS",
    "otx_ip_general": "AlienVault OTX IP",
    "otx_ip_passive_dns": "AlienVault OTX IP Passive DNS",
    "wayback_available": "Wayback Availability",
    "commoncrawl_cdx": "Common Crawl CDX",
    "dns_caa": "DNS CAA Records",
    "dns_dnskey_ds": "DNSSEC (DNSKEY/DS)",
    "dns_mta_sts_bimi": "MTA-STS & BIMI",
    "sitemap_xml": "Sitemap XML",
    "ads_txt": "ads.txt / app-ads.txt",
    "favicon_hashes": "Favicon Hash Fingerprint",
    "html_analytics_ids": "HTML Analytics & Pixel IDs",
    "html_social_links": "Homepage Social Links",
    "html_emails": "Homepage Exposed Emails",
    "open_s3_bucket": "AWS S3 Bucket Probe",
    "open_gcs_bucket": "GCS Bucket Probe",
    "bgpview_ip": "BGPView IP",
    "bgpview_asn": "BGPView ASN",
    "ipwhois_free": "ipwho.is Geolocation",
    "spamhaus_zen_dnsbl": "Spamhaus ZEN DNSBL",
    "abuse_ch_sslbl": "abuse.ch SSL Blacklist",
    "cinsscore_badguys": "CINSscore CI Army",
    "blocklist_de_all": "blocklist.de",
    "tor_exit_node": "Tor Exit Node List",
    "url_redirect_chain": "HTTP Redirect Chain",
    "blockstream_btc": "Bitcoin (Blockstream)",
    "blockcypher_ltc": "Litecoin (BlockCypher)",
    "blockcypher_doge": "Dogecoin (BlockCypher)",
    "polygon_rpc_balance": "Polygon RPC Balance",
    "bsc_rpc_balance": "BNB Smart Chain RPC Balance",
    "arbitrum_rpc_balance": "Arbitrum RPC Balance",
    "base_rpc_balance": "Base RPC Balance",
    "optimism_rpc_balance": "Optimism RPC Balance",
    "avalanche_rpc_balance": "Avalanche C-Chain RPC Balance",
    "tron_trongrid_account": "TRON (TronGrid)",
    "stellar_horizon_account": "Stellar (Horizon)",
    "algorand_indexer_account": "Algorand (AlgoNode)",
    "cardano_koios_address": "Cardano (Koios)",
    "cosmos_lcd_account": "Cosmos Hub (LCD)",
    "hibp_all_breaches_search": "HIBP Breach Catalog",
    "email_gravatar_avatar_hash": "Gravatar Avatar Hash",
    "email_provider_fingerprint": "Email Provider MX Fingerprint",
    "semantic_scholar_author": "Semantic Scholar",
    "crossref_works_author": "Crossref",
    "dblp_author": "DBLP",
    "europepmc_author": "Europe PMC",
    "wikipedia_search": "Wikipedia",
    "wikimedia_commons_files": "Wikimedia Commons",
    "osm_reverse_geocode": "OSM Reverse Geocode",
    "osm_overpass_nearby": "OSM Overpass POIs",
    "faa_aircraft_nnumber": "FAA Aircraft Registry",
    "eu_vies_vat": "EU VIES VAT Validation",
    "uk_companies_house_web": "UK Companies House",
    "codeforces_user": "Codeforces",
    "speedrun_user": "Speedrun.com",
    "bluesky_posts": "Bluesky Posts",
    "reddit_posts_search": "Reddit Submissions",
    "reddit_comments_search": "Reddit Comments",
    "pullpush_reddit_user": "Reddit PullPush Archive",
    "youtube_rss_channel_id": "YouTube Channel RSS",
    "dailymotion_user": "Dailymotion",
    "bandcamp_user": "Bandcamp",
    "mixcloud_user": "Mixcloud",
    "lastfm_user": "Last.fm",
    "letterboxd_user": "Letterboxd",
    "goodreads_user": "Goodreads",
    "myanimelist_user": "MyAnimeList",
    "anilist_user": "AniList",
    "trakt_user": "Trakt.tv",
    "discogs_user": "Discogs",
    "flickr_rss_id": "Flickr",
    "behance_rss": "Behance",
    "dribbble_shots": "Dribbble",
    "producthunt_user": "Product Hunt",
    "kaggle_user": "Kaggle",
    "leetcode_graphql": "LeetCode",
    "hackerrank_user": "HackerRank",
    "tryhackme_user": "TryHackMe",
    "holopin_user": "Holopin",
    "gist_stars_activity": "GitHub Starred Repos",
    "sourceforge_user": "SourceForge",
    "launchpad_user": "Launchpad",
    "bitbucket_user": "Bitbucket",
    "itchio_user": "itch.io",
    "osu_user": "osu!",
    "tetr_io_user": "TETR.IO",
    "roblox_by_id": "Roblox (By ID)",
    "minecraft_name_history_ashcon": "Minecraft Name History",
    "discord_invite_info": "Discord Server Invite",
    "patreon_creator": "Patreon",
    "certspotter_subdomains": "Cert Spotter",
    "subdomain_center": "Subdomain Center",
    "bufferover_dns": "BufferOver DNS",
    "rapiddns_subdomains": "RapidDNS Subdomains",
    "threatminer_domain": "ThreatMiner Domain",
    "threatminer_ip": "ThreatMiner IP",
    "mnemonic_passive_dns": "Mnemonic PassiveDNS",
    "circl_hashlookup": "CIRCL Hashlookup",
    "malwarebazaar_hash": "MalwareBazaar",
    "openphish_feed": "OpenPhish Feed",
    "phishtank_checkurl": "PhishTank",
    "greensnow_blocklist": "GreenSnow Blocklist",
    "emergingthreats_compromised": "EmergingThreats IPs",
    "binarydefense_banlist": "Binary Defense Banlist",
    "ip_api_isp_asn": "ipapi.is ISP/VPN/Tor",
    "rdap_asn": "RDAP ASN Registration",
    "peeringdb_asn": "PeeringDB",
    "whois_history_wayback": "Wayback WHOIS History",
    "well_known_openid_security": "Well-Known Security/OIDC",
    "dns_srv_common": "DNS SRV Records",
    "wappalyzer_light_signatures": "Tech Stack Signatures",
    "github_org_members_public": "GitHub Org Members",
    "gdelt_news_mentions": "GDELT News",
    "internet_archive_search": "Internet Archive",
    "courtlistener_opinions": "CourtListener Legal",
    "open_corporates_free_search": "OpenCorporates",
    "worldbank_procurement_debarred": "World Bank / Sanctions",
    "fda_recall_enforcement": "openFDA Recalls",
    "uspto_patentsview": "USPTO Patents",
    "eth_erc20_ens_reverse": "ENS Reverse Lookup",
    "blockchair_stats_free": "Blockchair Bitcoin",
    "solana_signatures": "Solana Signatures",
    "exif_url_metadata": "EXIF Image Forensics",
    "phone_libphonenumber_osint": "libphonenumber Telecom",
    "mediawiki_user_contribs": "Wikipedia Contributions",
    "cisa_kev_catalog": "CISA KEV Catalog",
    "epss_exploit_score": "FIRST EPSS Score",
    "osv_dev_vulns": "OSV.dev Vulnerabilities",
    "circl_cve_details": "CIRCL CVE Search",
    "nvd_nist_cve": "NIST NVD CVE",
    "ghsa_advisories": "GitHub Security Advisories",
    "ubuntu_cve_tracker": "Ubuntu CVE Tracker",
    "redhat_security_cve": "Red Hat Security CVE",
    "debian_security_pkg": "Debian Security Tracker",
    "exploitdb_gitlab_csv": "Exploit-DB",
    "nuclei_cves_json": "Nuclei CVE Templates",
    "greynoise_community_ip": "GreyNoise Community",
    "pulsedive_indicator": "Pulsedive",
    "urlscan_ip_search": "urlscan.io IP Search",
    "threatview_c2_feed": "ThreatView C2 Feed",
    "ipsum_threat_score": "IPsum Threat Score",
    "firehol_level1": "FireHOL Level 1",
    "dshield_isc_ip": "SANS DShield IP",
    "dshield_port_info": "SANS DShield Port",
    "hibp_pwned_password_prefix": "HIBP Pwned Passwords",
    "pypi_package_meta": "PyPI Package Metadata",
    "pypistats_downloads": "PyPI Stats",
    "npm_package_meta": "npm Package Metadata",
    "crates_package_meta": "crates.io Package",
    "rubygems_gem_meta": "RubyGems Metadata",
    "packagist_composer_pkg": "Packagist Composer",
    "nuget_package_search": "NuGet Registry",
    "maven_central_search": "Maven Central",
    "go_proxy_module": "Go Module Proxy",
    "pub_dev_flutter_pkg": "pub.dev Flutter",
    "hex_pm_elixir_pkg": "Hex.pm Elixir",
    "conda_anaconda_user": "Anaconda Cloud",
    "dockerhub_repos_list": "Docker Hub Repositories",
    "azure_blob_container": "Azure Blob Container",
    "firebase_rtdb_open": "Firebase RTDB Probe",
    "sec_edgar_fulltext": "SEC EDGAR Full-Text",
    "gleif_parent_children": "GLEIF Ultimate Parent",
    "usaspending_federal_contracts": "USASpending Federal Contracts",
    "opencorporates_officers": "OpenCorporates Officers",
    "icij_offshore_leaks": "ICIJ Offshore Leaks",
    "littlesis_power_map": "LittleSis Power Map",
    "fec_campaign_contributions": "FEC Campaign Contributions",
    "propublica_nonprofits": "ProPublica Nonprofits",
    "uk_charity_commission": "UK Charity Commission",
    "brreg_norway_company": "Norway Brreg Registry",
    "fda_drug_device_recalls": "openFDA Device Recalls",
    "clinicaltrials_gov": "ClinicalTrials.gov",
    "federal_register_mentions": "US Federal Register",
    "ofac_sdn_list": "US Treasury OFAC SDN",
    "interpol_red_notices": "Interpol Red Notices",
    "bluesky_follows_graph": "Bluesky Follows Graph",
    "mastodon_statuses_rss": "Mastodon RSS Feed",
    "lemmy_user": "Lemmy.world",
    "lobsters_user": "Lobste.rs",
    "gitea_codeberg_user": "Codeberg",
    "srht_sourcehut_user": "SourceHut",
    "gumroad_creator": "Gumroad",
    "buymeacoffee_creator": "Buy Me a Coffee",
    "kofi_creator": "Ko-fi",
    "opensea_profile_meta": "OpenSea",
    "rarible_user": "Rarible",
    "farcaster_warpcast_user": "Farcaster / Warpcast",
    "lens_protocol_profile": "Lens Protocol",
    "lichess_recent_games": "Lichess Recent Games",
    "chesscom_clubs": "Chess.com Clubs",
    "steam_friends_xml": "Steam Friends XML",
    "playerdb_xbox": "Xbox Live (PlayerDB)",
    "playerdb_minecraft": "Minecraft (PlayerDB)",
    "playerdb_steam": "Steam (PlayerDB)",
    "huggingface_spaces_datasets": "Hugging Face Spaces/Datasets",
    "ubuntu_pgp_keyserver": "Ubuntu PGP Keyserver",
    "openpgp_vks_email": "OpenPGP VKS",
    "gravatar_vcard": "Gravatar vCard",
    "emailrep_lite": "EmailRep.io",
    "zippopotam_postal": "Zippopotam Postal",
    "open_elevation_gps": "Open-Elevation GPS",
    "sun_chronolocation": "Solar Chronolocation",
    "historical_weather_verify": "Open-Meteo Historical Weather",
    "adsbdb_aircraft_hex": "ADSBdb Aircraft",
    "adsbdb_callsign": "ADSBdb Callsign",
    "ham_radio_callsign": "FCC Ham Radio Callook",
    "peeringdb_ixp": "PeeringDB IXPs",
    "ripe_atlas_probes": "RIPE Atlas Probes",
    "itunes_podcast_mentions": "Apple Podcasts",
    "youtube_oembed_video": "YouTube Video oEmbed",
    "wayback_leaked_pdfs": "Wayback Leaked PDFs",
    "wayback_exposed_env_git": "Wayback Exposed .env/.git",
    "subresource_integrity_js": "External Script Domains",
    "dns_wildcard_detection": "DNS Wildcard Detection",
    "dns_zone_transfer_axfr": "DNS AXFR Zone Transfer",
    "tls_cipher_protocol": "TLS Cipher & Protocol",
    "github_readme_links": "GitHub Profile README",
    "gitlab_snippets_public": "GitLab Public Projects",
    "npm_author_email_search": "npm Author Email Search",
    "pypi_author_email_search": "PyPI Maintainer Search",
    "wikidata_sparql_person": "Wikidata SPARQL",
    "open_meteo_geocoding": "Open-Meteo Geocoding",
    "restcountries_info": "REST Countries",
    "image_ela_tamper_check": "Image ELA Tamper Check",
    "supabase_auth_health": "Supabase Auth Health",
    # Deep Email & Phone OSINT (email_phone_deep.py)
    "protonmail_pks_timestamp": "ProtonMail PGP Timestamp",
    "github_commit_email_search": "GitHub Commit Email Search",
    "github_user_email_search": "GitHub User Email Search",
    "microsoft_account_exists": "Microsoft / Skype / Xbox Account",
    "spotify_email_registered": "Spotify Registered Account",
    "duolingo_email_registered": "Duolingo Profile",
    "gravatar_full_profile": "Gravatar Full Profile & vCard",
    "pgp_keyservers_email": "PGP Keyservers (Ubuntu / OpenPGP)",
    "email_dork_footprints": "Email Web Dork Footprints",
    "email_username_pivots": "Email Username Pivots",
    "phone_telecom_intel": "Telecom Carrier & Geolocation",
    "telegram_phone_preview": "Telegram Public Phone Preview",
    "whatsapp_clicktochat_meta": "WhatsApp Click-to-Chat Metadata",
    "microsoft_phone_account": "Microsoft / Skype Phone Account",
    "phone_format_dorks": "Phone Format Web Dorks",
    "tellows_caller_lookup": "Tellows Caller Reputation",
    "shouldianswer_lookup": "ShouldIAnswer Caller Reputation",
    "whocallsme_lookup": "WhoCallsMe Caller Reports",
}


def _format_batch_01_matches(
    results: list[dict],
    query: str,
    task_id: str | None = None,
    source_engine: str = "Free Batch 01",
) -> list[dict]:
    """Convert normalized free_batch_01 outputs into KeryxOSINT match cards."""

    matches = []
    for item in results or []:
        if not isinstance(item, dict):
            continue
        mod = str(item.get("module") or "free_batch_01")
        platform = _BATCH_01_PLATFORM_NAMES.get(mod, mod.replace("_", " ").title())
        data = dict(item["data"]) if isinstance(item.get("data"), dict) else {}
        status = response_status(item)
        outcome = batch_outcome(item)
        if task_id:
            _record_telemetry(task_id, platform, source_engine, outcome, str(item.get("error") or outcome))
        if outcome != "success":
            continue

        raw_avatar = next(
            (data.get(k) for k in ("avatar_url", "avatar", "thumbnailUrl", "profile_image") if data.get(k)),
            None,
        )
        avatar = raw_avatar if is_valid_avatar(raw_avatar) else None
        raw_banner = data.get("banner") or data.get("header")
        banner = raw_banner if is_valid_banner(raw_banner) else None

        if mod in ("github_patch_emails", "html_emails") and data.get("emails"):
            data.setdefault("email", data["emails"][0])

        matches.append({
            "platform": platform,
            "category": item.get("category") or "OSINT",
            "url": item.get("url") or "#",
            "http_status": status,
            "module": mod,
            "evidence_id": make_evidence_id(mod, str(item.get("identifier") or query), item.get("url")),
            "observed_at": item.get("observed_at"),
            "collector_version": item.get("collector_version"),
            "evidence_type": item.get("evidence_type") or "direct_observation",
            "avatar": avatar,
            "avatars": [avatar] if avatar else [],
            "banner": banner,
            "banners": [banner] if banner else [],
            "ids_data": data,
            "source_engine": source_engine,
            "rate_limited": False,
            "pivots": extract_pivots(data, query),
        })
    return matches


def _record_pivot_usernames(task_id: str, raw_results: list[dict], source: str = "Deep OSINT") -> list[str]:
    """Extract pivot_usernames from module data and queue them as handle pivots for Deep/Dark scans."""
    collected: list[str] = []
    for item in raw_results or []:
        if not isinstance(item, dict) or not item.get("found"):
            continue
        data = item.get("data") or {}
        if isinstance(data, dict):
            for uname in data.get("pivot_usernames") or []:
                u_clean = str(uname).strip().lstrip("@")
                if u_clean and u_clean not in collected:
                    collected.append(u_clean)
    if not collected or not task_id:
        return collected

    with task_store_lock:
        task = task_store.get(task_id)
        if not task or task.get("state") == "REVOKED":
            return collected
        res = task.setdefault("result", {})
        pivots = res.setdefault("extracted_pivots", [])
        del_obj = res.setdefault("discovered_emails_and_links", {"emails": [], "links": [], "handles": []})
        handles = del_obj.setdefault("handles", [])
        for h in collected:
            if not any(isinstance(p, dict) and p.get("type") == "handle" and str(p.get("value", "")).lower() == h.lower() for p in pivots):
                pivots.append({"type": "handle", "value": h, "source": source})
            if h not in handles:
                handles.append(h)
    return collected


def _collect_harvester_inputs(res: dict) -> tuple[list[str], list[str], list[str]]:
    """Gather seed emails, discovered URLs, and bio texts from current scan state."""
    seeds: list[str] = list(res.get("registered_emails", []))
    seeds.extend((res.get("discovered_emails_and_links") or {}).get("emails", []))
    seeds.extend((res.get("git_forensics") or {}).get("hidden_personal_emails", []))
    urls: list[str] = list((res.get("discovered_emails_and_links") or {}).get("links", []))
    bios: list[str] = []
    for m in res.get("matches", []):
        if not isinstance(m, dict):
            continue
        if m.get("url"):
            urls.append(m["url"])
        ids = m.get("ids_data") or {}
        if isinstance(ids, dict):
            for k in ("email", "recovery_email", "linked_email", "emailrecovery"):
                if ids.get(k):
                    seeds.append(str(ids[k]))
            for k in ("bio", "headline", "summary", "about", "public_description", "description"):
                if ids.get(k):
                    bios.append(str(ids[k]))
    return (
        list(dict.fromkeys(s for s in seeds if s)),
        list(dict.fromkeys(u for u in urls if u and str(u).startswith("http"))),
        list(dict.fromkeys(b for b in bios if b)),
    )


def _integrate_harvested_emails(
    task_id: str,
    res: dict,
    harvest_out: dict,
    new_matches: list[dict],
    query: str,
    source_tag: str,
) -> None:
    """Persist harvested emails into state, emit Discovered Email cards, and add recursive pivot matches."""
    if not isinstance(harvest_out, dict):
        return
    reg = res.setdefault("registered_emails", [])
    del_obj = res.setdefault("discovered_emails_and_links", {"emails": [], "links": [], "handles": []})
    del_emails = del_obj.setdefault("emails", [])
    structured_list = res.setdefault("discovered_emails", [])
    pivots_list = res.setdefault("extracted_pivots", [])

    for em_obj in harvest_out.get("emails") or []:
        em = (em_obj.get("email") or "").strip().lower()
        if not em:
            continue
        if em not in reg:
            reg.append(em)
        if em not in del_emails:
            del_emails.append(em)

        existing_struct = next((x for x in structured_list if isinstance(x, dict) and x.get("email") == em), None)
        if existing_struct:
            existing_struct["confidence"] = max(existing_struct.get("confidence", 0), em_obj["confidence"])
            existing_struct["sources"] = list(dict.fromkeys([*(existing_struct.get("sources") or []), *(em_obj.get("sources") or [])]))
            if em_obj.get("pivots"):
                existing_struct["pivots"] = em_obj["pivots"]
        else:
            structured_list.append(em_obj)

        if not any(p.get("type") == "email" and p.get("value") == em for p in pivots_list):
            pivots_list.append({"type": "email", "value": em, "source": em_obj.get("source", source_tag), "confidence": em_obj["confidence"]})

        sources_str = ", ".join(em_obj.get("sources") or [source_tag])
        mx_str = ", ".join((em_obj.get("mx_records") or [])[:3]) or "Valid MX"
        conf = int(em_obj.get("confidence") or 70)
        new_matches.append({
            "platform": "Discovered Email",
            "category": "Discovered Email",
            "url": f"mailto:{em}",
            "title": em,
            "http_status": 200,
            "avatar": None,
            "avatars": [],
            "ids_data": {
                "email": em,
                "fullname": em,
                "source": sources_str,
                "bio": f"Verified Email ({conf}%) via {sources_str} | MX: {mx_str}",
                "mx_valid": em_obj.get("mx_valid", True),
                "mx_records": em_obj.get("mx_records") or [],
                "pgp_key_found": bool(em_obj.get("pgp_key_found")),
            },
            "source_engine": f"Email Harvester ({source_tag})",
            "harvested_confidence": conf,
            "rate_limited": False,
            "pivots": [{"label": f"email: {em}", "value": em, "type": "email"}],
        })

    pivot_results = harvest_out.get("pivot_results") or []
    if pivot_results:
        new_matches.extend(
            _format_batch_01_matches(pivot_results, query, task_id=task_id, source_engine=f"Email Pivot ({source_tag})")
        )

    for h_uname in harvest_out.get("pivot_usernames") or []:
        u_clean = str(h_uname).strip().lstrip("@")
        if not u_clean:
            continue
        if not any(isinstance(p, dict) and p.get("type") == "handle" and str(p.get("value", "")).lower() == u_clean.lower() for p in pivots_list):
            pivots_list.append({"type": "handle", "value": u_clean, "source": f"Deep Email Pivot ({source_tag})", "confidence": 80})
        handles_list = del_obj.setdefault("handles", [])
        if u_clean not in handles_list:
            handles_list.append(u_clean)

    for h_item in harvest_out.get("holehe_matches") or []:
        domain = h_item.get("domain", "")
        name = (h_item.get("name") or domain or "Registered Account").capitalize()
        em = h_item.get("email", "")
        meta = {"linked_email": em, "email": em}
        if h_item.get("emailrecovery"):
            meta["recovery_email"] = h_item["emailrecovery"]
        if h_item.get("phoneNumber"):
            meta["recovery_phone"] = h_item["phoneNumber"]
        new_matches.append({
            "platform": name,
            "category": "Registered Account",
            "url": f"https://{domain}" if domain else "#",
            "http_status": 200,
            "avatar": None,
            "avatars": [],
            "ids_data": meta,
            "source_engine": f"Holehe Pivot ({source_tag})",
            "harvested_confidence": 80,
            "rate_limited": False,
            "pivots": [],
        })


def _apply_harvested_confidence_floor(matches: list[dict]) -> None:
    """Ensure verified Email Harvester / pivot cards keep their earned confidence score."""
    for m in matches:
        floor = m.get("harvested_confidence")
        if floor and isinstance(m.get("confidence"), dict):
            if m["confidence"].get("score", 0) < floor:
                m["confidence"]["score"] = floor
                m["confidence"]["level"] = "High" if floor >= 80 else ("Medium" if floor >= 50 else "Low")


def _match_identity_key(m: dict, fallback_target: str = "") -> tuple[str, str, str]:
    ids = m.get("ids_data") if isinstance(m.get("ids_data"), dict) else {}
    mod = str(m.get("module") or m.get("platform") or "osint").strip().lower()
    ident = str(m.get("identifier") or m.get("handle") or ids.get("username") or ids.get("email") or fallback_target or "").strip().lower()
    url = str(m.get("url") or m.get("normalized_url") or "").strip()
    return (mod, ident, url)


def _get_pinned_context_and_preserve(
    task_id: str,
    target: str,
    matches: list[dict] | None = None,
) -> tuple[list[dict], dict, list[str], dict]:
    """Load persistent SQLite pinned cards, preserve them inside matches (pinned first), and extract priority selectors/keywords."""
    db_pins = get_pinned_cards(target, task_id)
    merged_pins: list[dict] = []
    seen_keys: set[tuple[str, str, str]] = set()
    seen_urls: set[str] = set()

    def _add_pin(card: dict) -> None:
        if not isinstance(card, dict):
            return
        copy_c = dict(card)
        copy_c["is_pinned"] = True
        copy_c["pinned"] = True
        copy_c["is_dismissed"] = False
        k = _match_identity_key(copy_c, target)
        u = str(copy_c.get("normalized_url") or copy_c.get("url") or "").strip()
        if k in seen_keys or (u and u != "#" and u in seen_urls):
            return
        seen_keys.add(k)
        if u and u != "#":
            seen_urls.add(u)
        merged_pins.append(copy_c)

    for p in db_pins:
        _add_pin(p)
    for m in matches or []:
        if isinstance(m, dict) and (m.get("is_pinned") or m.get("pinned")):
            _add_pin(m)

    if matches is not None:
        existing_by_key: dict[tuple[str, str, str], dict] = {}
        existing_by_url: dict[str, dict] = {}
        for m in matches:
            if not isinstance(m, dict):
                continue
            existing_by_key[_match_identity_key(m, target)] = m
            for uk in (m.get("url"), m.get("normalized_url")):
                if uk and uk != "#":
                    existing_by_url[str(uk)] = m

        for p_card in merged_pins:
            pk = _match_identity_key(p_card, target)
            pu = str(p_card.get("url") or p_card.get("normalized_url") or "")
            target_match = existing_by_key.get(pk) or (existing_by_url.get(pu) if pu and pu != "#" else None)
            if target_match is not None:
                target_match["is_pinned"] = True
                target_match["pinned"] = True
                target_match["is_dismissed"] = False
            else:
                p_copy = dict(p_card)
                if not isinstance(p_copy.get("confidence"), dict):
                    p_copy["confidence"] = {"score": 85, "level": "High", "signals": ["Analyst Pinned Evidence"]}
                matches.insert(0, p_copy)

        matches.sort(
            key=lambda m: (1 if (m.get("is_pinned") or m.get("pinned")) else 0, (m.get("confidence") or {}).get("score", 0)),
            reverse=True,
        )

    prio = extract_priority_from_pinned_cards(merged_pins)
    return merged_pins, prio["priority_selectors"], prio["priority_keywords"], prio


executor = ThreadPoolExecutor(max_workers=4)
task_store_lock = threading.RLock()
task_store = {}
task_futures = {}
TASK_RETENTION_SECONDS = 7200
MAX_ACTIVE_TASKS = 12

_db_cache = None
_db_lock = threading.Lock()
MAIGRET_DB_URL = "https://raw.githubusercontent.com/soxoj/maigret/main/maigret/resources/data.json"


def get_implemented_collector_count() -> int:
    """Count unique check_* collectors present in the source tree.

    Batch filename ranges are historical labels, so capability reporting must
    come from the implementation rather than from hard-coded range totals.
    """
    modules_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), "modules")
    names: set[str] = set()
    pattern = re.compile(r"^def\s+(check_[A-Za-z0-9_]+)\s*\(", re.MULTILINE)
    try:
        for root, _dirs, files in os.walk(modules_dir):
            for filename in files:
                if not filename.endswith(".py"):
                    continue
                path = os.path.join(root, filename)
                try:
                    with open(path, "r", encoding="utf-8") as handle:
                        names.update(pattern.findall(handle.read()))
                except (OSError, UnicodeDecodeError):
                    continue
    except OSError:
        return 0
    return len(names)


def get_scanner_capabilities() -> dict:
    """Report installed and active OSINT capabilities."""
    email_count = 0
    phone_count = 0
    user_scanner_count = 220
    if HAS_HOLEHE:
        try:
            email_count = len(holehe_funcs(holehe_import("holehe.modules")))
        except Exception:
            logger.exception("Could not enumerate Holehe modules")
    if HAS_IGNORANT:
        try:
            phone_count = len(ignorant_funcs(ignorant_import("ignorant.modules")))
        except Exception:
            logger.exception("Could not enumerate Ignorant modules")
    return {
        "username_sites_per_search": 750,
        "email_modules": email_count + user_scanner_count + 10,
        "phone_modules": phone_count + 5 + 8,
        "user_scanner_modules": user_scanner_count,
        "holehe_modules": email_count,
        "ignorant_modules": phone_count,
        "custom_india_modules": 5,
        "deep_email_osint_modules": 10,
        "deep_phone_osint_modules": 8,
        "free_batch_01_modules": 20,
        "free_batch_21_60_modules": 40,
        "free_batch_61_90_modules": 30,
        "free_batch_91_120_modules": 30,
        "free_batch_121_150_modules": 30,
        "free_batch_151_185_modules": 35,
        "free_batch_186_220_modules": 35,
        "free_batch_221_270_modules": 50,
        "free_batch_271_320_modules": 50,
        "free_batch_321_370_modules": 50,
        "free_batch_371_420_modules": 50,
        "free_batch_421_470_modules": 50,
        "free_batch_471_520_modules": 50,
        "free_batch_521_560_modules": 40,
        "free_batch_561_600_modules": 40,
        "free_batch_601_640_modules": 40,
        "free_batch_641_680_modules": 40,
        "free_batch_681_720_modules": 40,
        "free_batch_721_920_modules": 200,
        "free_batch_921_1120_modules": 200,
        "free_batch_1121_1320_modules": 200,
        "free_batch_1321_1520_modules": 200,
        "free_batch_1521_1720_modules": 200,
        "free_batch_1721_2020_modules": 300,
        "free_batch_2021_2320_modules": 300,
        "free_batch_2321_2620_modules": 300,
        "free_batch_2621_2920_modules": 300,
        "free_batch_2921_3220_modules": 300,
        "free_batch_3221_3520_modules": 300,
        "free_batch_3521_3820_modules": 300,
        "free_batch_3821_4120_modules": 300,
        "free_batch_4121_4420_modules": 300,
        "free_batch_4421_4720_modules": 300,
        "free_osint_modules_total": get_implemented_collector_count(),
        "implemented_collector_functions": get_implemented_collector_count(),
        "declared_batch_slots": 4720,
        "total_intelligence_vectors": get_total_intelligence_vectors()["total"],
        "fts5_vault_search": True,
        "stix_2_1_export": True,
        "hollowboat_pdf_dossier": True,
        "recursive_email_harvester": True,
        "local_lmstudio_analyst": True,
        "celery_redis_pipeline": True,
        "canonical_url_deduplication": True,
        "proxy_support": bool(os.getenv("KERYXOSINT_PROXY_URL")),
        "line_type_intelligence": True,
        "live_hlr_carrier_dips": True,
        "messaging_presence_checks": True,
        "entity_resolution_engine": True,
        "public_records_watchlists": True,
        "git_commit_forensics": True,
        "temporal_timezone_estimation": True,
        "visual_avatar_fingerprinting": True,
        "certificate_transparency": True,
        "persistent_sqlite_vault": True,
        "ai_about_briefing": True,
        "gravatar_lookup": True,
        "three_stage_progressive_pipeline": True,
        "all_in_one_combo_recon": True
    }


def get_maigret_database():
    """Finds and caches Maigret's bundled data.json database."""
    global _db_cache
    with _db_lock:
        if _db_cache is None:
            db = MaigretDatabase()
            pkg_dir = os.path.dirname(os.path.abspath(maigret.__file__))
            db_path = os.path.join(pkg_dir, "resources", "data.json")
            if os.path.exists(db_path):
                logger.info(f"Loading Maigret database from: {db_path}")
                db.load_from_path(db_path)
            else:
                logger.warning("Local data.json not found, fetching from GitHub...")
                db.load_from_http(MAIGRET_DB_URL)
            logger.info(f"Database loaded with {len(db.sites)} total sites.")
            _db_cache = db
        return _db_cache


def detect_identifier_type(query: str) -> str:
    """Auto-detects whether input is an email, phone number, domain, or username."""
    q = query.strip()
    if re.match(r"^[^@\s]+@[^@\s]+\.[^@\s]+$", q):
        return "email"
    digits_only = re.sub(r"[^\d]", "", q)
    if not re.match(r"^\d{1,3}(?:\.\d{1,3}){3}$", q) and (
        (q.startswith("+") and 7 <= len(digits_only) <= 15)
        or (10 <= len(digits_only) <= 15 and re.match(r"^[\d\s\-\(\)\+]+$", q))
    ):
        return "phone"

    # Social profile URL check -> treat as username (URL cleaner will extract handle)
    if any(s in q.lower() for s in (
        "instagram.com/", "twitter.com/", "x.com/", "github.com/",
        "linkedin.com/in/", "t.me/", "youtube.com/@", "tiktok.com/@",
        "reddit.com/user/", "pinterest.com/"
    )):
        return "username"

    # Domain check
    dom_candidate = normalize_domain_input(q)
    if not q.startswith("@") and re.match(r"^(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}$", dom_candidate):
        return "domain"

    return "username"


def is_valid_avatar(url: str | None) -> bool:
    """Verifies that an image URL is a real public avatar and not a generic default placeholder or stock photo."""
    if not url or not isinstance(url, str) or not url.startswith("http"):
        return False
    lower = url.lower()
    if any(p in lower for p in ("unknown.png", "default", "placeholder", "identicon", "d=404", "unsplash.com", "blank.gif", "avatar_default")):
        return False
    return True


def is_valid_banner(url: str | None) -> bool:
    """Verifies that a banner image URL is a genuine platform banner and not a stock photo."""
    if not url or not isinstance(url, str) or not url.startswith("http"):
        return False
    lower = url.lower()
    if any(p in lower for p in ("unsplash.com", "placeholder", "default")):
        return False
    return True


def extract_avatar_urls(ids_data: dict) -> list[str]:
    found = []
    image_terms = ("avatar", "image", "photo", "picture", "profile_pic", "icon")

    def walk(value, image_context=False):
        if isinstance(value, dict):
            for key, child in value.items():
                walk(child, image_context or any(term in str(key).lower() for term in image_terms))
        elif isinstance(value, (list, tuple)):
            for child in value:
                walk(child, image_context)
        elif image_context and isinstance(value, str) and value.startswith(("http://", "https://")):
            if value not in found and is_valid_avatar(value):
                found.append(value)

    walk(ids_data)
    return found


def extract_avatar_url(ids_data: dict) -> str | None:
    images = extract_avatar_urls(ids_data)
    return images[0] if images else None


def resolve_profile_url(result: dict, site, username: str) -> str:
    candidate = result.get("url_user") or ""
    parsed = urlparse(candidate)
    path = parsed.path.strip("/")
    if parsed.scheme in ("http", "https") and parsed.netloc and path:
        return candidate
    template = getattr(site, "url", "") if site else ""
    if isinstance(template, str) and "{username}" in template:
        return template.replace("{username}", username)
    return candidate


def extract_pivots(ids_data: dict, current_query: str) -> list[dict]:
    pivots = []
    if not isinstance(ids_data, dict):
        return pivots
    pivot_keys = ("username", "twitter", "instagram", "github", "telegram", "reddit", "email", "fullname", "name")
    for k, v in ids_data.items():
        if k.lower() in pivot_keys and isinstance(v, str):
            clean_v = v.strip().lstrip("@")
            if clean_v and clean_v.lower() != current_query.lower() and len(clean_v) < 50:
                p_type = "email" if "@" in clean_v else "username"
                pivots.append({"label": f"{k}: {clean_v}", "value": clean_v, "type": p_type})
    return pivots


def harvest_bio_pivots(matches: list[dict], current_query: str) -> list[dict]:
    """Bio & Metadata Harvester: Collects secondary handles, organizations, keywords,

    exposed emails and custom domains across all discovered profiles for deep pivoting.
    """
    pivots = []
    seen = {current_query.lower(), re.sub(r"\s+", "", current_query).lower()}

    for m in matches:
        platform = m.get("platform", "Platform")
        ids = m.get("ids_data") or {}

        # 1. Company / Organization / Project
        for k in ("company", "organization", "project"):
            comp = ids.get(k)
            if isinstance(comp, str) and 1 < len(comp.strip()) < 60:
                clean_comp = comp.strip().lstrip("@")
                if clean_comp.lower() not in seen:
                    seen.add(clean_comp.lower())
                    pivots.append({"type": "company", "value": clean_comp, "source": platform})
                    pivots.append({"type": "keyword", "value": f"{clean_comp} github", "source": platform})
                    pivots.append({"type": "keyword", "value": f"{clean_comp} developer", "source": platform})

        # 2. Role / Headline keywords
        for k in ("role", "headline", "title"):
            role = ids.get(k)
            if isinstance(role, str) and 2 < len(role.strip()) < 50:
                clean_role = role.strip()
                pivots.append({"type": "keyword", "value": f"{current_query} {clean_role}", "source": platform})

        # 3. Secondary handles in bio/headline/about/details
        bio_text = " ".join([str(ids.get(k, "")) for k in ("bio", "about", "details", "headline", "note", "description")])
        for h in re.findall(r"@([A-Za-z0-9_.-]{3,30})", bio_text):
            h_clean = h.strip().lstrip("@").rstrip(".")
            if h_clean.lower() not in seen and not h_clean.endswith((".com", ".net", ".org", ".io")):
                seen.add(h_clean.lower())
                pivots.append({"type": "handle", "value": h_clean, "source": platform})

        # 4. Exposed emails
        for em in re.findall(r"[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+", bio_text):
            em_clean = em.lower().strip()
            if em_clean not in seen:
                seen.add(em_clean)
                pivots.append({"type": "email", "value": em_clean, "source": platform})

        # 5. Domains / custom blogs
        for k in ("blog", "website", "url", "link"):
            blog = ids.get(k)
            if isinstance(blog, str) and blog.startswith("http"):
                dom = urlparse(blog).netloc.lower()
                if dom and dom not in seen and not any(p in dom for p in ("github.com", "google.com", "twitter.com", "x.com", "instagram.com", "facebook.com", "linkedin.com")):
                    seen.add(dom)
                    pivots.append({"type": "domain", "value": dom, "source": platform})

    return pivots


def _record_telemetry(task_id: str, platform: str, engine: str, status_type: str, reason: str = ""):
    with task_store_lock:
        task = task_store.get(task_id)
        if not task:
            return
        res = task["result"]
        telem = res.setdefault("source_telemetry", {
            "total_checked": 0,
            "successful_checks": 0,
            "rate_limited_checks": 0,
            "blocked_checks": 0,
            "rate_limited_sources": [],
            "blocked_sources": []
        })
        if status_type in ("error", "unavailable", "inconclusive", "empty", "success"):
            key = "successful_checks" if status_type == "success" else f"{status_type}_checks"
            telem[key] = telem.get(key, 0) + 1
        elif status_type == "rate_limited":
            telem["rate_limited_checks"] += 1
            if len(telem["rate_limited_sources"]) < 80:
                telem["rate_limited_sources"].append({"platform": platform, "engine": engine, "reason": reason})
        elif status_type == "blocked":
            telem["blocked_checks"] += 1
            if len(telem["blocked_sources"]) < 80:
                telem["blocked_sources"].append({"platform": platform, "engine": engine, "reason": reason})


def _update_progress(
    task_id: str,
    status_msg: str,
    new_matches: list,
    checked_increment: int = 0,
    telecom_data: dict = None,
    messaging_data: list = None,
    public_data: dict = None
):
    with task_store_lock:
        task = task_store.get(task_id)
        if not task or task["state"] == "REVOKED":
            return
        task["status"] = status_msg
        res = task["result"]
        res["total_checked"] += checked_increment
        telem = res.setdefault("source_telemetry", {
            "total_checked": 0,
            "successful_checks": 0,
            "rate_limited_checks": 0,
            "blocked_checks": 0,
            "rate_limited_sources": [],
            "blocked_sources": []
        })
        telem["total_checked"] += checked_increment

        if telecom_data:
            res["telecom_intelligence"] = telecom_data
        if messaging_data:
            res["messaging_presence"].extend(messaging_data)
        if public_data:
            for k, v in public_data.items():
                if v:
                    res["public_records"][k] = v

        for m in new_matches:
            # ERR-03: Filter rate-limited and blocked entries into Source Telemetry instead of polluting match cards
            if m.get("rate_limited") or m.get("source_status") in ("rate_limited", "blocked") or m.get("http_status") in (429, 403):
                plat = m.get("platform", "Unknown")
                eng = m.get("source_engine", "Module")
                reason = m.get("ids_data", {}).get("note") or f"HTTP {m.get('http_status', 429)}"
                outcome = "blocked" if m.get("http_status") == 403 or m.get("source_status") == "blocked" else "rate_limited"
                _record_telemetry(task_id, plat, eng, outcome, reason)
                continue
            if not usable_card(m):
                continue

            raw_url = m.get("url") or ""
            norm_url = normalize_profile_url(raw_url) if raw_url else ""
            m["normalized_url"] = norm_url

            if "confidence" not in m:
                m["confidence"] = calculate_confidence_score(
                    m, task["query"], res["matches"], about_briefing=res.get("about_briefing")
                )

            p_sel = res.get("priority_selectors")
            p_kws = res.get("priority_keywords")
            if p_sel or p_kws:
                apply_pinned_corroboration_boost([m], p_sel, p_kws)

            # Filter out matches below 15% visibility threshold (unless pinned)
            if not (m.get("is_pinned") or m.get("pinned")) and m["confidence"]["score"] < 15:
                continue

            # Enforce SADD deduplication set in Redis / In-memory manager
            is_new = check_and_add_result(task_id, norm_url) if norm_url else True

            if is_new:
                match_str = f"{m.get('platform')}|{norm_url or raw_url}|{json.dumps(m.get('ids_data', {}), sort_keys=True)}"
                m["evidence_hash"] = compute_sha256(match_str)
                res["matches"].append(m)
            else:
                # Merge secondary source data and recovered hints into existing card
                for existing in res["matches"]:
                    if existing.get("normalized_url") == norm_url:
                        merge_result_metadata(existing, m)
                        break

            images = m.get("avatars") or ([m["avatar"]] if m.get("avatar") else [])
            for image_url in images:
                if image_url and is_valid_avatar(image_url):
                    if not any(a.get("avatar") == image_url for a in res["avatars"]):
                        res["avatars"].append({
                            "platform": m["platform"],
                            "avatar": image_url,
                            "url": m["url"]
                        })
            banners = m.get("banners") or ([m["banner"]] if m.get("banner") else [])
            for b_url in banners:
                if b_url and is_valid_banner(b_url):
                    if not any(b.get("banner") == b_url for b in res["banners"]):
                        res["banners"].append({
                            "platform": m["platform"],
                            "banner": b_url,
                            "url": m["url"]
                        })
            ids = m.get("ids_data") or {}
            for k in ("email", "recovery_email", "linked_email", "emailrecovery"):
                em = ids.get(k)
                if em and isinstance(em, str) and "@" in em and em not in res.get("registered_emails", []):
                    res["registered_emails"].append(em)

        # Sort matches strictly by confidence score descending (100% down to 15%)
        res["matches"].sort(key=lambda x: x.get("confidence", {}).get("score", 0), reverse=True)
        res["total_found"] = len(res["matches"])

        # Live entity resolution
        res["identity_dossier"] = resolve_entities(
            res["matches"], task["query"], task["scan_type"], about_briefing=res.get("about_briefing")
        )


def _is_revoked(task_id: str) -> bool:
    with task_store_lock:
        return task_store.get(task_id, {}).get("state") == "REVOKED"


def _purge_expired_tasks_locked(now: float) -> None:
    terminal_states = {"SUCCESS", "FAILURE", "REVOKED"}
    expired = []
    for task_id, task in task_store.items():
        future = task_futures.get(task_id)
        finished_at = task.get("finished_at")
        if task.get("state") not in terminal_states or finished_at is None:
            continue
        if task.get("state") == "REVOKED" and future is not None and not future.done():
            continue
        if now - finished_at >= TASK_RETENTION_SECONDS:
            expired.append(task_id)
    for task_id in expired:
        task_store.pop(task_id, None)
        task_futures.pop(task_id, None)


def select_username_sites(db, social_count: int = 250, total_count: int = 750) -> dict:
    ranked = db.ranked_sites_dict(top=len(db.sites))
    social = [(name, site) for name, site in ranked.items() if "social" in (site.tags or [])]
    other = [(name, site) for name, site in ranked.items() if "social" not in (site.tags or [])]

    selected = dict(social[:social_count])
    pinned_names = {
        "YouTube", "Facebook", "Instagram", "Reddit", "Twitter", "TikTok",
        "GitHub", "Telegram", "Pinterest", "Spotify", "Medium", "Twitch",
        "Amazon", "AppleDeveloper", "AppleDiscussions"
    }
    for site in db.sites:
        if site.name in pinned_names and len(selected) < total_count:
            selected[site.name] = site
    for name, site in other:
        if len(selected) >= total_count:
            break
        selected.setdefault(name, site)
    return selected


# ==============================================================================
# 1. USERNAME RECONNAISSANCE ENGINE (WITH SPACED FULL-NAME PERMUTATIONS)
# ==============================================================================
def _scan_username(task_id: str, raw_query: str):
    raw_clean = raw_query.strip().lstrip("@")
    username = re.sub(r"\s+", "", raw_clean)
    db = get_maigret_database()

    # Generate primary handle permutations if input contains whitespace
    permutations = [username]
    if " " in raw_clean:
        p_flat = re.sub(r"[\s._-]+", "", raw_clean).lower()
        p_dot = re.sub(r"[\s._-]+", ".", raw_clean).lower()
        p_under = re.sub(r"[\s._-]+", "_", raw_clean).lower()
        for p in (p_flat, p_dot, p_under):
            if p and p not in permutations:
                permutations.append(p)

    async def run_username_suite():
        _update_progress(task_id, f"Querying public records, Keybase, Git forensics & PEP watchlists for '{username}'...", [])

        # Stage A: Public Records, Git Forensics, Cryptographic Identity, Freelancer & Watchlists
        keybase_task = search_keybase_identity(username)
        github_task = search_github_developer_profile(username)
        git_forensics_task = analyze_github_commit_forensics(username)
        sanctions_task = search_opensanctions_pep(raw_clean)
        wikidata_task = search_wikidata_entities(raw_clean)
        freelancer_task = search_freelancer_profile(username)

        keybase_res, github_res, git_forensics_res, sanctions_res, wikidata_res, freelancer_res = await asyncio.gather(
            keybase_task, github_task, git_forensics_task, sanctions_task, wikidata_task, freelancer_task, return_exceptions=True
        )

        pub_dict = {
            "keybase": keybase_res if isinstance(keybase_res, dict) else None,
            "github_profile": github_res if isinstance(github_res, dict) else None,
            "freelancer_profile": freelancer_res if isinstance(freelancer_res, dict) else None,
            "sanctions_and_pep": sanctions_res if isinstance(sanctions_res, list) else [],
            "wikidata_entities": wikidata_res if isinstance(wikidata_res, list) else []
        }

        # Save git forensics into task store
        if isinstance(git_forensics_res, dict) and git_forensics_res.get("has_data"):
            with task_store_lock:
                if task_id in task_store:
                    task_store[task_id]["result"]["git_forensics"] = git_forensics_res
                    if git_forensics_res.get("activity_timestamps"):
                        task_store[task_id]["result"]["temporal_footprint"] = analyze_temporal_footprint(
                            git_forensics_res["activity_timestamps"]
                        )

        initial_hits = []
        if isinstance(keybase_res, dict):
            proofs_desc = ", ".join([f"{p.get('type')}: {p.get('handle')}" for p in keybase_res.get("verified_proofs", [])])
            initial_hits.append({
                "platform": "Keybase Identity Proofs",
                "category": "Cryptographic Identity",
                "url": keybase_res.get("keybase_url"),
                "http_status": 200,
                "avatar": None,
                "ids_data": {
                    "full_name": keybase_res.get("full_name") or "",
                    "bio": keybase_res.get("bio") or "",
                    "pgp_fingerprint": keybase_res.get("pgp_fingerprint") or "",
                    "verified_social_proofs": proofs_desc
                },
                "pivots": [{"label": f"{p.get('type')}: {p.get('handle')}", "value": p.get("handle"), "type": "username"} for p in keybase_res.get("verified_proofs", []) if p.get("handle")]
            })

        if isinstance(github_res, dict):
            gh_avatar = github_res.get("avatar_url") if is_valid_avatar(github_res.get("avatar_url")) else None
            initial_hits.append({
                "platform": "GitHub Developer Records",
                "category": "Developer Identity",
                "url": github_res.get("profile_url"),
                "http_status": 200,
                "avatar": gh_avatar,
                "avatars": [gh_avatar] if gh_avatar else [],
                "ids_data": {
                    "fullname": github_res.get("name") or "",
                    "company": github_res.get("company") or "",
                    "location": github_res.get("location") or "",
                    "email": github_res.get("email") or "",
                    "bio": github_res.get("bio") or "",
                    "public_repos": github_res.get("public_repos") or 0
                },
                "pivots": ([{"label": f"email: {github_res.get('email')}", "value": github_res.get("email"), "type": "email"}] if github_res.get("email") else [])
            })

        if isinstance(freelancer_res, dict):
            initial_hits.append(freelancer_res)

        # Part I Feature 1: Public Instagram Profile Picture Extraction & Local Caching
        try:
            proxy_url = os.getenv("KERYXOSINT_PROXY_URL", "").strip() or None
            ig_obs = await extract_instagram_profile_avatar(username, task_id, proxy=proxy_url)
            if ig_obs.source_status == "successful":
                initial_hits.append(observation_to_legacy_match(ig_obs))
            elif ig_obs.source_status in ("rate_limited", "blocked"):
                _record_telemetry(task_id, "Instagram", "OpenGraph Scraper", ig_obs.source_status, ig_obs.attributes.get("error", "Rate limited"))
        except Exception as e:
            logger.debug(f"Instagram profile extract error: {e}")

        # Permutation sweeps across platforms (for spaced names like "Alex Mercer" -> "alexmercer", "alex.mercer", "alex_mercer")
        for perm in permutations[1:]:
            try:
                fl_perm = await search_freelancer_profile(perm)
                if isinstance(fl_perm, dict) and not any(h.get("url") == fl_perm.get("url") for h in initial_hits):
                    initial_hits.append(fl_perm)
                gh_perm = await search_github_developer_profile(perm)
                if isinstance(gh_perm, dict) and not any(h.get("url") == gh_perm.get("profile_url") for h in initial_hits):
                    gh_p_av = gh_perm.get("avatar_url") if is_valid_avatar(gh_perm.get("avatar_url")) else None
                    initial_hits.append({
                        "platform": "GitHub Developer Records",
                        "category": "Developer Identity",
                        "url": gh_perm.get("profile_url"),
                        "http_status": 200,
                        "avatar": gh_p_av,
                        "avatars": [gh_p_av] if gh_p_av else [],
                        "ids_data": {
                            "fullname": gh_perm.get("name") or "",
                            "company": gh_perm.get("company") or "",
                            "location": gh_perm.get("location") or "",
                            "email": gh_perm.get("email") or "",
                            "bio": gh_perm.get("bio") or "",
                            "public_repos": gh_perm.get("public_repos") or 0
                        },
                        "pivots": []
                    })
            except Exception as e:
                logger.debug(f"Permutation search error for '{perm}': {e}")

        # Telegram public profile check
        async with httpx.AsyncClient(timeout=8.0) as client:
            for tg_h in permutations[:2]:
                try:
                    tg_res = await client.get(f"https://t.me/{tg_h}")
                    if tg_res.status_code == 200 and "tgme_page_title" in tg_res.text and "If you have Telegram" in tg_res.text:
                        initial_hits.append({
                            "platform": "Telegram Public Handle",
                            "category": "Messaging",
                            "url": f"https://t.me/{tg_h}",
                            "http_status": 200,
                            "avatar": None,
                            "ids_data": {"telegram_username": f"@{tg_h}"},
                            "pivots": []
                        })
                except Exception:
                    pass

        # Stage A.5: Keyword & Entity Graph Pivoting
        discovered_pivots = []
        known_handles = {p.lower() for p in permutations}

        if isinstance(github_res, dict):
            comp = (github_res.get("company") or "").strip().lstrip("@")
            if comp and len(comp) > 1:
                discovered_pivots.append({"query": f"{comp} company", "type": "company", "value": comp})
                if comp.lower() not in known_handles:
                    discovered_pivots.append({"query": comp, "type": "handle", "value": comp})
            name_val = github_res.get("name")
            if name_val and name_val.lower() != username.lower():
                discovered_pivots.append({"query": name_val, "type": "name", "value": name_val})
            gh_bio = github_res.get("bio") or ""
            for h in re.findall(r"@([A-Za-z0-9_]+)", gh_bio):
                h_clean = h.strip().lower()
                if h_clean and h_clean not in known_handles:
                    known_handles.add(h_clean)
                    discovered_pivots.append({"query": h_clean, "type": "handle", "value": h_clean})

        if isinstance(freelancer_res, dict):
            f_ids = freelancer_res.get("ids_data", {})
            if f_ids.get("role"):
                discovered_pivots.append({"query": f"{username} {f_ids['role']}", "type": "keyword", "value": f_ids["role"]})
            if f_ids.get("location"):
                discovered_pivots.append({"query": f"{username} {f_ids['location']}", "type": "location", "value": f_ids["location"]})

        # Execute recursive pivots and snippet harvesting
        for pivot in discovered_pivots[:5]:
            _update_progress(task_id, f"Connecting the dots: pivoting on {pivot['type']} '{pivot['value']}'...", [])

            if pivot["type"] == "handle":
                h_val = pivot["value"]
                if not any(h.get("platform") == "Freelancer" and h_val in h.get("url", "").lower() for h in initial_hits):
                    fl_extra = await search_freelancer_profile(h_val)
                    if isinstance(fl_extra, dict):
                        initial_hits.append(fl_extra)
                if not any(h.get("platform") == "GitHub Developer Records" and h_val in h.get("url", "").lower() for h in initial_hits):
                    gh_extra = await search_github_developer_profile(h_val)
                    if isinstance(gh_extra, dict):
                        gh_extra_av = gh_extra.get("avatar_url") if is_valid_avatar(gh_extra.get("avatar_url")) else None
                        initial_hits.append({
                            "platform": "GitHub Developer Records",
                            "category": "Developer Identity",
                            "url": gh_extra.get("profile_url"),
                            "http_status": 200,
                            "avatar": gh_extra_av,
                            "avatars": [gh_extra_av] if gh_extra_av else [],
                            "ids_data": {
                                "fullname": gh_extra.get("name") or "",
                                "company": gh_extra.get("company") or "",
                                "location": gh_extra.get("location") or "",
                                "email": gh_extra.get("email") or "",
                                "bio": gh_extra.get("bio") or "",
                                "public_repos": gh_extra.get("public_repos") or 0
                            },
                            "pivots": []
                        })

            try:
                snips, cits, disc_profs = await fetch_web_search_intelligence(pivot["query"])
                for p in disc_profs:
                    p_url = p.get("url", "")
                    if p_url and not any(h.get("url") == p_url for h in initial_hits):
                        initial_hits.append({
                            "platform": p["platform"],
                            "category": p.get("category", "Public Profile"),
                            "url": p_url,
                            "http_status": 200,
                            "avatar": None,
                            "avatars": [],
                            "banner": None,
                            "banners": [],
                            "ids_data": {
                                "title": p.get("title", ""),
                                "bio": p.get("snippet", ""),
                                "connected_via": f"Pivot from {pivot['type']}: {pivot['value']}"
                            },
                            "pivots": []
                        })
            except Exception as e:
                logger.debug(f"Pivot search failed for {pivot['query']}: {e}")

        _update_progress(
            task_id,
            f"Public records resolved ({len(initial_hits)} identities found). Beginning Maigret site batches...",
            initial_hits,
            checked_increment=len(initial_hits) + 4,
            public_data=pub_dict
        )

        if _is_revoked(task_id):
            return

        # Stage A.6: Free OSINT Modules (Batches 1-150 via run_all_free_modules)
        try:
            _update_progress(task_id, f"Running Free OSINT API checks across batches 1-150 for '{username}'...", [])
            free_raw = await asyncio.to_thread(run_all_free_modules, "username", username)
            free_matches = _format_batch_01_matches(free_raw, username, task_id=task_id, source_engine="Free OSINT Modules")
            _update_progress(
                task_id,
                f"Free OSINT API checks complete: {len(free_matches)} accounts/artifacts found.",
                free_matches,
                checked_increment=len(free_raw),
            )
        except Exception as e:
            logger.warning(f"Free OSINT username error: {e}")

        if _is_revoked(task_id):
            return

        # Stage B: Maigret Site Batches
        all_sites_dict = select_username_sites(db)
        site_items = list(all_sites_dict.items())
        total_sites = len(site_items)
        batch_size = 150

        proxy_url = os.getenv("KERYXOSINT_PROXY_URL", "").strip() or None

        for i in range(0, total_sites, batch_size):
            if _is_revoked(task_id):
                return
            batch = dict(site_items[i:i + batch_size])
            batch_end = min(i + batch_size, total_sites)
            _update_progress(
                task_id,
                f"Scanning platforms {i + 1}–{batch_end} of {total_sites} for '{username}'...",
                []
            )

            raw_results = await maigret_search(
                username=username,
                site_dict=batch,
                logger=logger,
                proxy=proxy_url,
                timeout=15,
                is_parsing_enabled=True,
                no_progressbar=True
            )

            batch_matches = []
            for site_name, result in raw_results.items():
                if not isinstance(result, dict):
                    continue
                status = result.get("status")
                is_claimed = False
                if hasattr(status, "is_found"):
                    is_claimed = status.is_found()
                elif hasattr(status, "status"):
                    is_claimed = str(status.status).upper().endswith("CLAIMED")

                http_code = result.get("http_status") or 200
                is_rate_limited = http_code in (429, 403)

                if is_claimed:
                    ids_data = result.get("ids_data") or {}
                    avatars = extract_avatar_urls(ids_data)
                    avatar = avatars[0] if avatars else None
                    pivots = extract_pivots(ids_data, username)
                    profile_url = resolve_profile_url(result, batch.get(site_name), username)
                    batch_matches.append({
                        "platform": site_name,
                        "category": "Profile",
                        "url": profile_url,
                        "http_status": http_code,
                        "avatar": avatar,
                        "avatars": avatars,
                        "ids_data": ids_data,
                        "source_engine": "Maigret",
                        "rate_limited": is_rate_limited,
                        "pivots": pivots
                    })
                elif is_rate_limited:
                    _record_telemetry(task_id, site_name, "Maigret", "rate_limited", f"HTTP {http_code} WAF / Rate limited")

            with task_store_lock:
                cur_checked = int((task_store.get(task_id) or {}).get("result", {}).get("total_checked", 0))
            current_vectors = cur_checked + len(batch)
            _update_progress(
                task_id,
                f"{current_vectors} checks recorded...",
                batch_matches,
                checked_increment=len(batch)
            )

    asyncio.run(run_username_suite())


# ==============================================================================
# 2. EMAIL RECONNAISSANCE ENGINE
# ==============================================================================
def _scan_email(task_id: str, email: str):
    email_clean = email.strip().lower()
    email_hash = hashlib.md5(email_clean.encode("utf-8")).hexdigest()
    user_part = email_clean.split("@")[0]

    async def run_email_checks():
        async with httpx.AsyncClient(timeout=12.0, follow_redirects=True) as client:
            _update_progress(task_id, f"Checking Gravatar, Certificate Transparency & watchlists for '{email_clean}'...", [])

            sanctions_task = search_opensanctions_pep(user_part)
            ct_task = query_certificate_transparency(email_clean)
            sanctions_res, ct_res = await asyncio.gather(sanctions_task, ct_task, return_exceptions=True)

            pub_dict = {
                "sanctions_and_pep": sanctions_res if isinstance(sanctions_res, list) else []
            }

            if isinstance(ct_res, dict) and ct_res.get("has_data"):
                with task_store_lock:
                    if task_id in task_store:
                        task_store[task_id]["result"]["cert_transparency"] = ct_res

            # Stage A: Gravatar Profile & Avatar Lookup
            gravatar_matches = []
            avatar_url = f"https://www.gravatar.com/avatar/{email_hash}?s=400&d=404"
            try:
                av_res = await client.get(avatar_url)
                has_avatar = av_res.status_code == 200
            except Exception:
                has_avatar = False

            try:
                prof_res = await client.get(f"https://en.gravatar.com/{email_hash}.json")
                if prof_res.status_code == 200:
                    entry = prof_res.json().get("entry", [{}])[0]
                    display_name = entry.get("displayName", "")
                    pref_user = entry.get("preferredUsername", "")
                    about = entry.get("aboutMe", "")
                    ids_data = {
                        "display_name": display_name,
                        "preferred_username": pref_user,
                        "bio": about,
                        "location": entry.get("currentLocation", "")
                    }
                    pivots = extract_pivots(ids_data, email_clean)
                    if pref_user:
                        pivots.append({"label": f"username: {pref_user}", "value": pref_user, "type": "username"})
                    gravatar_matches.append({
                        "platform": "Gravatar / WordPress",
                        "category": "Identity & Avatar",
                        "url": entry.get("profileUrl", f"https://en.gravatar.com/{email_hash}"),
                        "http_status": 200,
                        "avatar": avatar_url if has_avatar else None,
                        "avatars": [avatar_url] if has_avatar else [],
                        "ids_data": {k: v for k, v in ids_data.items() if v},
                        "pivots": pivots
                    })
                elif has_avatar:
                    gravatar_matches.append({
                        "platform": "Gravatar Avatar",
                        "category": "Avatar",
                        "url": avatar_url,
                        "http_status": 200,
                        "avatar": avatar_url,
                        "avatars": [avatar_url],
                        "ids_data": {"md5_hash": email_hash},
                        "pivots": []
                    })
            except Exception as e:
                logger.debug(f"Gravatar lookup error: {e}")

            _update_progress(
                task_id,
                "Gravatar complete. Preparing email service checks...",
                gravatar_matches,
                checked_increment=1,
                public_data=pub_dict
            )

            if _is_revoked(task_id):
                return

            proxy = os.getenv("KERYXOSINT_PROXY_URL", "").strip() or None

            # Stage B: user-scanner asynchronous discovery (220+ services)
            if HAS_USER_SCANNER:
                try:
                    _update_progress(task_id, f"Running User-Scanner checks across 220+ platforms for '{email_clean}'...", [])
                    us_results = await user_scanner_check_all(email_clean, is_email=True)
                    us_matches = []
                    for item in us_results:
                        if hasattr(item, "is_found") and item.is_found():
                            data = item.as_dict() if hasattr(item, "as_dict") else {}
                            s_name = data.get("site_name") or getattr(item, "site_name", "Unknown")
                            c_cat = data.get("category") or getattr(item, "category", "Email Account")
                            p_url = data.get("url") or getattr(item, "url", "")
                            extra = data.get("extra") or getattr(item, "extra", {})
                            is_rate = bool(data.get("status") == "Rate Limit" or (isinstance(extra, dict) and extra.get("rate_limited")))
                            us_matches.append({
                                "platform": s_name,
                                "category": c_cat or "Registered Account",
                                "url": p_url or f"https://{s_name.lower().replace(' ', '')}.com",
                                "http_status": 200,
                                "avatar": None,
                                "avatars": [],
                                "ids_data": extra if isinstance(extra, dict) else {"details": str(extra)},
                                "source_engine": "User-Scanner",
                                "rate_limited": is_rate,
                                "pivots": []
                            })
                    _update_progress(
                        task_id,
                        f"User-Scanner completed: {len(us_matches)} registrations found across {len(us_results)} services.",
                        us_matches,
                        checked_increment=len(us_results)
                    )
                except Exception as e:
                    logger.warning(f"User-Scanner execution error: {e}")

            if _is_revoked(task_id):
                return

            # Stage C: Holehe password-recovery checks (isolated trio thread)
            if HAS_HOLEHE:
                try:
                    _update_progress(task_id, f"Running Holehe password-recovery checks across 120+ platforms for '{email_clean}'...", [])
                    holehe_items = await asyncio.to_thread(run_holehe_trio, email_clean, proxy)
                    holehe_matches = []
                    for item in holehe_items:
                        domain = item.get("domain", "")
                        name = item.get("name", domain).capitalize()
                        is_rate = bool(item.get("rateLimit"))
                        if item.get("exists") is True:
                            meta = {}
                            if item.get("emailrecovery"):
                                meta["recovery_email"] = item["emailrecovery"]
                            if item.get("phoneNumber"):
                                meta["recovery_phone"] = item["phoneNumber"]
                            if item.get("others"):
                                meta["details"] = str(item["others"])
                            holehe_matches.append({
                                "platform": name,
                                "category": "Registered Account",
                                "url": f"https://{domain}" if domain else "#",
                                "http_status": 200,
                                "avatar": None,
                                "avatars": [],
                                "ids_data": meta,
                                "source_engine": "Holehe",
                                "rate_limited": is_rate,
                                "pivots": []
                            })
                        elif is_rate:
                            _record_telemetry(task_id, name, "Holehe", "rate_limited", "Password reset probe rate limited")
                    _update_progress(
                        task_id,
                        f"Holehe checks complete: {len([h for h in holehe_matches if not h.get('rate_limited')])} confirmed accounts.",
                        holehe_matches,
                        checked_increment=len(holehe_items)
                    )
                except Exception as e:
                    logger.warning(f"Holehe thread runner error: {e}")

            if _is_revoked(task_id):
                return

            # Stage D: Custom Modular Indian Platforms Checks
            try:
                _update_progress(task_id, f"Checking Indian platforms (Swiggy, Zomato, Razorpay) for '{email_clean}'...", [])
                india_items = await run_india_checks(email_clean, "email", proxy=proxy)
                india_matches = []
                for item in india_items:
                    if item.get("exists") is True:
                        india_matches.append({
                            "platform": item["site"],
                            "category": item.get("category", "Indian Platform"),
                            "url": item.get("url", "#"),
                            "http_status": 200,
                            "avatar": None,
                            "avatars": [],
                            "ids_data": item.get("extra", {}),
                            "source_engine": "Custom Indian Module",
                            "rate_limited": bool(item.get("rate_limited")),
                            "pivots": []
                        })
                    elif item.get("rate_limited") is True:
                        india_matches.append({
                            "platform": item["site"],
                            "category": item.get("category", "Indian Platform"),
                            "url": item.get("url", "#"),
                            "http_status": 429,
                            "avatar": None,
                            "avatars": [],
                            "ids_data": {"note": "Rate limited / Cloudflare challenge"},
                            "source_engine": "Custom Indian Module",
                            "rate_limited": True,
                            "pivots": []
                        })
                _update_progress(
                    task_id,
                    f"Indian platforms check complete ({len([m for m in india_matches if not m.get('rate_limited')])} confirmed).",
                    india_matches,
                    checked_increment=len(india_items)
                )
            except Exception as e:
                logger.warning(f"India modular checks error: {e}")

            if _is_revoked(task_id):
                return

            # Stage E: Free OSINT Modules + Deep Email OSINT (ProtonMail, GitHub, Microsoft, Spotify, Duolingo, Gravatar, PGP, Dorks, Pivots)
            try:
                _update_progress(task_id, f"Running Free OSINT & Deep Email reconnaissance for '{email_clean}'...", [])
                with task_store_lock:
                    _task_res = (task_store.get(task_id) or {}).get("result") or {}
                    _p_sel = _task_res.get("priority_selectors")
                    _p_kws = _task_res.get("priority_keywords")
                free_raw, deep_email_raw = await asyncio.gather(
                    asyncio.to_thread(run_all_free_modules, "email", email_clean, _p_sel, _p_kws),
                    asyncio.to_thread(run_deep_email_osint, email_clean, _p_kws),
                )
                free_matches = _format_batch_01_matches(free_raw, email_clean, task_id=task_id, source_engine="Free OSINT Modules")
                deep_matches = _format_batch_01_matches(deep_email_raw, email_clean, task_id=task_id, source_engine="Deep Email OSINT")
                _record_pivot_usernames(task_id, deep_email_raw, source="Deep Email OSINT")
                combined_email_hits = free_matches + deep_matches
                _update_progress(
                    task_id,
                    f"Email intelligence & deep OSINT complete: {len(combined_email_hits)} hits.",
                    combined_email_hits,
                    checked_increment=len(free_raw) + len(deep_email_raw),
                )
            except Exception as e:
                logger.warning(f"Free/Deep OSINT email error: {e}")

    asyncio.run(run_email_checks())


# ==============================================================================
# 3. PHONE INTELLIGENCE
# ==============================================================================
def _scan_phone(task_id: str, raw_phone: str):
    parsed_meta = parse_and_classify_phone(raw_phone)
    national_num = parsed_meta["national_number"]
    country_code = parsed_meta["raw_country_code"]
    e164 = parsed_meta["e164"]

    async def run_phone_suite():
        _update_progress(task_id, "Executing Line Type Intelligence & Live Carrier HLR Dips...", [])

        hlr_task = perform_live_hlr_lookup(parsed_meta)
        messaging_task = check_messaging_presence(parsed_meta)
        sanctions_task = search_opensanctions_pep(e164)

        hlr_data, messaging_services, sanctions_res = await asyncio.gather(
            hlr_task, messaging_task, sanctions_task, return_exceptions=True
        )

        hlr_dict = hlr_data if isinstance(hlr_data, dict) else {}
        messaging_list = messaging_services if isinstance(messaging_services, list) else []
        pub_dict = {
            "sanctions_and_pep": sanctions_res if isinstance(sanctions_res, list) else []
        }

        telecom_match = {
            "platform": f"Telecom HLR Dip: {parsed_meta['line_type']}",
            "category": "Line Type & Carrier Intelligence",
            "url": f"https://www.google.com/search?q=%22{e164}%22",
            "http_status": 200,
            "avatar": None,
            "ids_data": {
                "e164_format": e164,
                "line_type": parsed_meta["line_type"],
                "allocated_carrier": parsed_meta["allocated_carrier"],
                "current_network": hlr_dict.get("current_network", parsed_meta["allocated_carrier"]),
                "region_location": parsed_meta["region"],
                "timezones": ", ".join(parsed_meta["timezones"]),
                "fraud_risk_level": parsed_meta["risk_level"],
                "hlr_provider": hlr_dict.get("provider", "Internal Database"),
                "status_note": hlr_dict.get("status_message", "")
            },
            "pivots": []
        }

        _update_progress(
            task_id,
            "Telecom HLR resolved. Messaging presence checks active...",
            [telecom_match],
            checked_increment=1,
            telecom_data={**parsed_meta, "hlr": hlr_dict},
            messaging_data=messaging_list,
            public_data=pub_dict
        )

        proxy = os.getenv("KERYXOSINT_PROXY_URL", "").strip() or None

        # Stage B: Ignorant phone checks
        if HAS_IGNORANT and not _is_revoked(task_id):
            try:
                _update_progress(task_id, "Running Ignorant phone reconnaissance across platforms...", [])
                ignorant_items = await asyncio.to_thread(run_ignorant_trio, national_num, country_code, proxy)
                phone_hits = []
                for item in ignorant_items:
                    domain = item.get("domain", "")
                    name = item.get("name", domain).capitalize()
                    is_rate = bool(item.get("rateLimit"))
                    if item.get("exists") is True:
                        phone_hits.append({
                            "platform": name,
                            "category": "Phone Linked Account",
                            "url": f"https://{domain}" if domain else "#",
                            "http_status": 200,
                            "avatar": None,
                            "avatars": [],
                            "ids_data": {"linked_number": parsed_meta["international"]},
                            "source_engine": "Ignorant",
                            "rate_limited": is_rate,
                            "pivots": []
                        })
                    elif is_rate:
                        phone_hits.append({
                            "platform": name,
                            "category": "Phone Linked Account",
                            "url": f"https://{domain}" if domain else "#",
                            "http_status": 429,
                            "avatar": None,
                            "avatars": [],
                            "ids_data": {"note": "Rate limit / WAF protection encountered"},
                            "source_engine": "Ignorant",
                            "rate_limited": True,
                            "pivots": []
                        })
                _update_progress(
                    task_id,
                    f"Completed phone reconnaissance across {len(ignorant_items)} platforms.",
                    phone_hits,
                    checked_increment=len(ignorant_items)
                )
            except Exception as e:
                logger.warning(f"Ignorant thread runner error: {e}")

        if _is_revoked(task_id):
            return

        # Stage C: Custom Modular Indian Phone Checks
        try:
            _update_progress(task_id, "Checking Indian platforms (Swiggy, Zomato, Truecaller, Jio, Razorpay)...", [])
            india_items = await run_india_checks(e164, "phone", proxy=proxy)
            india_phone_hits = []
            for item in india_items:
                if item.get("exists") is True:
                    india_phone_hits.append({
                        "platform": item["site"],
                        "category": item.get("category", "Indian Phone Linked Account"),
                        "url": item.get("url", "#"),
                        "http_status": 200,
                        "avatar": None,
                        "avatars": [],
                        "ids_data": {**item.get("extra", {}), "e164": e164},
                        "source_engine": "Custom Indian Module",
                        "rate_limited": bool(item.get("rate_limited")),
                        "pivots": []
                    })
                elif item.get("rate_limited") is True:
                    india_phone_hits.append({
                        "platform": item["site"],
                        "category": item.get("category", "Indian Platform"),
                        "url": item.get("url", "#"),
                        "http_status": 429,
                        "avatar": None,
                        "avatars": [],
                        "ids_data": {"note": "Platform rate limit or Cloudflare challenge"},
                        "source_engine": "Custom Indian Module",
                        "rate_limited": True,
                        "pivots": []
                    })
            _update_progress(
                task_id,
                f"Indian phone verification complete ({len([p for p in india_phone_hits if not p.get('rate_limited')])} confirmed).",
                india_phone_hits,
                checked_increment=len(india_items)
            )
        except Exception as e:
            logger.warning(f"India phone checks error: {e}")

        # Stage D: Deep Phone OSINT (Telecom, Telegram, WhatsApp, Microsoft, Web Dorks, Tellows, ShouldIAnswer, WhoCallsMe)
        if not _is_revoked(task_id):
            try:
                _update_progress(task_id, "Running Deep Phone OSINT (Telegram, WhatsApp, Microsoft, Caller ID & Dorks)...", [])
                with task_store_lock:
                    _p_kws = ((task_store.get(task_id) or {}).get("result") or {}).get("priority_keywords")
                deep_phone_raw = await asyncio.to_thread(run_deep_phone_osint, e164 or raw_phone, _p_kws)
                deep_phone_hits = _format_batch_01_matches(
                    deep_phone_raw, e164 or raw_phone, task_id=task_id, source_engine="Deep Phone OSINT"
                )
                _record_pivot_usernames(task_id, deep_phone_raw, source="Deep Phone OSINT")
                _update_progress(
                    task_id,
                    f"Deep Phone OSINT complete ({len(deep_phone_hits)} intelligence hits).",
                    deep_phone_hits,
                    checked_increment=len(deep_phone_raw),
                )
            except Exception as e:
                logger.warning(f"Deep phone OSINT error: {e}")

    asyncio.run(run_phone_suite())


# ==============================================================================
# 4. ALL-IN-ONE (COMBO) MULTI-VECTOR RECONNAISSANCE ENGINE
# ==============================================================================
def _scan_combo(task_id: str, combo_targets: dict):
    """Executes multi-vector sweep across username, email, and phone number simultaneously."""
    username = (combo_targets.get("username") or "").strip()
    email = (combo_targets.get("email") or "").strip()
    phone = (combo_targets.get("phone") or "").strip()

    if username and not _is_revoked(task_id):
        _update_progress(task_id, f"Executing username surface sweep for '{username}'...", [])
        _scan_username(task_id, username)

    if email and not _is_revoked(task_id):
        _update_progress(task_id, f"Executing email intelligence sweep for '{email}'...", [])
        _scan_email(task_id, email)

    if phone and not _is_revoked(task_id):
        _update_progress(task_id, f"Executing telecom & phone footprint sweep for '{phone}'...", [])
        _scan_phone(task_id, phone)


# ==============================================================================
# 5. DOMAIN / WEBSITE RECONNAISSANCE ENGINE
# ==============================================================================
def _scan_domain(task_id: str, raw_domain: str):
    """Executes Domain/Website lookup: DNS (A, MX, TXT, NS), RDAP WHOIS, SSL subdomains, and homepage metadata."""
    proxy_cfg = os.getenv("KERYXOSINT_PROXY_URL", "").strip() or None
    domain_clean = normalize_domain_input(raw_domain)
    _update_progress(task_id, f"Querying DNS records, RDAP/WHOIS, SSL subdomains & homepage for '{domain_clean}'...", [])

    try:
        dom_data = asyncio.run(perform_domain_osint(domain_clean, proxy=proxy_cfg))
        with task_store_lock:
            if task_id in task_store:
                task_store[task_id]["result"]["domain_intelligence"] = dom_data
                hp = dom_data.get("homepage", {})
                if hp.get("og_image"):
                    task_store[task_id]["result"]["avatars"].append({
                        "platform": f"Domain Homepage ({domain_clean})",
                        "avatar": hp["og_image"],
                        "url": hp.get("final_url", f"https://{domain_clean}")
                    })
        matches = dom_data.get("matches", [])
        _update_progress(
            task_id,
            f"Domain OSINT complete: {len(matches)} infrastructure records resolved for '{domain_clean}'.",
            matches,
            checked_increment=4
        )
    except Exception as e:
        logger.exception(f"Domain scan failed for '{raw_domain}': {e}")

    if not _is_revoked(task_id):
        try:
            _update_progress(task_id, f"Running Free OSINT DNS, RDAP, CT, Threat & Web Recon checks for '{domain_clean}'...", [])
            free_raw = run_all_free_modules("domain", domain_clean)
            free_matches = _format_batch_01_matches(free_raw, domain_clean, task_id=task_id, source_engine="Free OSINT Modules")
            _update_progress(
                task_id,
                f"Free OSINT domain checks complete: {len(free_matches)} intelligence records found.",
                free_matches,
                checked_increment=len(free_raw),
            )
        except Exception as e:
            logger.warning(f"Free OSINT domain error: {e}")


def _scan_batch_21_60_target(task_id: str, target_type: str, target_value: str):
    """Execute Free OSINT Modules (1-220) for specialized OSINT vector types and free-text keywords."""
    _update_progress(task_id, f"Running Free OSINT {target_type.upper()} checks for '{target_value}'...", [])
    try:
        if target_type == "keyword":
            all_raw: list[dict] = []
            with task_store_lock:
                task_keywords = list(((task_store.get(task_id) or {}).get("result") or {}).get("priority_keywords") or [])
            keyword_targets = []
            for value in [target_value] + task_keywords:
                value = str(value).strip()
                if value and value not in keyword_targets:
                    keyword_targets.append(value)
            for keyword_target in keyword_targets[:12]:
                for sub_type in ("keyword", "company", "person"):
                    all_raw.extend(run_all_free_modules(sub_type, keyword_target))
                if " " not in keyword_target:
                    all_raw.extend(run_all_free_modules("username", keyword_target.lstrip("@")))
            matches = _format_batch_01_matches(all_raw, target_value, task_id=task_id, source_engine="Keyword Pivot")
            try:
                _, _, disc_profs = asyncio.run(fetch_web_search_intelligence(target_value))
                for p in disc_profs or []:
                    p_url = p.get("url", "")
                    if p_url:
                        matches.append({
                            "platform": p.get("platform", "Web Search"),
                            "category": p.get("category", "Public Profile"),
                            "url": p_url,
                            "http_status": 200,
                            "avatar": None,
                            "avatars": [],
                            "ids_data": {
                                "title": p.get("title", ""),
                                "bio": p.get("snippet", ""),
                                "connected_via": f"Manual Keyword: {target_value}",
                            },
                            "source_engine": "Keyword Pivot",
                            "rate_limited": False,
                            "pivots": [],
                        })
            except Exception as web_ex:
                logger.debug(f"Keyword web intelligence error: {web_ex}")
            _update_progress(
                task_id,
                f"Keyword pivot complete: {len(matches)} intelligence hits for '{target_value}'.",
                matches,
                checked_increment=len(all_raw) + 1,
            )
            return

        free_raw = run_all_free_modules(target_type, target_value)
        free_matches = _format_batch_01_matches(free_raw, target_value, task_id=task_id, source_engine="Free OSINT Modules")
        _update_progress(
            task_id,
            f"Free OSINT {target_type} sweep complete: {len(free_matches)} intelligence hits.",
            free_matches,
            checked_increment=len(free_raw),
        )
    except Exception as e:
        logger.warning(f"Free OSINT {target_type} error: {e}")


# ==============================================================================
# 6. TOP 20 ENTITY & KEYWORD EXTRACTOR (PART 1 FEATURE 2)
# ==============================================================================
KEYWORD_STOPWORDS = {
    "a", "about", "above", "after", "again", "against", "all", "am", "an", "and", "any", "are",
    "arent", "as", "at", "be", "because", "been", "before", "being", "below", "between", "both",
    "but", "by", "cant", "cannot", "could", "couldnt", "did", "didnt", "do", "does", "doesnt",
    "doing", "dont", "down", "during", "each", "few", "for", "from", "further", "had", "hadnt",
    "has", "hasnt", "have", "havent", "having", "he", "hed", "hell", "hes", "her", "here",
    "heres", "hers", "herself", "him", "himself", "his", "how", "hows", "i", "id", "ill",
    "im", "ive", "if", "in", "into", "is", "isnt", "it", "its", "itself", "lets", "me", "more",
    "most", "mustnt", "my", "myself", "no", "nor", "not", "of", "off", "on", "once", "only",
    "or", "other", "ought", "our", "ours", "ourselves", "out", "over", "own", "same", "shant",
    "she", "shed", "shell", "shes", "should", "shouldnt", "so", "some", "such", "than", "that",
    "thats", "the", "their", "theirs", "them", "themselves", "then", "there", "theres", "these",
    "they", "theyd", "theyll", "theyre", "theyve", "this", "those", "through", "to", "too",
    "under", "until", "up", "very", "was", "wasnt", "we", "wed", "well", "were", "weve",
    "werent", "what", "whats", "when", "whens", "where", "wheres", "which", "while", "who",
    "whos", "whom", "why", "whys", "with", "wont", "would", "wouldnt", "you", "youd", "youll",
    "youre", "youve", "your", "yours", "yourself", "yourselves", "official", "profile", "account",
    "user", "developer", "page", "follow", "contact", "join", "online", "welcome", "world", "view",
    "see", "like", "share", "public", "verified", "social", "media", "null", "none", "true", "false"
}


def extract_top_20_keywords(matches: list[dict], query: str, excluded: set = None) -> list[dict]:
    """Analyzes all retained matches from the parent scan (bios, headlines, companies,

    locations, repos, domains) and surfaces up to 20 ranked high-signal entities/keywords.
    """
    excluded = excluded or set()
    query_clean = query.strip().lower().lstrip("@")
    excluded_clean = {str(x).lower().lstrip("@") for x in excluded}
    excluded_clean.add(query_clean)

    scores = {}
    counts = {}
    types = {}

    for m in matches:
        ids = m.get("ids_data") or {}

        # 1. High-signal structured attributes
        for field, f_type, weight in [
            ("company", "company", 4.0),
            ("organization", "company", 4.0),
            ("role", "role", 3.5),
            ("headline", "headline", 3.0),
            ("location", "location", 2.5),
            ("blog", "domain", 2.0)
        ]:
            val = ids.get(field)
            if val and isinstance(val, str):
                v_clean = val.strip()
                v_lower = v_clean.lower().lstrip("@")
                if len(v_clean) >= 3 and v_lower not in excluded_clean and v_lower not in KEYWORD_STOPWORDS:
                    scores[v_clean] = scores.get(v_clean, 0.0) + weight
                    counts[v_clean] = counts.get(v_clean, 0) + 1
                    types[v_clean] = f_type

        # 2. Extract multi-word proper nouns or capitalized entities from bio
        bio_text = f"{ids.get('bio', '')} {ids.get('about', '')} {ids.get('details', '')}"
        cap_entities = re.findall(r"\b[A-Z][a-zA-Z0-9_]{2,}(?:\s+[A-Z][a-zA-Z0-9_]{2,})*\b", bio_text)
        for ent in cap_entities:
            ent_clean = ent.strip()
            ent_lower = ent_clean.lower()
            if ent_lower not in excluded_clean and ent_lower not in KEYWORD_STOPWORDS and len(ent_clean) >= 3:
                scores[ent_clean] = scores.get(ent_clean, 0.0) + 2.5
                counts[ent_clean] = counts.get(ent_clean, 0) + 1
                types.setdefault(ent_clean, "entity")

        # 3. Individual alphanumeric keywords & tech tags
        for w in re.findall(r"[a-zA-Z0-9_#@]{3,30}", bio_text):
            w_clean = w.lstrip("@#").strip()
            w_lower = w_clean.lower()
            if (
                len(w_clean) >= 4
                and w_lower not in KEYWORD_STOPWORDS
                and w_lower not in excluded_clean
                and not w_clean.isdigit()
            ):
                scores[w_clean] = scores.get(w_clean, 0.0) + 1.0
                counts[w_clean] = counts.get(w_clean, 0) + 1
                types.setdefault(w_clean, "keyword")

    # Rank descending by score and occurrence
    sorted_kws = sorted(scores.items(), key=lambda x: (x[1], counts.get(x[0], 1)), reverse=True)
    top_20 = []
    seen_lower = set()

    for kw, score in sorted_kws:
        kw_l = kw.lower()
        if kw_l in seen_lower or kw_l in excluded_clean:
            continue
        seen_lower.add(kw_l)
        top_20.append({
            "keyword": kw,
            "type": types.get(kw, "keyword"),
            "score": round(score, 1),
            "occurrences": counts.get(kw, 1),
            "status": "active"
        })
        if len(top_20) >= 20:
            break

    return top_20


# ==============================================================================
# STAGE 1: MAIN WORKER DISPATCHER (NON-BLOCKING INITIAL SURFACE SWEEP)
# ==============================================================================
def _run_scan_job(task_id: str, query: str, scan_type: str, combo_targets: dict = None, parent_id: str = None, discovered_via: str = None):
    with task_store_lock:
        task = task_store.get(task_id)
        if not task or task["state"] == "REVOKED":
            return
        task_store[task_id]["state"] = "STARTED"
        task_store[task_id]["status"] = f"Initializing multi-vector {scan_type} reconnaissance..."

    # Immediately advance progress to prevent UI placeholder freezing
    _update_progress(task_id, f"Initializing {scan_type.upper()} reconnaissance across intelligence vectors...", [])

    started_iso = datetime.utcnow().isoformat() + "Z"
    started_mono = monotonic()

    try:
        proxy_cfg = os.getenv("KERYXOSINT_PROXY_URL", "").strip() or None
        initial_samples = []
        extra_kws = []

        # Generate fast preseed in background worker (with 3s timeout)
        if scan_type == "username" and not _is_revoked(task_id):
            async def fast_preseed():
                samples = []
                kws = []
                try:
                    gh_task = search_github_developer_profile(query)
                    fl_task = search_freelancer_profile(query)
                    gh, fl = await asyncio.wait_for(
                        asyncio.gather(gh_task, fl_task, return_exceptions=True),
                        timeout=3.0
                    )
                except Exception:
                    return samples, kws

                if isinstance(gh, dict):
                    samples.append({**gh, "platform": "GitHub Developer Records"})
                    if gh.get("company"):
                        kws.append(gh["company"].lstrip("@"))
                    bio = gh.get("bio") or ""
                    for h in re.findall(r"@([A-Za-z0-9_]+)", bio):
                        kws.append(h)
                    for t in re.findall(r"#([A-Za-z0-9_]+)", bio):
                        kws.append(re.sub(r"([A-Z])", r" \1", t).strip())
                if isinstance(fl, dict):
                    samples.append({**fl.get("ids_data", {}), "platform": "Freelancer"})
                    f_role = fl.get("ids_data", {}).get("role")
                    if f_role:
                        kws.append(f_role)
                return samples, kws

            try:
                pre_samples, pre_kws = asyncio.run(fast_preseed())
                initial_samples = pre_samples
                extra_kws = pre_kws
            except Exception as e:
                logger.debug(f"Preseed error: {e}")

        if not _is_revoked(task_id):
            try:
                async def _timed_initial_briefing():
                    return await asyncio.wait_for(
                        generate_about_briefing(query, initial_samples, extra_kws, proxy=proxy_cfg),
                        timeout=3.5
                    )
                imm_briefing = asyncio.run(_timed_initial_briefing())
                with task_store_lock:
                    if task_id in task_store and task_store[task_id]["state"] != "REVOKED":
                        task_store[task_id]["result"]["about_briefing"] = imm_briefing
                        for p in imm_briefing.get("discovered_profiles", []):
                            cand = {
                                "platform": p["platform"],
                                "category": p.get("category", "Public Profile"),
                                "url": p["url"],
                                "http_status": 200,
                                "avatar": None,
                                "avatars": [],
                                "banner": None,
                                "banners": [],
                                "ids_data": {
                                    "title": p.get("title", ""),
                                    "bio": p.get("snippet", ""),
                                    "discovered_via": "Real-time web reconnaissance"
                                },
                                "pivots": []
                            }
                            cand["confidence"] = calculate_confidence_score(cand, query)
                            if cand["confidence"]["score"] >= 15:
                                task_store[task_id]["result"]["matches"].append(cand)
            except Exception as e:
                logger.debug(f"Initial worker briefing timeout/error: {e}")

        # Execute surface sweep based on scan vector
        if _is_revoked(task_id):
            return

        if scan_type == "email":
            _scan_email(task_id, query)
        elif scan_type == "phone":
            _scan_phone(task_id, query)
        elif scan_type == "combo":
            targets = combo_targets or (task.get("combo_targets") if task else {}) or {}
            _scan_combo(task_id, targets)
        elif scan_type == "domain":
            _scan_domain(task_id, query)
        elif scan_type in ("ip", "asn", "crypto", "company", "person", "vin", "location", "icao24", "aircraft", "vat", "url", "keyword", "hash", "image_url", "discord_invite", "cve", "package", "port", "lei", "postal", "callsign", "steam_id", "auto"):
            _scan_batch_21_60_target(task_id, scan_type, query)
        else:
            _scan_username(task_id, query)

        if _is_revoked(task_id):
            return

        # Collect Instagram Media & Highlights and Public Web Images for username searches
        if scan_type == "username" and not _is_revoked(task_id):
            try:
                ig_data = asyncio.run(collect_instagram_media(query, task_id, proxy=proxy_cfg))
                with task_store_lock:
                    if task_id in task_store:
                        task_store[task_id]["result"]["instagram_media"] = ig_data
                        if ig_data.get("profile_pic_local"):
                            task_store[task_id]["result"]["avatars"].append({
                                "platform": "Instagram",
                                "avatar": ig_data["profile_pic_local"],
                                "url": f"https://www.instagram.com/{query}/",
                                "dhash": ig_data.get("profile_pic_dhash")
                            })
            except Exception as ex:
                logger.debug(f"Instagram media collector error: {ex}")

            try:
                web_imgs = asyncio.run(search_public_web_images([query], task_id, proxy=proxy_cfg))
                with task_store_lock:
                    if task_id in task_store:
                        for w_obs in web_imgs:
                            if w_obs.source_status == "successful":
                                task_store[task_id]["result"]["web_images"].append(w_obs.attributes)
            except Exception as ex:
                logger.debug(f"Web image search error: {ex}")

        if _is_revoked(task_id):
            return

        # Prepare post-processing outside task_store_lock to prevent lock contention
        finished_mono = monotonic()
        finished_iso = datetime.utcnow().isoformat() + "Z"
        duration_ms = int((finished_mono - started_mono) * 1000)

        with task_store_lock:
            if task_store[task_id]["state"] == "REVOKED":
                return
            import copy
            res = copy.deepcopy(task_store[task_id]["result"])
            res["started_at"] = started_iso
            res["finished_at"] = finished_iso
            res["duration_ms"] = duration_ms

        # Extract extra names / emails from Git forensics if discovered
        extra_names = res.get("git_forensics", {}).get("extracted_real_names", [])
        extra_emails = res.get("git_forensics", {}).get("hidden_personal_emails", [])

        # Run Visual Avatar Fingerprinting outside lock
        if res.get("avatars") and len(res["avatars"]) >= 2 and not _is_revoked(task_id):
            try:
                avatar_matches = asyncio.run(correlate_profile_avatars(res["avatars"]))
                res["visual_fingerprints"] = avatar_matches
            except Exception as e:
                logger.debug(f"Avatar correlation error: {e}")

        # Generate comprehensive AI Target Briefing / ABOUT profile outside lock
        if not _is_revoked(task_id):
            try:
                ids_samples = [m.get("ids_data", {}) for m in res.get("matches", [])]
                extra_kws = []
                for m in res.get("matches", []):
                    ids = m.get("ids_data", {})
                    if ids.get("company") and ids["company"] not in extra_kws:
                        extra_kws.append(ids["company"])
                    if ids.get("role") and ids["role"] not in extra_kws:
                        extra_kws.append(ids["role"])
                async def _timed_final_briefing():
                    return await asyncio.wait_for(
                        generate_about_briefing(query, ids_samples, extra_kws, proxy=proxy_cfg),
                        timeout=5.0
                    )
                about_data = asyncio.run(_timed_final_briefing())
                res["about_briefing"] = about_data
            except Exception as e:
                logger.debug(f"AI briefing generation timeout/error: {e}")

        if _is_revoked(task_id):
            return

        # Dynamically re-score all profiles based on cross-profile correlation and ABOUT intelligence
        for m in res["matches"]:
            m["confidence"] = calculate_confidence_score(
                m, query, all_matches=res["matches"], about_briefing=res.get("about_briefing")
            )

        # Isolate rate-limited noise (403/429) out of matches
        res["matches"] = [
            m for m in res["matches"]
            if usable_card(m)
            and m.get("confidence", {}).get("score", 0) >= 15
        ]
        res["matches"].sort(key=lambda m: m.get("confidence", {}).get("score", 0), reverse=True)
        res["total_found"] = len(res["matches"])

        # Entity resolution pass
        res["identity_dossier"] = resolve_entities(
            res["matches"], query, scan_type,
            extra_names=extra_names,
            extra_emails=extra_emails,
            about_briefing=res.get("about_briefing")
        )

        # Bio & Metadata Harvester: Parse discovered profiles to collect pivots
        bio_pivots = harvest_all_bio_pivots(res["matches"], query, task_id)
        res["extracted_pivots"] = bio_pivots
        res["discovered_emails_and_links"] = {
            "emails": list(dict.fromkeys([p["value"] for p in bio_pivots if p.get("type") == "email"])),
            "links": list(dict.fromkeys([p["value"] for p in bio_pivots if p.get("type") == "domain"])),
            "handles": list(dict.fromkeys([p["value"] for p in bio_pivots if p.get("type") == "handle"]))
        }

        # Filter out blacklisted / excluded items across all results (Part 1 Feature 1)
        excluded = get_excluded_items(parent_id or task_id)
        res["excluded_items"] = list(excluded)
        res["matches"] = [
            m for m in res["matches"]
            if m.get("url") not in excluded and m.get("normalized_url") not in excluded and str(m.get("id", "")) not in excluded
        ]
        res["total_found"] = len(res["matches"])

        # Tag child findings with discovered_via badge (Part 1 Feature 2)
        if parent_id:
            via_tag = discovered_via or f"Pivoted from {query}"
            for m in res["matches"]:
                if not m.get("discovered_via"):
                    m["discovered_via"] = via_tag
            res["discovered_via"] = via_tag
            res["parent_id"] = parent_id

        # Extract Top 20 ranked, high-signal keywords/entities (Part 1 Feature 2)
        top_kws = extract_top_20_keywords(res["matches"], query, excluded)
        res["top_keywords"] = top_kws
        try:
            save_keyword_pivots(task_id, top_kws)
        except Exception:
            pass

        # Deep Structured Profile Extraction (~98% coverage) for top matches (Part 1 Feature 3)
        for m in res["matches"][:6]:
            m_url = m.get("url")
            if m_url and not m.get("rich_profile") and any(d in m_url.lower() for d in ("github.com", "linkedin.com", "dev.to", "medium.com", "gitlab.com", "behance.net")):
                try:
                    rp = enrich_profile_sync(m_url, timeout=3.5)
                    if rp:
                        m["rich_profile"] = rp
                        if rp.get("avatar", {}).get("local_path"):
                            m["avatar"] = rp["avatar"]["local_path"]
                        if rp.get("avatar", {}).get("dhash"):
                            m["avatar_dhash"] = rp["avatar"]["dhash"]
                except Exception as ex:
                    logger.debug(f"Profile enrichment error for {m_url}: {ex}")

        # Cross-Platform dHash Avatar Clustering (Collector #8)
        clustering = collectors.avatar_clustering.cluster_avatars(res["matches"])
        res["dhash_clusters"] = clustering.get("verified_clusters", [])

        # Interactive Entity Relationship Graph (Collector #22)
        res["entity_graph"] = collectors.entity_graph.build_entity_graph(res)

        # Merge child scan into parent scan if pivoted (Part 1 Feature 2)
        if parent_id:
            try:
                merge_child_into_parent(parent_id, res, discovered_via=discovered_via or f"Pivoted from {query}")
            except Exception as ex:
                logger.warning(f"Error merging child {task_id} into parent {parent_id}: {ex}")

        # Optional local LM Studio cross-card brief (non-blocking if offline)
        try:
            res["ai_brief"] = generate_optional_ai_brief(
                res["matches"], query, about_data=res.get("about_briefing")
            )
        except Exception as ai_ex:
            logger.debug(f"Optional LM Studio brief skipped: {ai_ex}")
            res["ai_brief"] = {"available": False, "model": None, "paragraphs": [], "context_summary": None}

        # Set 3-Stage Pipeline State: Stage 1 complete -> Next is Stage 2 (DEEP SCAN)
        res["current_stage"] = "scan"
        res["next_stage"] = "deep"

        # Generate global SHA-256 evidence integrity hash
        seal_observations(res)

        # Persist directly into SQLite Investigation Vault with execution metadata outside lock
        try:
            save_investigation(
                task_id, query, scan_type, res, "COMPLETED",
                started_at=started_iso, finished_at=finished_iso, duration_ms=duration_ms
            )
        except Exception as e:
            logger.warning(f"Could not persist investigation to database: {e}")

        # Update in-memory state cleanly inside lock
        with task_store_lock:
            if task_store[task_id]["state"] != "REVOKED":
                task_store[task_id]["state"] = "SUCCESS"
                task_store[task_id]["finished_at"] = finished_mono
                task_store[task_id]["result"] = res
                task_store[task_id]["current_stage"] = "scan"
                task_store[task_id]["next_stage"] = "deep"
                task_store[task_id]["status"] = (
                    f"Scan complete: {res['total_found']} candidate matches across {res['total_checked']} sources."
                )

        logger.info(f"[{scan_type.upper()}] Completed '{query}': {res['total_found']} found in {duration_ms}ms.")

    except Exception as e:
        logger.exception(f"Scan error for '{query}': {e}")
        with task_store_lock:
            if task_store[task_id]["state"] != "REVOKED":
                task_store[task_id]["state"] = "FAILURE"
                task_store[task_id]["finished_at"] = monotonic()
                task_store[task_id]["status"] = "Scan failed."
                task_store[task_id]["error"] = str(e)


# ==============================================================================
# STAGE 2: DEEP SCAN WORKER (ENTITY & BIO KEYWORD PIVOT SWEEP)
# ==============================================================================
def _run_deep_scan_job(task_id: str):
    with task_store_lock:
        task = task_store.get(task_id)
        if not task or task["state"] == "REVOKED":
            return
        task["state"] = "STARTED"
        task["status"] = "Executing DEEP SCAN: Entity & Bio Keyword Pivot Sweep..."
        res = task["result"]

    try:
        excluded = get_excluded_items(task_id)
        raw_pivots = res.get("extracted_pivots", [])
        pivots = [
            p for p in raw_pivots
            if str(p.get("value", "")).lower() not in excluded
            and str(p.get("value", "")).lower().lstrip("@") not in excluded
        ]
        query = task["query"]
        scan_type = task["scan_type"]
        new_matches = []

        async def execute_deep_sweep():
            nonlocal new_matches
            sweep_tasks = []

            # 1. Sweep secondary handles on GitHub, Freelancer, Keybase & Free Batch 01
            handle_pivots = [p["value"] for p in pivots if p.get("type") == "handle"][:6]
            for h in handle_pivots:
                sweep_tasks.append(search_github_developer_profile(h))
                sweep_tasks.append(search_freelancer_profile(h))
                sweep_tasks.append(search_keybase_identity(h))
            for h in handle_pivots[:3]:
                sweep_tasks.append(asyncio.to_thread(run_all_free_modules, "username", h))

            # 2. Sweep bio-harvested emails (Part I Feature 2)
            email_pivots = [p["value"] for p in pivots if p.get("type") == "email"][:4]
            for em in email_pivots:
                if not is_visited(task_id, "email", em):
                    add_visited(task_id, "email", em)
                    sweep_tasks.append(search_keybase_identity(em))
                    sweep_tasks.append(asyncio.to_thread(run_all_free_modules, "email", em))
                    sweep_tasks.append(asyncio.to_thread(run_deep_email_osint, em))

            # 3. Sweep company, domain, and role keywords
            keyword_pivots = [p["value"] for p in pivots if p.get("type") in ("company", "keyword")][:6]
            for kw in keyword_pivots:
                sweep_tasks.append(fetch_web_search_intelligence(kw))
            for comp in [p["value"] for p in pivots if p.get("type") == "company"][:2]:
                sweep_tasks.append(asyncio.to_thread(run_all_free_modules, "company", comp))
            for dom in [p["value"] for p in pivots if p.get("type") == "domain"][:2]:
                sweep_tasks.append(asyncio.to_thread(run_all_free_modules, "domain", dom))

            # 4. Contextual Public Web Image Discovery (Part I Feature 3)
            names_list = res.get("identity_dossier", {}).get("associated_names", [])
            companies_list = [p["value"] for p in pivots if p.get("type") == "company"]
            img_terms = []
            for name in names_list[:2]:
                for comp in companies_list[:2]:
                    img_terms.append(f"{name} {comp} linkedin")
            for h in handle_pivots[:2]:
                for comp in companies_list[:1]:
                    img_terms.append(f"{h} {comp}")

            known_hashes = [a["dhash"] for a in res.get("avatars", []) if isinstance(a, dict) and a.get("dhash")]
            proxy_cfg = os.getenv("KERYXOSINT_PROXY_URL", "").strip() or None
            if img_terms:
                sweep_tasks.append(search_public_web_images(img_terms, task_id, known_avatar_hashes=known_hashes, proxy=proxy_cfg))

            # 5. Universal Multi-Vector Email Harvester & Recursive Pivot
            seed_emails, disc_urls, disc_bios = _collect_harvester_inputs(res)
            harvest_task = asyncio.to_thread(
                harvest_emails_everywhere, query, seed_emails, disc_urls, disc_bios, dark_mode=False, run_pivots=True
            )

            results, harvest_out = await asyncio.gather(
                asyncio.gather(*sweep_tasks, return_exceptions=True),
                harvest_task,
                return_exceptions=True,
            )

            for r in results:
                if isinstance(r, dict):
                    if "profile_url" in r and "github" in r.get("profile_url", "").lower():
                        gh_av = r.get("avatar_url") if is_valid_avatar(r.get("avatar_url")) else None
                        new_matches.append({
                            "platform": "GitHub Developer Records",
                            "category": "Developer Identity",
                            "url": r.get("profile_url"),
                            "http_status": 200,
                            "avatar": gh_av,
                            "avatars": [gh_av] if gh_av else [],
                            "ids_data": {
                                "fullname": r.get("name") or "",
                                "company": r.get("company") or "",
                                "location": r.get("location") or "",
                                "email": r.get("email") or "",
                                "bio": r.get("bio") or "",
                                "public_repos": r.get("public_repos") or 0
                            },
                            "source_engine": "Deep Pivot",
                            "pivots": []
                        })
                    elif "keybase_url" in r:
                        proofs = ", ".join([f"{p.get('type')}: {p.get('handle')}" for p in r.get("verified_proofs", [])])
                        new_matches.append({
                            "platform": "Keybase Identity Proofs",
                            "category": "Cryptographic Identity",
                            "url": r.get("keybase_url"),
                            "http_status": 200,
                            "avatar": None,
                            "ids_data": {
                                "full_name": r.get("full_name") or "",
                                "bio": r.get("bio") or "",
                                "pgp_fingerprint": r.get("pgp_fingerprint") or "",
                                "verified_social_proofs": proofs
                            },
                            "source_engine": "Deep Pivot",
                            "pivots": []
                        })
                    elif "platform" in r:
                        new_matches.append(r)
                elif isinstance(r, tuple) and len(r) == 3:
                    _, _, disc_profs = r
                    for p in disc_profs:
                        p_url = p.get("url", "")
                        if p_url:
                            new_matches.append({
                                "platform": p["platform"],
                                "category": p.get("category", "Public Profile"),
                                "url": p_url,
                                "http_status": 200,
                                "avatar": None,
                                "avatars": [],
                                "banner": None,
                                "banners": [],
                                "ids_data": {
                                    "title": p.get("title", ""),
                                    "bio": p.get("snippet", ""),
                                    "connected_via": "Deep Pivot Sweep"
                                },
                                "source_engine": "Deep Pivot",
                                "pivots": []
                            })
                elif isinstance(r, list) and r and hasattr(r[0], "evidence_type"):
                    for obs in r:
                        res.setdefault("web_images", []).append(obs.to_dict())
                        if obs.evidence_type == "dhash_match":
                            new_matches.append(observation_to_legacy_match(obs))
                elif isinstance(r, list) and r and isinstance(r[0], dict) and "module" in r[0]:
                    new_matches.extend(_format_batch_01_matches(r, query, task_id=task_id, source_engine="Deep Pivot"))

            if isinstance(harvest_out, dict):
                _integrate_harvested_emails(task_id, res, harvest_out, new_matches, query, "Deep Scan")

        asyncio.run(execute_deep_sweep())

        if _is_revoked(task_id):
            return

        with task_store_lock:
            if task_store[task_id]["state"] == "REVOKED":
                return
            for m in new_matches:
                if not usable_card(m):
                    continue
                raw_url = m.get("url") or ""
                norm_url = normalize_profile_url(raw_url) if raw_url else ""
                m["normalized_url"] = norm_url
                is_new = check_and_add_result(task_id, norm_url) if norm_url else True
                if is_new:
                    m["confidence"] = calculate_confidence_score(m, query, res["matches"])
                    res["matches"].append(m)
                else:
                    for existing in res["matches"]:
                        if existing.get("normalized_url") == norm_url:
                            merge_result_metadata(existing, m)
                            break
            # Copy res state to work outside lock
            import copy
            res_working = copy.deepcopy(res)

        # Re-run generate_about_briefing() outside lock
        ids_samples = [m.get("ids_data", {}) for m in res_working.get("matches", [])]
        extra_kws = [p.get("value") for p in pivots if p.get("type") in ("company", "keyword")]
        proxy_cfg = os.getenv("KERYXOSINT_PROXY_URL", "").strip() or None
        if not _is_revoked(task_id):
            try:
                about_data = asyncio.run(generate_about_briefing(query, ids_samples, extra_kws, proxy=proxy_cfg))
                res_working["about_briefing"] = about_data
            except Exception as e:
                logger.debug(f"Deep scan about briefing error: {e}")

        if _is_revoked(task_id):
            return

        # Dynamically re-score all Stage 1 + Stage 2 profiles
        for m in res_working["matches"]:
            m["confidence"] = calculate_confidence_score(
                m, query, all_matches=res_working["matches"], about_briefing=res_working.get("about_briefing")
            )
        _apply_harvested_confidence_floor(res_working["matches"])

        # Progressive filtering: Discard low uncorroborated noise (< 35%) in DEEP SCAN
        res_working["matches"] = [m for m in res_working["matches"] if m.get("confidence", {}).get("score", 0) >= 35]
        res_working["matches"].sort(key=lambda m: m.get("confidence", {}).get("score", 0), reverse=True)
        res_working["total_found"] = len(res_working["matches"])

        # Clean avatars and banners matching remaining profiles
        valid_urls = {m.get("url") for m in res_working["matches"] if m.get("url")}
        res_working["avatars"] = [a for a in res_working.get("avatars", []) if not a.get("url") or a.get("url") in valid_urls]
        res_working["banners"] = [b for b in res_working.get("banners", []) if not b.get("url") or b.get("url") in valid_urls]

        # Re-run entity resolution with min_confidence=35
        harvested_emails_all = list(dict.fromkeys([
            *res_working.get("registered_emails", []),
            *(res_working.get("discovered_emails_and_links", {}).get("emails", [])),
        ]))
        res_working["identity_dossier"] = resolve_entities(
            res_working["matches"], query, scan_type, extra_emails=harvested_emails_all, min_confidence=35, about_briefing=res_working.get("about_briefing")
        )

        # Re-harvest pivots using strict bio email & secondary handle extractor, preserving harvested emails
        reharvested = [
            p for p in harvest_all_bio_pivots(res_working["matches"], query, task_id)
            if str(p.get("value", "")).lower() not in excluded
        ]
        for em in harvested_emails_all:
            if em.lower() not in excluded and not any(p.get("type") == "email" and p.get("value") == em for p in reharvested):
                reharvested.append({"type": "email", "value": em, "source": "Email Harvester"})
        res_working["extracted_pivots"] = reharvested

        # Update Top 20 keywords from retained matches
        top_kws = extract_top_20_keywords(res_working["matches"], query, excluded)
        res_working["top_keywords"] = top_kws
        try:
            save_keyword_pivots(task_id, top_kws)
        except Exception:
            pass

        # Update avatar clustering and entity graph
        res_working["dhash_clusters"] = collectors.avatar_clustering.cluster_avatars(res_working["matches"]).get("verified_clusters", [])
        res_working["entity_graph"] = collectors.entity_graph.build_entity_graph(res_working)

        # Optional local LM Studio cross-card brief (non-blocking if offline)
        try:
            res_working["ai_brief"] = generate_optional_ai_brief(
                res_working["matches"], query, about_data=res_working.get("about_briefing")
            )
        except Exception as ai_ex:
            logger.debug(f"Deep scan LM Studio brief skipped: {ai_ex}")
            res_working["ai_brief"] = {"available": False, "model": None, "paragraphs": [], "context_summary": None}

        res_working["current_stage"] = "deep"
        res_working["next_stage"] = "dark"

        # Persist updated dossier to SQLite outside lock
        try:
            seal_observations(res_working)
            save_investigation(task_id, query, scan_type, res_working, "STAGE_2_COMPLETE")
        except Exception as e:
            logger.warning(f"Could not persist deep scan to database: {e}")

        with task_store_lock:
            if task_store[task_id]["state"] != "REVOKED":
                task_store[task_id]["result"] = res_working
                task_store[task_id]["current_stage"] = "deep"
                task_store[task_id]["next_stage"] = "dark"
                task_store[task_id]["state"] = "SUCCESS"
                task_store[task_id]["finished_at"] = monotonic()
                task_store[task_id]["status"] = f"DEEP SCAN complete: {res_working['total_found']} candidate matches across pivots."

    except Exception as e:
        logger.exception(f"Deep scan error for {task_id}: {e}")
        with task_store_lock:
            task["state"] = "FAILURE"
            task["status"] = f"Deep scan failed: {e}"
            task["error"] = str(e)


# ==============================================================================
# STAGE 3: DARK SCAN WORKER (FINAL DOT-CONNECTION & DEEP SYNTHESIS)
# ==============================================================================
def _run_dark_scan_job(task_id: str):
    with task_store_lock:
        task = task_store.get(task_id)
        if not task or task["state"] == "REVOKED":
            return
        task["state"] = "STARTED"
        task["status"] = "Executing DARK SCAN: Final dot-connection & deep correlation synthesis..."
        res = task["result"]

    try:
        query = task["query"]
        scan_type = task["scan_type"]
        with task_store_lock:
            if not isinstance(res.get("public_records"), dict):
                res["public_records"] = {}
            if not isinstance(res.get("matches"), list):
                res["matches"] = []
            if not isinstance(res.get("avatars"), list):
                res["avatars"] = []
            if not isinstance(res.get("banners"), list):
                res["banners"] = []
            if not isinstance(res.get("git_forensics"), dict):
                res["git_forensics"] = {}
            if not isinstance(res.get("discovered_emails_and_links"), dict):
                res["discovered_emails_and_links"] = {"emails": [], "links": [], "handles": [], "manual_keywords": []}
        dossier = res.get("identity_dossier", {}) or {}
        discovered_names = dossier.get("associated_names", []) or []
        discovered_handles = dossier.get("associated_handles", []) or []
        pivots = res.get("extracted_pivots", []) or []
        discovered_domains = [p["value"] for p in pivots if isinstance(p, dict) and p.get("type") == "domain" and p.get("value")]

        new_matches = []

        async def execute_dark_sweep():
            nonlocal new_matches
            dark_tasks = []

            # 1. Spaced-name and alias permutations across platforms
            all_names_to_permute = list(set(discovered_names))
            for name in all_names_to_permute[:4]:
                name_clean = name.strip()
                if " " in name_clean:
                    p_flat = re.sub(r"[\s._-]+", "", name_clean).lower()
                    p_dot = re.sub(r"[\s._-]+", ".", name_clean).lower()
                    p_under = re.sub(r"[\s._-]+", "_", name_clean).lower()
                    for perm in (p_flat, p_dot, p_under):
                        if perm not in discovered_handles:
                            dark_tasks.append(search_github_developer_profile(perm))
                            dark_tasks.append(search_freelancer_profile(perm))

            # 2. PEP and Wikidata on uncovered real names
            for name in all_names_to_permute[:3]:
                dark_tasks.append(search_opensanctions_pep(name))
                dark_tasks.append(search_wikidata_entities(name))

            # 3. Git commit forensics and temporal footprint on all discovered developer handles
            for h in list(set(discovered_handles))[:4]:
                dark_tasks.append(analyze_github_commit_forensics(h))

            # 4. Certificate transparency on discovered custom domains
            for dom in discovered_domains[:4]:
                dark_tasks.append(query_certificate_transparency(dom))

            # 5. Targeted Internet Intelligence Sweep on Real Names + Associated Entities to connect all dots
            companies = [p["value"] for p in pivots if p.get("type") == "company"]
            for name in all_names_to_permute[:3]:
                dark_tasks.append(fetch_web_search_intelligence(name))
                for comp in companies[:2]:
                    dark_tasks.append(fetch_web_search_intelligence(f'"{name}" "{comp}"'))
            for h in list(set(discovered_handles))[:3]:
                dark_tasks.append(fetch_web_search_intelligence(f'"{h}" social profile'))

            # 6. Universal Multi-Vector Email Harvester (Dark Mode + Breach/Paste Dorks + Recursive Pivot)
            seed_emails, disc_urls, disc_bios = _collect_harvester_inputs(res)
            harvest_task = asyncio.to_thread(
                harvest_emails_everywhere, query, seed_emails, disc_urls, disc_bios, dark_mode=True, run_pivots=True
            )

            results, harvest_out = await asyncio.gather(
                asyncio.gather(*dark_tasks, return_exceptions=True),
                harvest_task,
                return_exceptions=True,
            )
            if not isinstance(results, list):
                results = []

            for r in results:
                if isinstance(r, dict):
                    if r.get("has_data") and r.get("active_public_repos"):
                        with task_store_lock:
                            if not res.get("git_forensics", {}).get("has_data"):
                                res["git_forensics"] = r
                            if r.get("activity_timestamps"):
                                res["temporal_footprint"] = analyze_temporal_footprint(r["activity_timestamps"])
                    elif r.get("has_data") and r.get("target_domain"):
                        with task_store_lock:
                            res["cert_transparency"] = r
                    elif "profile_url" in r and "github" in r.get("profile_url", "").lower():
                        gh_av = r.get("avatar_url") if is_valid_avatar(r.get("avatar_url")) else None
                        new_matches.append({
                            "platform": "GitHub Developer Records",
                            "category": "Developer Identity",
                            "url": r.get("profile_url"),
                            "http_status": 200,
                            "avatar": gh_av,
                            "avatars": [gh_av] if gh_av else [],
                            "ids_data": {
                                "fullname": r.get("name") or "",
                                "company": r.get("company") or "",
                                "location": r.get("location") or "",
                                "email": r.get("email") or "",
                                "bio": r.get("bio") or "",
                                "public_repos": r.get("public_repos") or 0
                            },
                            "source_engine": "Dark Scan Synthesis",
                            "pivots": []
                        })
                    elif "platform" in r:
                        new_matches.append(r)
                elif isinstance(r, tuple) and len(r) == 3:
                    _, _, disc_profs = r
                    for p in disc_profs:
                        p_url = p.get("url", "")
                        if p_url:
                            new_matches.append({
                                "platform": p["platform"],
                                "category": p.get("category", "Public Profile"),
                                "url": p_url,
                                "http_status": 200,
                                "avatar": None,
                                "avatars": [],
                                "banner": None,
                                "banners": [],
                                "ids_data": {
                                    "title": p.get("title", ""),
                                    "bio": p.get("snippet", ""),
                                    "connected_via": "Dark Scan Internet Sweep"
                                },
                                "source_engine": "Dark Scan Synthesis",
                                "pivots": []
                            })
                elif isinstance(r, list) and r and isinstance(r[0], dict):
                    with task_store_lock:
                        if not isinstance(res.get("public_records"), dict):
                            res["public_records"] = {}
                        if "caption" in r[0]:
                            res["public_records"]["sanctions_and_pep"] = r
                        elif "label" in r[0]:
                            res["public_records"]["wikidata_entities"] = r

            # Full visual avatar correlation pass across all collected avatars
            if isinstance(harvest_out, dict):
                _integrate_harvested_emails(task_id, res, harvest_out, new_matches, query, "Dark Scan")

            if res.get("avatars") and len(res["avatars"]) >= 2:
                try:
                    avatar_matches = await correlate_profile_avatars(res["avatars"])
                    res["visual_fingerprints"] = avatar_matches
                except Exception as e:
                    logger.debug(f"Avatar correlation error: {e}")

        asyncio.run(execute_dark_sweep())

        if _is_revoked(task_id):
            return

        with task_store_lock:
            if task_store[task_id]["state"] == "REVOKED":
                return
            for m in new_matches:
                if not usable_card(m):
                    continue
                raw_url = m.get("url") or ""
                norm_url = normalize_profile_url(raw_url) if raw_url else ""
                m["normalized_url"] = norm_url
                is_new = check_and_add_result(task_id, norm_url) if norm_url else True
                if is_new:
                    m["confidence"] = calculate_confidence_score(m, query, res["matches"])
                    res["matches"].append(m)
                else:
                    for existing in res["matches"]:
                        if existing.get("normalized_url") == norm_url:
                            merge_result_metadata(existing, m)
                            break
            import copy
            res_working = copy.deepcopy(res)

        # Re-run generate_about_briefing() outside lock
        ids_samples = [m.get("ids_data", {}) for m in res_working.get("matches", [])]
        extra_kws = [p.get("value") for p in pivots if p.get("type") in ("company", "keyword")]
        proxy_cfg = os.getenv("KERYXOSINT_PROXY_URL", "").strip() or None
        if not _is_revoked(task_id):
            try:
                about_data = asyncio.run(generate_about_briefing(query, ids_samples, extra_kws, proxy=proxy_cfg))
                res_working["about_briefing"] = about_data
            except Exception as e:
                logger.debug(f"Dark scan about briefing error: {e}")

        if _is_revoked(task_id):
            return

        # Dynamically re-score all profiles
        for m in res_working["matches"]:
            m["confidence"] = calculate_confidence_score(
                m, query, all_matches=res_working["matches"], about_briefing=res_working.get("about_briefing")
            )
        _apply_harvested_confidence_floor(res_working["matches"])

        # Filter excluded items from Dark Scan matches
        excluded = get_excluded_items(task_id)
        res_working["matches"] = [
            m for m in res_working["matches"]
            if usable_card(m)
            and m.get("confidence", {}).get("score", 0) >= 15
            and m.get("url") not in excluded
            and m.get("normalized_url") not in excluded
        ]
        res_working["matches"].sort(key=lambda m: m.get("confidence", {}).get("score", 0), reverse=True)
        res_working["total_found"] = len(res_working["matches"])
        res_working["dhash_clusters"] = collectors.avatar_clustering.cluster_avatars(res_working["matches"]).get("verified_clusters", [])
        res_working["entity_graph"] = collectors.entity_graph.build_entity_graph(res_working)

        # Clean up junk avatars and banners from dropped profiles
        valid_urls = {m.get("url") for m in res_working["matches"] if m.get("url")}
        res_working["avatars"] = [a for a in res_working.get("avatars", []) if not a.get("url") or a.get("url") in valid_urls]
        res_working["banners"] = [b for b in res_working.get("banners", []) if not b.get("url") or b.get("url") in valid_urls]

        # Final entity resolution pass with min_confidence=15
        extra_names = res_working.get("git_forensics", {}).get("extracted_real_names", [])
        extra_emails = list(dict.fromkeys([
            *res_working.get("git_forensics", {}).get("hidden_personal_emails", []),
            *res_working.get("registered_emails", []),
            *(res_working.get("discovered_emails_and_links", {}).get("emails", [])),
        ]))
        res_working["identity_dossier"] = resolve_entities(
            res_working["matches"], query, scan_type,
            extra_names=extra_names,
            extra_emails=extra_emails,
            min_confidence=15,
            about_briefing=res_working.get("about_briefing")
        )

        # Recompute global SHA-256 evidence integrity hash
        seal_observations(res_working)

        # Optional local LM Studio cross-card brief (non-blocking if offline)
        try:
            res_working["ai_brief"] = generate_optional_ai_brief(
                res_working["matches"], query, about_data=res_working.get("about_briefing")
            )
        except Exception as ai_ex:
            logger.debug(f"Dark scan LM Studio brief skipped: {ai_ex}")
            res_working["ai_brief"] = {"available": False, "model": None, "paragraphs": [], "context_summary": None}

        res_working["current_stage"] = "dark"
        res_working["next_stage"] = "complete"

        # Persist updated dossier to SQLite outside lock
        try:
            save_investigation(task_id, query, scan_type, res_working, "COMPLETED")
        except Exception as e:
            logger.warning(f"Could not persist dark scan to database: {e}")

        with task_store_lock:
            if task_store[task_id]["state"] != "REVOKED":
                task_store[task_id]["result"] = res_working
                task_store[task_id]["current_stage"] = "dark"
                task_store[task_id]["next_stage"] = "complete"
                task_store[task_id]["state"] = "SUCCESS"
                task_store[task_id]["finished_at"] = monotonic()
                task_store[task_id]["status"] = f"DARK SCAN complete: {res_working['total_found']} candidate matches synthesized into Unified Identity Dossier."

    except Exception as e:
        logger.exception(f"Dark scan error for {task_id}: {e}")
        with task_store_lock:
            task["state"] = "FAILURE"
            task["status"] = f"Dark scan failed: {e}"
            task["error"] = str(e)


# ==============================================================================
# PIPELINE STAGE DISPATCHERS
# ==============================================================================
def start_scan(query: str, scan_type: str = "auto", combo_targets: dict = None, parent_id: str = None, discovered_via: str = None, priority_keywords: list[str] | None = None, stage_keywords: dict | None = None, document_context: dict | None = None) -> tuple[str, str]:
    """Initiates Stage 1 (SCAN) non-blockingly (<50ms). Supports parent_id for unified pivoting."""
    clean_q = query.strip()

    # URL-to-handle auto-cleaner: extract handle if full profile URL entered
    if scan_type != "domain" and (clean_q.startswith(("http://", "https://")) or any(s in clean_q.lower() for s in ("instagram.com/", "twitter.com/", "x.com/", "github.com/", "linkedin.com/in/", "t.me/", "youtube.com/@"))):
        extracted = extract_handle_from_url(clean_q)
        if extracted:
            clean_q = extracted

    if scan_type in ("combo", "all", "unified"):
        resolved_type = "combo"
        combo_targets = combo_targets or {}
    else:
        resolved_type = detect_identifier_type(clean_q) if scan_type == "auto" else scan_type
        if resolved_type == "username":
            clean_q = clean_q.lstrip("@")
        elif resolved_type == "domain":
            clean_q = normalize_domain_input(clean_q)
        elif resolved_type == "phone":
            digits = re.sub(r"[^\d]", "", clean_q)
            if len(digits) == 10 and digits[0] in ("6", "7", "8", "9") and not clean_q.startswith("+"):
                clean_q = "+91" + digits
            elif not clean_q.startswith("+"):
                clean_q = "+" + digits

    allowed_types = (
        "username", "email", "phone", "combo", "domain",
        "keyword", "ip", "asn", "crypto", "company", "person",
        "vin", "location", "icao24", "aircraft", "vat", "url", "hash", "image_url", "discord_invite",
        "cve", "package", "port", "lei", "postal", "callsign", "steam_id",
    )
    if resolved_type not in allowed_types:
        raise ValueError("Search type must be username, email, phone, combo, domain, or keyword.")

    task_id = str(uuid.uuid4())
    started_iso = datetime.utcnow().isoformat() + "Z"

    # Add to visited set
    add_visited(task_id, resolved_type, clean_q)

    with task_store_lock:
        now = monotonic()
        _purge_expired_tasks_locked(now)
        active_count = sum(not future.done() for future in task_futures.values())
        if active_count >= MAX_ACTIVE_TASKS:
            raise RuntimeError("The local scan queue is full. Wait for a scan to finish, then try again.")

        task_store[task_id] = {
            "task_id": task_id,
            "query": clean_q,
            "scan_type": resolved_type,
            "combo_targets": combo_targets or {},
            "parent_id": parent_id or None,
            "discovered_via": discovered_via or None,
            "current_stage": "scan",
            "next_stage": "deep",
            "state": "PENDING",
            "status": "Target identified. Sweeping public platforms...",
            "result": {
                "query": clean_q,
                "scan_type": resolved_type,
                "parent_id": parent_id or None,
                "discovered_via": discovered_via or None,
                "current_stage": "scan",
                "next_stage": "deep",
                "started_at": started_iso,
                "finished_at": None,
                "duration_ms": 0,
                "excluded_items": [],
                "top_keywords": [],
                "extracted_pivots": [],
                "discovered_emails": [],
                "discovered_emails_and_links": {"emails": [], "links": [], "handles": [], "manual_keywords": []},
                "instagram_media": {},
                "domain_intelligence": {},
                "total_checked": 0,
                "total_found": 0,
                "source_telemetry": {
                    "total_checked": 0,
                    "successful_checks": 0,
                    "rate_limited_checks": 0,
                    "blocked_checks": 0,
                    "rate_limited_sources": [],
                    "blocked_sources": []
                },
                "web_images": [],
                "avatars": [],
                "banners": [],
                "registered_emails": [],
                "matches": [],
                "identity_dossier": {},
                "telecom_intelligence": {},
                "messaging_presence": [],
                "public_records": {},
                "git_forensics": {},
                "temporal_footprint": {},
                "visual_fingerprints": {},
                "cert_transparency": {},
                "about_briefing": {},
                "ai_brief": {"available": False, "model": None, "paragraphs": [], "context_summary": None},
                "dhash_clusters": [],
                "entity_graph": {},
                "evidence_hash": None,
                "priority_keywords": list(priority_keywords or [])[:12],
                "stage_keywords": stage_keywords or {},
                "document_context": document_context or None
            },
            "error": None,
            "created_at": now,
            "finished_at": None
        }

        # Dispatch via bounded SQLite-backed job manager (ERR-01)
        fut = job_manager.executor.submit(
            _run_scan_job, task_id, clean_q, resolved_type, combo_targets,
            parent_id=parent_id, discovered_via=discovered_via
        )
        task_futures[task_id] = fut

    return task_id, resolved_type


def start_deep_scan(task_id: str) -> str:
    """Dispatches Stage 2 (DEEP SCAN) on pivots extracted from Stage 1."""
    with task_store_lock:
        task = task_store.get(task_id)

    if not task:
        # Load from SQLite if evicted from memory
        db_dossier = get_investigation_dossier(task_id)
        if not db_dossier or not db_dossier.get("dossier"):
            raise KeyError("Task not found")
        d = db_dossier["dossier"]
        with task_store_lock:
            task_store[task_id] = {
                "task_id": task_id,
                "query": db_dossier["target_query"],
                "scan_type": db_dossier["scan_type"],
                "state": "PENDING",
                "status": "Resuming investigation from Vault for DEEP SCAN...",
                "result": d,
                "error": None,
                "created_at": monotonic(),
                "finished_at": None
            }
            task = task_store[task_id]

    with task_store_lock:
        task["state"] = "PENDING"
        task["status"] = "Deep scan queued: Entity & Bio Keyword Pivot Sweep..."
        task["result"]["current_stage"] = "deep"
        stage_keywords = task["result"].get("stage_keywords") or {}
        if isinstance(stage_keywords.get("deep"), list) and stage_keywords["deep"]:
            task["result"]["priority_keywords"] = stage_keywords["deep"][:12]
        fut = job_manager.executor.submit(_run_deep_scan_job, task_id)
        task_futures[task_id] = fut

    return task_id


def start_dark_scan(task_id: str) -> str:
    """Dispatches Stage 3 (DARK SCAN) for final cross-vector correlation and synthesis."""
    with task_store_lock:
        task = task_store.get(task_id)

    if not task:
        db_dossier = get_investigation_dossier(task_id)
        if not db_dossier or not db_dossier.get("dossier"):
            raise KeyError("Task not found")
        d = db_dossier["dossier"]
        with task_store_lock:
            task_store[task_id] = {
                "task_id": task_id,
                "query": db_dossier["target_query"],
                "scan_type": db_dossier["scan_type"],
                "state": "PENDING",
                "status": "Resuming investigation from Vault for DARK SCAN...",
                "result": d,
                "error": None,
                "created_at": monotonic(),
                "finished_at": None
            }
            task = task_store[task_id]

    with task_store_lock:
        task["state"] = "PENDING"
        task["error"] = None
        task["current_stage"] = "dark"
        task["status"] = "Dark scan queued: Final Dot-Connection & Deep Correlation Synthesis..."
        if not isinstance(task.get("result"), dict):
            task["result"] = {}
        task["result"]["current_stage"] = "dark"
        stage_keywords = task["result"].get("stage_keywords") or {}
        if isinstance(stage_keywords.get("dark"), list) and stage_keywords["dark"]:
            task["result"]["priority_keywords"] = stage_keywords["dark"][:12]
        fut = job_manager.executor.submit(_run_dark_scan_job, task_id)
        task_futures[task_id] = fut

    return task_id


def get_scan_status(task_id: str) -> dict:
    with task_store_lock:
        _purge_expired_tasks_locked(monotonic())
        if task_id not in task_store:
            return {"state": "FAILURE", "error": "Task not found"}
        task = task_store[task_id]
        res = task["result"]

        # Confidence Range 15%–100% Sorted Pinned-First then Descending
        matches_filtered = [
            m for m in res.get("matches", [])
            if usable_card(m)
            and ((m.get("is_pinned") or m.get("pinned")) or m.get("confidence", {}).get("score", 0) >= 15)
        ]
        matches_filtered.sort(
            key=lambda m: (1 if (m.get("is_pinned") or m.get("pinned")) else 0, m.get("confidence", {}).get("score", 0)),
            reverse=True,
        )

        valid_urls = {m.get("url") for m in matches_filtered if m.get("url")}
        filtered_avatars = [a for a in res.get("avatars", []) if not a.get("url") or a.get("url") in valid_urls]
        filtered_banners = [b for b in res.get("banners", []) if not b.get("url") or b.get("url") in valid_urls]
        total_vectors = get_total_intelligence_vectors()["total"]
        raw_checked = int(res.get("total_checked") or 0)
        current_vectors = raw_checked
        confidence_scores = [float((match.get("confidence") or {}).get("score", 0)) for match in matches_filtered]
        source_names = {str(match.get("source_engine") or match.get("platform") or "Unknown") for match in matches_filtered}
        telemetry = res.get("source_telemetry", {}) or {}
        quality_summary = {
            "observed_findings": sum(1 for match in matches_filtered if match.get("evidence_type") == "direct_observation"),
            "visible_findings": len(matches_filtered),
            "average_confidence": round(sum(confidence_scores) / len(confidence_scores)) if confidence_scores else 0,
            "sources_represented": len(source_names),
            "rate_limited_sources": int(telemetry.get("rate_limited_checks", 0)),
            "blocked_sources": int(telemetry.get("blocked_checks", 0)),
            "checks_recorded": raw_checked,
            "inconclusive_checks": int(telemetry.get("inconclusive_checks", 0)),
            "source_errors": int(telemetry.get("error_checks", 0)) + int(telemetry.get("unavailable_checks", 0)),
        }
        return {
            "task_id": task["task_id"],
            "parent_scan_id": res.get("parent_id"),
            "query": task["query"],
            "scan_type": task["scan_type"],
            "state": task["state"],
            "status": "completed" if task["state"] == "SUCCESS" else task["status"],
            "status_message": task["status"],
            "current": current_vectors,
            "total": total_vectors,
            "total_vectors": total_vectors,
            "current_vectors": current_vectors,
            "added_count": int(res.get("added_count", 0)),
            "cards": list(res.get("pivot_added_cards") or []),
            "current_stage": res.get("current_stage", "scan"),
            "next_stage": res.get("next_stage", "deep"),
            "error": task["error"],
            "result": {
                "query": res["query"],
                "scan_type": res["scan_type"],
                "current_stage": res.get("current_stage", "scan"),
                "next_stage": res.get("next_stage", "deep"),
                "started_at": res.get("started_at"),
                "finished_at": res.get("finished_at"),
                "duration_ms": res.get("duration_ms", 0),
                "extracted_pivots": list(res.get("extracted_pivots", [])),
                "discovered_emails": list(res.get("discovered_emails", [])),
                "discovered_emails_and_links": dict(res.get("discovered_emails_and_links", {"emails": [], "links": [], "handles": []})),
                "instagram_media": dict(res.get("instagram_media", {})),
                "domain_intelligence": dict(res.get("domain_intelligence", {})),
                "total_checked": res["total_checked"],
                "total_found": len(matches_filtered),
                "source_telemetry": dict(res.get("source_telemetry", {})),
                "web_images": list(res.get("web_images", [])),
                "avatars": filtered_avatars,
                "banners": filtered_banners,
                "registered_emails": list(res.get("registered_emails", [])),
                "matches": matches_filtered,
                "identity_dossier": dict(res.get("identity_dossier", {})),
                "telecom_intelligence": dict(res.get("telecom_intelligence", {})),
                "messaging_presence": list(res.get("messaging_presence", [])),
                "public_records": dict(res.get("public_records", {})),
                "git_forensics": dict(res.get("git_forensics", {})),
                "temporal_footprint": dict(res.get("temporal_footprint", {})),
                "visual_fingerprints": dict(res.get("visual_fingerprints", {})),
                "cert_transparency": dict(res.get("cert_transparency", {})),
                "about_briefing": dict(res.get("about_briefing", {})),
                "ai_brief": dict(res.get("ai_brief") or {"available": False, "model": None, "paragraphs": [], "context_summary": None}),
                "evidence_hash": res.get("evidence_hash"),
                "evidence_hash_scope": res.get("evidence_hash_scope"),
                "quality_summary": quality_summary,
                "document_context": dict(res.get("document_context") or {}) if isinstance(res.get("document_context"), dict) else None
            }
        }


def cancel_scan(task_id: str) -> bool:
    job_manager.cancel_job(task_id)
    with task_store_lock:
        if task_id not in task_store:
            return False
        task_store[task_id]["state"] = "REVOKED"
        task_store[task_id]["status"] = "Scan canceled by user."
        task_store[task_id]["finished_at"] = monotonic()
        future = task_futures.get(task_id)
        if future is not None:
            future.cancel()
    return True


def add_manual_pivot_item(parent_id: str, raw_value: str, item_type: str = "keyword") -> dict:
    """Persist a manually entered keyword/email/handle/URL to the active scan state and SQLite."""
    clean_val = (raw_value or "").strip()
    if not clean_val or not parent_id:
        return {"added": False}

    entry = {"value": clean_val, "type": (item_type or "keyword").strip().lower(), "tag": "Manual Keyword"}
    updated_dossier = None
    query_val = clean_val
    scan_type_val = "username"

    with task_store_lock:
        task = task_store.get(parent_id)
        if task and isinstance(task.get("result"), dict):
            res = task["result"]
            del_obj = res.setdefault("discovered_emails_and_links", {"emails": [], "links": [], "handles": [], "manual_keywords": []})
            manual_list = del_obj.setdefault("manual_keywords", [])
            if not any((k.get("value") if isinstance(k, dict) else str(k)).lower() == clean_val.lower() for k in manual_list):
                manual_list.append(entry)
            pivots = res.setdefault("extracted_pivots", [])
            if not any(str(p.get("value", "")).lower() == clean_val.lower() for p in pivots):
                pivots.append({"type": entry["type"], "value": clean_val, "source": "Manual Keyword"})
            updated_dossier = copy.deepcopy(res)
            query_val = task.get("query", clean_val)
            scan_type_val = task.get("scan_type", "username")

    if updated_dossier is not None:
        try:
            save_investigation(parent_id, query_val, scan_type_val, updated_dossier, updated_dossier.get("current_stage", "scan"))
        except Exception as exc:
            logger.debug(f"Could not persist manual pivot to SQLite: {exc}")
    else:
        try:
            db_item = get_investigation_dossier(parent_id)
            if db_item and isinstance(db_item.get("dossier"), dict):
                dossier = db_item["dossier"]
                del_obj = dossier.setdefault("discovered_emails_and_links", {"emails": [], "links": [], "handles": [], "manual_keywords": []})
                manual_list = del_obj.setdefault("manual_keywords", [])
                if not any((k.get("value") if isinstance(k, dict) else str(k)).lower() == clean_val.lower() for k in manual_list):
                    manual_list.append(entry)
                save_investigation(parent_id, db_item.get("query", query_val), db_item.get("scan_type", scan_type_val), dossier, db_item.get("status", "COMPLETED"))
        except Exception as exc:
            logger.debug(f"Could not persist manual pivot to DB dossier: {exc}")

    return {"added": True, "item": entry}


def remove_manual_pivot_item(scan_id: str, item_value: str) -> dict:
    """Remove a manual keyword chip from active scan state and SQLite."""
    clean_val = (item_value or "").strip().lower()
    if not clean_val or not scan_id:
        return {"removed": False}

    updated_dossier = None
    query_val = ""
    scan_type_val = "username"
    with task_store_lock:
        task = task_store.get(scan_id)
        if task and isinstance(task.get("result"), dict):
            res = task["result"]
            del_obj = res.get("discovered_emails_and_links") or {}
            if isinstance(del_obj.get("manual_keywords"), list):
                del_obj["manual_keywords"] = [
                    k for k in del_obj["manual_keywords"]
                    if (k.get("value") if isinstance(k, dict) else str(k)).strip().lower() != clean_val
                ]
            updated_dossier = copy.deepcopy(res)
            query_val = task.get("query", "")
            scan_type_val = task.get("scan_type", "username")

    if updated_dossier is not None:
        try:
            save_investigation(scan_id, query_val, scan_type_val, updated_dossier, updated_dossier.get("current_stage", "scan"))
        except Exception:
            pass
    else:
        try:
            db_item = get_investigation_dossier(scan_id)
            if db_item and isinstance(db_item.get("dossier"), dict):
                dossier = db_item["dossier"]
                del_obj = dossier.get("discovered_emails_and_links") or {}
                if isinstance(del_obj.get("manual_keywords"), list):
                    del_obj["manual_keywords"] = [
                        k for k in del_obj["manual_keywords"]
                        if (k.get("value") if isinstance(k, dict) else str(k)).strip().lower() != clean_val
                    ]
                save_investigation(scan_id, db_item.get("query", ""), db_item.get("scan_type", "username"), dossier, db_item.get("status", "COMPLETED"))
        except Exception:
            pass

    return {"removed": True}


def clean_pivot_selector(raw: str) -> str:
    """Strip UI badges and nested 'Pivoting on' / 'Pivoted from' prefixes from a pivot selector."""
    s = str(raw or "").strip()
    cleaned = re.sub(
        r"^(?:[⚡📧🔗🔑]\s*)*(?:Pivoting on\s+|Pivoted from\s+|Discovered Email:\s*|Discovered Domain:\s*|Manual Keyword:\s*)+",
        "",
        s,
        flags=re.IGNORECASE,
    ).strip()
    return cleaned


def run_bounded_pivot(
    parent_id: str,
    raw_query: str,
    scan_type: str = "auto",
    discovered_via: str | None = None,
    max_seconds: float = 25.0,
) -> dict:
    """Execute a bounded pivot sweep (<= max_seconds), append deduplicated cards to parent, and return terminal state."""
    from concurrent.futures import ThreadPoolExecutor as _PivotExecutor, as_completed as _pivot_as_completed, TimeoutError as _PivotTimeout

    clean_sel = clean_pivot_selector(raw_query)
    if not clean_sel:
        return {
            "status": "completed",
            "state": "SUCCESS",
            "parent_scan_id": parent_id,
            "query": "",
            "scan_type": "auto",
            "added_count": 0,
            "cards": [],
            "error": "Empty selector after sanitization",
        }

    req_type = (scan_type or "auto").strip().lower()
    if req_type in ("", "auto"):
        resolved_type = detect_identifier_type(clean_sel)
        if resolved_type == "username" and clean_sel.lower().startswith(("http://", "https://")):
            resolved_type = "url"
    else:
        resolved_type = req_type

    if resolved_type == "username":
        exec_val = clean_sel.lstrip("@").strip()
    elif resolved_type == "domain":
        exec_val = normalize_domain_input(clean_sel) or clean_sel.lstrip("@").strip()
    elif resolved_type == "email":
        exec_val = clean_sel.strip().lower()
    else:
        exec_val = clean_sel

    if not exec_val:
        exec_val = clean_sel

    clean_via = clean_pivot_selector(discovered_via) if discovered_via else clean_sel
    source_note = f"Pivoted from {clean_via or clean_sel}"

    raw_batch_items: list[dict] = []
    extra_cards: list[dict] = []
    err_msg: str | None = None
    deadline_sec = max(5.0, min(float(max_seconds or 25.0), 25.0))

    def _run_free_sub():
        return run_all_free_modules(resolved_type, exec_val)

    def _run_email_sub():
        out = list(run_deep_email_osint(exec_val))
        out.extend(run_all_free_modules("email", exec_val))
        return out

    def _run_phone_sub():
        out = list(run_deep_phone_osint(exec_val))
        out.extend(run_all_free_modules("phone", exec_val))
        return out

    def _run_username_enrichment():
        async def _inner():
            res_list = await asyncio.wait_for(
                asyncio.gather(
                    search_github_developer_profile(exec_val),
                    search_keybase_identity(exec_val),
                    search_freelancer_profile(exec_val),
                    return_exceptions=True,
                ),
                timeout=12.0,
            )
            return res_list
        cards: list[dict] = []
        try:
            items = asyncio.run(_inner())
            for r in items:
                if not isinstance(r, dict):
                    continue
                if "profile_url" in r and "github" in str(r.get("profile_url", "")).lower():
                    av = r.get("avatar_url") if is_valid_avatar(r.get("avatar_url")) else None
                    cards.append({
                        "platform": "GitHub Developer Records",
                        "category": "Developer Identity",
                        "url": r.get("profile_url"),
                        "http_status": 200,
                        "avatar": av,
                        "avatars": [av] if av else [],
                        "ids_data": {
                            "fullname": r.get("name") or "",
                            "company": r.get("company") or "",
                            "location": r.get("location") or "",
                            "email": r.get("email") or "",
                            "bio": r.get("bio") or "",
                            "public_repos": r.get("public_repos") or 0,
                        },
                        "source_engine": "Pivot (username)",
                        "pivots": [],
                    })
                elif "keybase_url" in r and r.get("keybase_url"):
                    cards.append({
                        "platform": "Keybase Identity Proofs",
                        "category": "Cryptographic Identity",
                        "url": r.get("keybase_url"),
                        "http_status": 200,
                        "avatar": None,
                        "ids_data": {
                            "full_name": r.get("full_name") or "",
                            "bio": r.get("bio") or "",
                            "pgp_fingerprint": r.get("pgp_fingerprint") or "",
                        },
                        "source_engine": "Pivot (username)",
                        "pivots": [],
                    })
                elif "platform" in r:
                    cards.append(r)
        except Exception:
            pass
        return cards

    def _run_domain_sub():
        out = list(run_all_free_modules("domain", exec_val))
        try:
            dom_d = asyncio.run(asyncio.wait_for(perform_domain_osint(exec_val), timeout=12.0))
            if isinstance(dom_d, dict) and isinstance(dom_d.get("matches"), list):
                extra_cards.extend(dom_d["matches"])
        except Exception:
            pass
        return out

    try:
        with _PivotExecutor(max_workers=4) as p_exec:
            futures = []
            if resolved_type == "email":
                futures.append(("free", p_exec.submit(_run_email_sub)))
            elif resolved_type == "phone":
                futures.append(("free", p_exec.submit(_run_phone_sub)))
            elif resolved_type == "domain":
                futures.append(("free", p_exec.submit(_run_domain_sub)))
            elif resolved_type == "username":
                futures.append(("free", p_exec.submit(_run_free_sub)))
                futures.append(("cards", p_exec.submit(_run_username_enrichment)))
            else:
                futures.append(("free", p_exec.submit(_run_free_sub)))

            fut_to_kind = {f: kind for kind, f in futures}
            try:
                for fut in _pivot_as_completed(list(fut_to_kind.keys()), timeout=deadline_sec):
                    kind = fut_to_kind[fut]
                    try:
                        res_chunk = fut.result(timeout=1.0)
                        if isinstance(res_chunk, list):
                            if kind == "free":
                                raw_batch_items.extend(res_chunk)
                            else:
                                extra_cards.extend(res_chunk)
                    except Exception as sub_ex:
                        logger.debug(f"Bounded pivot worker error for '{exec_val}': {sub_ex}")
            except _PivotTimeout:
                err_msg = f"Pivot timed out after {int(deadline_sec)}s (partial results collected)"
                for f in fut_to_kind:
                    f.cancel()
    except Exception as outer_ex:
        err_msg = str(outer_ex)
        logger.warning(f"Bounded pivot error on '{exec_val}': {outer_ex}")

    formatted_cards = _format_batch_01_matches(
        raw_batch_items,
        exec_val,
        task_id=parent_id,
        source_engine=f"Pivot ({resolved_type})",
    )
    candidate_cards = formatted_cards + extra_cards

    added_cards: list[dict] = []
    total_found = 0
    parent_query = clean_sel
    parent_scan_type = resolved_type
    parent_stage = "scan"
    parent_status = "COMPLETED"
    parent_dossier = None

    with task_store_lock:
        ptask = task_store.get(parent_id)
        if ptask and isinstance(ptask.get("result"), dict):
            parent_dossier = copy.deepcopy(ptask["result"])
            parent_query = ptask.get("query", parent_query)
            parent_scan_type = ptask.get("scan_type", parent_scan_type)
            parent_stage = parent_dossier.get("current_stage", "scan")

    if parent_dossier is None:
        try:
            db_item = get_investigation_dossier(parent_id)
            if db_item and isinstance(db_item.get("dossier"), dict):
                parent_dossier = copy.deepcopy(db_item["dossier"])
                parent_query = db_item.get("target_query", parent_query)
                parent_scan_type = db_item.get("scan_type", parent_scan_type)
                parent_stage = parent_dossier.get("current_stage", "scan")
                parent_status = db_item.get("status", "COMPLETED")
        except Exception as db_ex:
            logger.debug(f"Could not load parent dossier from SQLite for pivot: {db_ex}")

    if isinstance(parent_dossier, dict):
        excluded = get_excluded_items(parent_id)
        existing_matches = parent_dossier.setdefault("matches", [])
        seen_urls = {
            str(m.get("normalized_url") or m.get("url") or "").strip().lower()
            for m in existing_matches
            if isinstance(m, dict) and (m.get("normalized_url") or m.get("url"))
        }
        seen_keys = {
            _match_identity_key(m, parent_query)
            for m in existing_matches
            if isinstance(m, dict)
        }

        del_obj = parent_dossier.setdefault(
            "discovered_emails_and_links",
            {"emails": [], "links": [], "handles": [], "manual_keywords": []},
        )
        del_emails = del_obj.setdefault("emails", [])
        del_links = del_obj.setdefault("links", [])
        del_handles = del_obj.setdefault("handles", [])

        for c in candidate_cards:
            if not isinstance(c, dict):
                continue
            raw_u = str(c.get("url") or "").strip()
            norm_u = normalize_profile_url(raw_u) if raw_u and raw_u != "#" else ""
            if raw_u in excluded or norm_u in excluded:
                continue
            m_key = _match_identity_key(c, exec_val)
            if (norm_u and norm_u.lower() in seen_urls) or m_key in seen_keys:
                continue

            c["normalized_url"] = norm_u
            c["discovered_via"] = source_note
            c["source_note"] = source_note
            c["is_new_discovery"] = True
            if not isinstance(c.get("confidence"), dict):
                c["confidence"] = calculate_confidence_score(
                    c, exec_val, all_matches=existing_matches, about_briefing=parent_dossier.get("about_briefing")
                )
            if c["confidence"].get("score", 0) < 55:
                c["confidence"]["score"] = 60
                c["confidence"]["level"] = "Medium"
            c["evidence_hash"] = compute_sha256(
                f"{c.get('platform')}|{norm_u or raw_u}|{json.dumps(c.get('ids_data', {}), sort_keys=True)}"
            )

            existing_matches.append(c)
            added_cards.append(c)
            if norm_u:
                seen_urls.add(norm_u.lower())
            seen_keys.add(m_key)

            ids = c.get("ids_data") if isinstance(c.get("ids_data"), dict) else {}
            for em in [ids.get("email"), ids.get("linked_email"), *(ids.get("emails") or [])]:
                if isinstance(em, str) and "@" in em and em.lower() not in del_emails:
                    del_emails.append(em.lower())
            for u_cand in ids.get("pivot_usernames") or []:
                u_s = str(u_cand).strip().lstrip("@")
                if u_s and u_s not in del_handles:
                    del_handles.append(u_s)
            if raw_u.startswith(("http://", "https://")) and raw_u not in del_links and len(del_links) < 40:
                pass

        # Preserve pinned cards and sort pinned-first
        _get_pinned_context_and_preserve(parent_id, parent_query, existing_matches)
        parent_dossier["total_found"] = len(existing_matches)
        total_found = parent_dossier["total_found"]

        with task_store_lock:
            ptask = task_store.get(parent_id)
            if ptask and isinstance(ptask.get("result"), dict):
                ptask["result"] = copy.deepcopy(parent_dossier)

        try:
            save_investigation(parent_id, parent_query, parent_scan_type, parent_dossier, parent_status)
        except Exception as save_ex:
            logger.warning(f"Could not save pivot cards to SQLite for {parent_id}: {save_ex}")
    else:
        for c in candidate_cards:
            if isinstance(c, dict):
                c["discovered_via"] = source_note
                c["source_note"] = source_note
                if not isinstance(c.get("confidence"), dict):
                    c["confidence"] = {"score": 60, "level": "Medium", "signals": [source_note]}
                added_cards.append(c)
        total_found = len(added_cards)

    return {
        "status": "completed",
        "state": "SUCCESS",
        "parent_scan_id": parent_id,
        "query": clean_sel,
        "scan_type": resolved_type,
        "source_note": source_note,
        "added_count": len(added_cards),
        "cards": added_cards,
        "total_found": total_found,
        "error": err_msg,
    }


def _run_full_pivot_job(
    pivot_task_id: str,
    parent_id: str,
    clean_sel: str,
    exec_val: str,
    resolved_type: str,
    source_note: str,
) -> None:
    """Execute full 1,610+ intelligence vector sweep asynchronously for a pivot, merging into parent_id."""
    total_vectors = get_total_intelligence_vectors()["total"]
    added_cards: list[dict] = []
    err_msg: str | None = None

    with task_store_lock:
        ptask = task_store.get(pivot_task_id)
        if not ptask or ptask.get("state") == "REVOKED":
            return
        ptask["state"] = "STARTED"
        ptask["status"] = f"⚡ Pivoting on {clean_sel} (0/{total_vectors} vectors)..."

    try:
        if resolved_type == "email":
            _scan_email(pivot_task_id, exec_val)
        elif resolved_type == "phone":
            _scan_phone(pivot_task_id, exec_val)
        elif resolved_type == "domain":
            _scan_domain(pivot_task_id, exec_val)
        elif resolved_type == "username":
            _scan_username(pivot_task_id, exec_val)
        else:
            _scan_batch_21_60_target(pivot_task_id, resolved_type, exec_val)

        # Ensure the full collector set ran with high concurrency (max_workers=64)
        if resolved_type in ("phone", "url", "keyword") and not _is_revoked(pivot_task_id):
            free_raw = run_all_free_modules(resolved_type, exec_val, max_workers=64)
            free_matches = _format_batch_01_matches(
                free_raw, exec_val, task_id=pivot_task_id, source_engine=f"Pivot ({resolved_type})"
            )
            _update_progress(
                pivot_task_id,
                f"Received {len(free_raw)} check results",
                free_matches,
                checked_increment=len(free_raw),
            )

        with task_store_lock:
            child_res = copy.deepcopy((task_store.get(pivot_task_id) or {}).get("result") or {})
        candidate_cards = list(child_res.get("matches") or [])

        # Merge deduplicated new cards into parent scan (live memory + SQLite)
        parent_dossier = None
        parent_query = clean_sel
        parent_scan_type = resolved_type
        parent_status = "COMPLETED"

        with task_store_lock:
            pt = task_store.get(parent_id)
            if pt and isinstance(pt.get("result"), dict):
                parent_dossier = copy.deepcopy(pt["result"])
                parent_query = pt.get("query", parent_query)
                parent_scan_type = pt.get("scan_type", parent_scan_type)

        if parent_dossier is None:
            try:
                db_item = get_investigation_dossier(parent_id)
                if db_item and isinstance(db_item.get("dossier"), dict):
                    parent_dossier = copy.deepcopy(db_item["dossier"])
                    parent_query = db_item.get("target_query", parent_query)
                    parent_scan_type = db_item.get("scan_type", parent_scan_type)
                    parent_status = db_item.get("status", "COMPLETED")
            except Exception as db_ex:
                logger.debug(f"Could not load parent dossier from SQLite: {db_ex}")

        if isinstance(parent_dossier, dict):
            excluded = get_excluded_items(parent_id)
            existing_matches = parent_dossier.setdefault("matches", [])
            seen_urls = {
                str(m.get("normalized_url") or m.get("url") or "").strip().lower()
                for m in existing_matches
                if isinstance(m, dict) and (m.get("normalized_url") or m.get("url"))
            }
            seen_keys = {
                _match_identity_key(m, parent_query)
                for m in existing_matches
                if isinstance(m, dict)
            }

            del_obj = parent_dossier.setdefault(
                "discovered_emails_and_links",
                {"emails": [], "links": [], "handles": [], "manual_keywords": []},
            )
            del_emails = del_obj.setdefault("emails", [])
            del_handles = del_obj.setdefault("handles", [])

            for c in candidate_cards:
                if not isinstance(c, dict):
                    continue
                raw_u = str(c.get("url") or "").strip()
                norm_u = normalize_profile_url(raw_u) if raw_u and raw_u != "#" else ""
                if raw_u in excluded or norm_u in excluded:
                    continue
                m_key = _match_identity_key(c, exec_val)
                if (norm_u and norm_u.lower() in seen_urls) or m_key in seen_keys:
                    continue

                c["normalized_url"] = norm_u
                c["discovered_via"] = source_note
                c["source_note"] = source_note
                c["is_new_discovery"] = True
                if not isinstance(c.get("confidence"), dict):
                    c["confidence"] = calculate_confidence_score(
                        c, exec_val, all_matches=existing_matches, about_briefing=parent_dossier.get("about_briefing")
                    )
                if c["confidence"].get("score", 0) < 55:
                    c["confidence"]["score"] = 60
                    c["confidence"]["level"] = "Medium"
                c["evidence_hash"] = compute_sha256(
                    f"{c.get('platform')}|{norm_u or raw_u}|{json.dumps(c.get('ids_data', {}), sort_keys=True)}"
                )
                existing_matches.append(c)
                added_cards.append(c)
                if norm_u:
                    seen_urls.add(norm_u.lower())
                seen_keys.add(m_key)

                ids = c.get("ids_data") if isinstance(c.get("ids_data"), dict) else {}
                for em in [ids.get("email"), ids.get("linked_email"), *(ids.get("emails") or [])]:
                    if isinstance(em, str) and "@" in em and em.lower() not in del_emails:
                        del_emails.append(em.lower())
                for u_cand in ids.get("pivot_usernames") or []:
                    u_s = str(u_cand).strip().lstrip("@")
                    if u_s and u_s not in del_handles:
                        del_handles.append(u_s)

            _get_pinned_context_and_preserve(parent_id, parent_query, existing_matches)
            parent_dossier["total_found"] = len(existing_matches)
            seal_observations(parent_dossier)
            parent_dossier["total_checked"] = int(parent_dossier.get("total_checked") or 0) + int(child_res.get("total_checked") or 0)

            with task_store_lock:
                pt = task_store.get(parent_id)
                if pt and isinstance(pt.get("result"), dict):
                    pt["result"] = copy.deepcopy(parent_dossier)
            try:
                save_investigation(parent_id, parent_query, parent_scan_type, parent_dossier, parent_status)
            except Exception as save_ex:
                logger.warning(f"Could not persist full pivot merge for {parent_id}: {save_ex}")
    except Exception as exc:
        err_msg = str(exc)
        logger.warning(f"Full pivot job error for '{clean_sel}': {exc}")
    finally:
        with task_store_lock:
            ptask = task_store.get(pivot_task_id)
            if ptask and ptask.get("state") != "REVOKED":
                res = ptask.setdefault("result", {})
                res["current_stage"] = "complete"
                res["pivot_added_cards"] = added_cards
                res["added_count"] = len(added_cards)
                ptask["state"] = "FAILURE" if err_msg else "SUCCESS"
                ptask["status"] = "Pivot failed" if err_msg else "completed"
                ptask["finished_at"] = monotonic()
                ptask["error"] = err_msg


def start_full_pivot_scan(
    parent_id: str,
    raw_query: str,
    scan_type: str = "auto",
    discovered_via: str | None = None,
) -> dict:
    """Dispatch an asynchronous full 1,610+ vector pivot task and immediately return pivot_task_id."""
    clean_sel = clean_pivot_selector(raw_query)
    if not clean_sel:
        raise ValueError("Target query required for pivot")

    req_type = (scan_type or "auto").strip().lower()
    if req_type in ("", "auto"):
        resolved_type = detect_identifier_type(clean_sel)
        if resolved_type == "username" and clean_sel.lower().startswith(("http://", "https://")):
            resolved_type = "url"
    else:
        resolved_type = req_type

    if resolved_type == "username":
        exec_val = clean_sel.lstrip("@").strip()
    elif resolved_type == "domain":
        exec_val = normalize_domain_input(clean_sel) or clean_sel.lstrip("@").strip()
    elif resolved_type == "email":
        exec_val = clean_sel.strip().lower()
    else:
        exec_val = clean_sel
    if not exec_val:
        exec_val = clean_sel

    clean_via = clean_pivot_selector(discovered_via) if discovered_via else clean_sel
    source_note = f"Pivoted from {clean_via or clean_sel}"
    total_vectors = get_total_intelligence_vectors()["total"]
    pivot_task_id = str(uuid.uuid4())
    started_iso = datetime.utcnow().isoformat() + "Z"

    with task_store_lock:
        _purge_expired_tasks_locked(monotonic())
        task_store[pivot_task_id] = {
            "task_id": pivot_task_id,
            "query": clean_sel,
            "scan_type": resolved_type,
            "parent_id": parent_id,
            "state": "PENDING",
            "status": f"⚡ Pivoting on {clean_sel} (0/{total_vectors} vectors)...",
            "result": {
                "query": clean_sel,
                "scan_type": resolved_type,
                "parent_id": parent_id,
                "discovered_via": source_note,
                "current_stage": "pivot",
                "started_at": started_iso,
                "total_checked": 0,
                "total_found": 0,
                "matches": [],
                "avatars": [],
                "banners": [],
                "registered_emails": [],
                "discovered_emails_and_links": {"emails": [], "links": [], "handles": []},
                "public_records": {},
                "telecom_intelligence": {},
                "messaging_presence": [],
                "source_telemetry": {"total_checked": 0, "successful_checks": 0, "rate_limited_checks": 0, "blocked_checks": 0, "rate_limited_sources": [], "blocked_sources": []},
                "pivot_added_cards": [],
                "added_count": 0,
            },
            "error": None,
            "created_at": monotonic(),
            "finished_at": None,
        }
        fut = job_manager.executor.submit(
            _run_full_pivot_job, pivot_task_id, parent_id, clean_sel, exec_val, resolved_type, source_note
        )
        task_futures[pivot_task_id] = fut

    return {
        "pivot_task_id": pivot_task_id,
        "task_id": pivot_task_id,
        "parent_scan_id": parent_id,
        "status": "running",
        "query": clean_sel,
        "scan_type": resolved_type,
        "discovered_via": source_note,
        "current": 0,
        "total": total_vectors,
    }
