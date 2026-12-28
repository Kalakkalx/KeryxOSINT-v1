import os
import json
import re
import secrets
import asyncio
import csv
import io
import uuid
import hashlib
import importlib.util
from datetime import datetime, timezone
from html import escape as html_escape
from urllib.parse import urlparse
from dotenv import load_dotenv
from PIL import Image

load_dotenv()

from flask import Flask, render_template, request, jsonify, Response, send_from_directory
from scanner import (
    start_scan,
    start_deep_scan,
    start_dark_scan,
    get_scan_status,
    cancel_scan,
    get_scanner_capabilities,
    detect_identifier_type,
    add_manual_pivot_item,
    remove_manual_pivot_item,
    clean_pivot_selector,
    run_bounded_pivot,
    start_full_pivot_scan
)
from database import (
    list_investigations,
    get_investigation_dossier,
    update_investigation_notes,
    delete_investigation,
    clear_all_investigations,
    set_match_action,
    get_match_actions,
    exclude_item,
    get_excluded_items,
    is_item_excluded,
    save_keyword_pivots,
    get_keyword_pivots,
    update_keyword_pivot_status,
    merge_child_into_parent,
    pin_or_unpin_card,
    get_pinned_cards,
    search_vault_fts
)
from core.finding_quality import usable_card
from reports.founder_note import append_founder_note
from core.audit import record_audit_event, get_audit_trail
from core.observability import metrics_registry
from core.cache import public_cache
from core.network_policy import rate_limiter
from core.governance import check_consent_requirement, set_case_retention, get_case_retention
from forensics import archive_url_wayback, compute_sha256
from config.security import is_safe_url, validate_auth_token, get_or_create_api_token
from storage.evidence_store import BASE_STORAGE_DIR
from modules.images.dhash import compute_dhash, extract_exif_metadata, hamming_distance
from core.normalization import extract_handle_from_url
from modules.domain_lookup import normalize_domain_input
from modules.lmstudio_analyst import chat_with_lmstudio_report
from modules.free_batch_471_520 import generate_executive_risk_matrix, reconstruct_chronological_timeline

app = Flask(__name__)
app.config["SECRET_KEY"] = os.getenv("SECRET_KEY") or secrets.token_urlsafe(32)

PDF_MAX_BYTES = 15 * 1024 * 1024
PDF_MAX_PAGES = 100
PDF_MAX_TEXT = 2_000_000
_pdf_documents: dict[str, dict] = {}
IMAGE_MAX_BYTES = 10 * 1024 * 1024
IMAGE_MAX_TOTAL_BYTES = 35 * 1024 * 1024
IMAGE_MAX_PHOTOS = 5


def _suggest_pdf_keywords(text: str, limit: int = 40) -> list[str]:
    stopwords = {"about", "after", "again", "against", "could", "would", "there", "their", "which", "where", "when", "from", "with", "that", "this", "have", "were", "will", "your", "into", "also", "such", "than", "then", "these", "those", "using", "public", "document"}
    words = re.findall(r"[A-Za-z][A-Za-z0-9_@.-]{3,}", text.lower())
    counts: dict[str, int] = {}
    for word in words:
        word = word.strip("._-")
        if len(word) >= 4 and word not in stopwords and not word.isdigit():
            counts[word] = counts.get(word, 0) + 1
    return [word for word, _count in sorted(counts.items(), key=lambda pair: (-pair[1], pair[0]))[:limit]]


@app.route('/api/pdf/prepare', methods=['POST'])
def prepare_pdf_investigation():
    """Extract bounded PDF text in memory and return selectable keyword candidates."""
    upload = request.files.get('file')
    if not upload or not upload.filename:
        return jsonify({"error": "Choose a PDF file first."}), 400
    if not upload.filename.lower().endswith('.pdf'):
        return jsonify({"error": "Only PDF files are supported."}), 400
    raw = upload.read(PDF_MAX_BYTES + 1)
    if len(raw) > PDF_MAX_BYTES:
        return jsonify({"error": "PDF must be 15 MB or smaller."}), 413
    if not raw.startswith(b"%PDF"):
        return jsonify({"error": "The uploaded file is not a valid PDF."}), 400
    try:
        try:
            from pypdf import PdfReader
        except ImportError:
            from PyPDF2 import PdfReader
        reader = PdfReader(io.BytesIO(raw), strict=False)
        if len(reader.pages) > PDF_MAX_PAGES:
            return jsonify({"error": "PDF must contain 100 pages or fewer."}), 413
        text_parts = []
        for page in reader.pages:
            text_parts.append(page.extract_text() or "")
        text = "\n".join(text_parts)[:PDF_MAX_TEXT]
    except Exception as exc:
        return jsonify({"error": f"Could not extract PDF text: {exc}"}), 400

    document_id = str(uuid.uuid4())
    _pdf_documents[document_id] = {
        "filename": upload.filename[:180],
        "sha256": hashlib.sha256(raw).hexdigest(),
        "page_count": len(reader.pages),
        "text": text,
    }
    while len(_pdf_documents) > 10:
        _pdf_documents.pop(next(iter(_pdf_documents)))
    keywords = _suggest_pdf_keywords(text)
    return jsonify({
        "document_id": document_id,
        "filename": upload.filename[:180],
        "sha256": _pdf_documents[document_id]["sha256"],
        "page_count": len(reader.pages),
        "character_count": len(text),
        "text_preview": text[:900],
        "keywords": keywords,
    }), 200


@app.route('/api/pdf/scan', methods=['POST'])
def start_pdf_investigation():
    data = request.get_json(silent=True) or {}
    consent = check_consent_requirement("keyword", bool(data.get("consent_acknowledged", False)), enforce=True)
    if not consent.get("allowed", False):
        return jsonify({"error": consent.get("notice", "Authorization acknowledgement is required."), "consent_required": True}), 403
    document_id = str(data.get("document_id") or "")
    document = _pdf_documents.get(document_id)
    if not document:
        return jsonify({"error": "PDF preparation expired. Upload the document again."}), 404
    raw_stages = data.get("stage_keywords") if isinstance(data.get("stage_keywords"), dict) else {}
    stage_keywords = {}
    for stage in ("scan", "deep", "dark"):
        values = raw_stages.get(stage, [])
        if isinstance(values, str):
            values = values.split(",")
        stage_keywords[stage] = [str(value).strip()[:120] for value in values if str(value).strip()][:12]
    if not stage_keywords["scan"]:
        return jsonify({"error": "Select at least one keyword for the initial scan."}), 400
    try:
        task_id, resolved_type = start_scan(
            stage_keywords["scan"][0],
            scan_type="keyword",
            priority_keywords=stage_keywords["scan"],
            stage_keywords=stage_keywords,
            document_context={"document_id": document_id, "filename": document["filename"], "sha256": document["sha256"], "page_count": document["page_count"]},
        )
    except (RuntimeError, ValueError) as exc:
        return jsonify({"error": str(exc)}), 429 if isinstance(exc, RuntimeError) else 400
    return jsonify({"task_id": task_id, "scan_type": resolved_type, "document": {k: document[k] for k in ("filename", "sha256", "page_count")}, "stage_keywords": stage_keywords}), 202


@app.route('/api/images/analyze', methods=['POST'])
def analyze_uploaded_images():
    """Analyze one profile image and up to five reference photos in memory."""
    profile = request.files.get('profile_image')
    photos = request.files.getlist('photo_images')
    if not profile or not profile.filename:
        return jsonify({"error": "Choose a profile picture first."}), 400
    if len(photos) > IMAGE_MAX_PHOTOS:
        return jsonify({"error": "Upload up to five normal photos."}), 400
    try:
        from PIL import Image
        from modules.images.dhash import compute_dhash, extract_exif_metadata, hamming_distance
        from modules.images.image_osint import extract_full_image_forensics, search_image_across_internet
    except ImportError:
        return jsonify({"error": "Pillow is required for image analysis."}), 503

    def inspect_upload(upload, with_forensics: bool = False):
        raw = upload.read(IMAGE_MAX_BYTES + 1)
        if not raw or len(raw) > IMAGE_MAX_BYTES:
            raise ValueError(f"{upload.filename}: image must be 10 MB or smaller")
        try:
            with Image.open(io.BytesIO(raw)) as image:
                image.verify()
            with Image.open(io.BytesIO(raw)) as image:
                width, height = image.size
                if width > 8000 or height > 8000:
                    raise ValueError(f"{upload.filename}: dimensions must be 8000px or smaller")
                image_format = image.format or "unknown"
        except Exception as exc:
            raise ValueError(f"{upload.filename}: invalid image ({exc})") from exc
        info = {
            "filename": upload.filename[:180],
            "sha256": hashlib.sha256(raw).hexdigest(),
            "bytes": len(raw),
            "format": image_format,
            "width": width,
            "height": height,
            "dhash": compute_dhash(raw),
            "exif": extract_exif_metadata(raw),
        }
        if with_forensics:
            info["_raw"] = raw
            info["forensics"] = extract_full_image_forensics(raw, filename=upload.filename[:180])
        return info

    try:
        profile_info = inspect_upload(profile, with_forensics=True)
        photo_info = [inspect_upload(item) for item in photos if item and item.filename]
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    if profile_info["bytes"] + sum(item["bytes"] for item in photo_info) > IMAGE_MAX_TOTAL_BYTES:
        return jsonify({"error": "Combined upload size must be 35 MB or smaller."}), 413

    raw_bytes = profile_info.pop("_raw", b"")
    forensics = profile_info.get("forensics") or {}
    search_web_flag = str(request.form.get("search_web", "true")).strip().lower() not in ("false", "0", "no")
    internet_search = (
        search_image_across_internet(raw_bytes, forensics, filename=profile_info["filename"])
        if search_web_flag
        else {"queries_executed": [], "sha256_matches": [], "web_matches": [], "reverse_search_links": {}, "limitations": []}
    )

    comparisons = []
    for index, photo in enumerate(photo_info, start=1):
        distance = hamming_distance(profile_info["dhash"], photo["dhash"])
        similarity = round(((64 - distance) / 64) * 100) if profile_info["dhash"] and photo["dhash"] else None
        comparisons.append({
            "profile": profile_info["filename"],
            "photo": photo["filename"],
            "photo_index": index,
            "same_sha256": profile_info["sha256"] == photo["sha256"],
            "hamming_distance": distance,
            "visual_similarity_percent": similarity,
            "assessment": "exact_file_match" if profile_info["sha256"] == photo["sha256"] else ("high_visual_similarity" if similarity is not None and similarity >= 82 else "different_or_uncertain"),
        })
    return jsonify({
        "profile": profile_info,
        "forensics": forensics,
        "internet_search": internet_search,
        "photos": photo_info,
        "comparisons": comparisons,
        "limits": {"max_photos": IMAGE_MAX_PHOTOS, "max_file_bytes": IMAGE_MAX_BYTES, "max_total_bytes": IMAGE_MAX_TOTAL_BYTES},
        "notice": "Visual similarity is a lead for review, not proof that images depict the same person.",
    }), 200


@app.route('/api/images/analyze-url', methods=['POST'])
def analyze_image_by_url():
    """Download a public image URL safely, extract full forensics/EXIF, and search SHA-256 across the internet."""
    data = request.get_json(silent=True) or {}
    image_url = str(data.get("image_url") or "").strip()
    if not image_url:
        return jsonify({"error": "image_url is required."}), 400
    try:
        from PIL import Image
        from modules.images.image_osint import (
            download_and_verify_image_url,
            extract_full_image_forensics,
            search_image_across_internet,
        )
        raw, fname = download_and_verify_image_url(image_url, max_bytes=IMAGE_MAX_BYTES)
        with Image.open(io.BytesIO(raw)) as image:
            image.verify()
        forensics = extract_full_image_forensics(raw, filename=fname)
        search_web_flag = bool(data.get("search_web", True))
        internet_search = (
            search_image_across_internet(raw, forensics, filename=fname, image_url=image_url)
            if search_web_flag
            else {"queries_executed": [], "sha256_matches": [], "web_matches": [], "reverse_search_links": {}, "limitations": []}
        )
        profile_info = {
            "filename": fname,
            "sha256": forensics["hashes"]["sha256"],
            "bytes": forensics["bytes"],
            "format": forensics["format"],
            "width": forensics["width"],
            "height": forensics["height"],
            "dhash": forensics["hashes"]["dhash"],
            "exif": forensics["all_metadata"],
        }
        return jsonify({
            "profile": profile_info,
            "forensics": forensics,
            "internet_search": internet_search,
            "photos": [],
            "comparisons": [],
            "notice": "Visual similarity is a lead for review, not proof that images depict the same person.",
        }), 200
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    except Exception as exc:
        return jsonify({"error": f"Image URL analysis failed: {exc}"}), 500


@app.route('/')
def index():
    dashboard = render_template('index.html')
    stylesheet = '<link rel="stylesheet" href="/static/css/workspace.css">'
    dashboard = dashboard.replace('</head>', stylesheet + '</head>', 1)
    about = render_template('founder_note.html')
    # Keep the note in normal document flow, outside the dashboard's flex footer.
    anchor = '</footer>' if '</footer>' in dashboard else '</body>'
    if anchor == '</body>':
        return dashboard.replace(anchor, about + anchor, 1)
    return dashboard.replace(anchor, anchor + about, 1)


@app.route('/api/search', methods=['POST'])
def trigger_search():
    data = request.get_json(silent=True) or {}
    if not isinstance(data, dict):
        data = {}

    consent = check_consent_requirement(
        str(data.get("type", "auto")).strip().lower(),
        bool(data.get("consent_acknowledged", False)),
        enforce=True
    )
    if not consent.get("allowed", False):
        return jsonify({"error": consent.get("notice", "Authorization acknowledgement is required."), "consent_required": True}), 403

    raw_type = data.get('type', 'auto')
    scan_type = raw_type.strip().lower() if isinstance(raw_type, str) else ''

    # Multi-vector / Combo Scan (Username + Email + Phone)
    raw_username = data.get('username') or ''
    username = raw_username.strip().lstrip('@') if isinstance(raw_username, str) else ''
    raw_email = data.get('email') or ''
    email = raw_email.strip().lower() if isinstance(raw_email, str) else ''
    raw_phone = data.get('phone') or ''
    phone = raw_phone.strip() if isinstance(raw_phone, str) else ''
    parent_scan_id = data.get('parent_scan_id') or data.get('parent_id') or ''
    discovered_via = data.get('discovered_via') or ''

    if scan_type in ("combo", "all", "unified"):
        if not username and not email and not phone:
            raw_query = data.get('query') or ''
            query = raw_query.strip() if isinstance(raw_query, str) else ''
            if not query:
                return jsonify({"error": "Please enter at least one: username, email, or phone number."}), 400
            det = detect_identifier_type(query)
            if det == "email":
                email = query.lower()
            elif det == "phone":
                phone = query
            else:
                username = query.lstrip('@')

        combo_parts = []
        if username:
            combo_parts.append(f"@{username}")
        if email:
            combo_parts.append(email)
        if phone:
            combo_parts.append(phone)
        composite_query = " · ".join(combo_parts)

        try:
            if parent_scan_id:
                task_id, resolved_type = start_scan(
                    composite_query,
                    scan_type="combo",
                    combo_targets={"username": username, "email": email, "phone": phone},
                    parent_id=parent_scan_id,
                    discovered_via=discovered_via
                )
            else:
                task_id, resolved_type = start_scan(
                    composite_query,
                    scan_type="combo",
                    combo_targets={"username": username, "email": email, "phone": phone}
                )
        except RuntimeError as error:
            return jsonify({"error": str(error)}), 429
        except ValueError as error:
            return jsonify({"error": str(error)}), 400

        return jsonify({
            "task_id": task_id,
            "parent_scan_id": parent_scan_id or None,
            "status": "Scan initiated",
            "query": composite_query,
            "scan_type": "combo",
            "discovered_via": discovered_via or None,
            "current_stage": "scan",
            "next_stage": "deep"
        }), 202

    # Standard single-target search
    raw_query = data.get('query') or data.get('username') or ''
    query = raw_query.strip() if isinstance(raw_query, str) else ''

    if not query:
        return jsonify({"error": "Please enter a username, email, phone number, or domain."}), 400

    if len(query) > 254:
        return jsonify({"error": "Search input must be 254 characters or fewer."}), 400

    # URL-to-Handle Auto-Cleaner: extract handle if full profile URL is entered
    if scan_type != "domain" and (query.startswith(("http://", "https://")) or any(s in query.lower() for s in ("instagram.com/", "twitter.com/", "x.com/", "github.com/", "linkedin.com/in/", "t.me/", "youtube.com/@"))):
        cleaned_handle = extract_handle_from_url(query)
        if cleaned_handle:
            query = cleaned_handle

    if scan_type not in ("auto", "username", "email", "phone", "domain", "combo"):
        return jsonify({"error": "Search type must be auto, username, email, phone, domain, or combo."}), 400

    if scan_type in ("auto", "username") and not query.lstrip('@').strip():
        return jsonify({"error": "Enter a username after the @ symbol."}), 400
    if scan_type == "email" and detect_identifier_type(query) != "email":
        return jsonify({"error": "Enter a valid email address for email search."}), 400
    if scan_type == "domain":
        query = normalize_domain_input(query)
        if not query:
            return jsonify({"error": "Enter a valid domain name (e.g., example.com)."}), 400

    try:
        if parent_scan_id:
            task_id, resolved_type = start_scan(
                query,
                scan_type=scan_type,
                parent_id=parent_scan_id,
                discovered_via=discovered_via
            )
        else:
            task_id, resolved_type = start_scan(query, scan_type)
    except RuntimeError as error:
        return jsonify({"error": str(error)}), 429
    except ValueError as error:
        return jsonify({"error": str(error)}), 400

    return jsonify({
        "task_id": task_id,
        "parent_scan_id": parent_scan_id or None,
        "status": "Scan initiated",
        "query": query,
        "scan_type": resolved_type,
        "discovered_via": discovered_via or None,
        "current_stage": "scan",
        "next_stage": "deep"
    }), 202


@app.route('/api/search/batch', methods=['POST'])
def trigger_batch_search():
    """Batch / Bulk Search Mode: Queues up to 20 targets entered one per line or as a list."""
    data = request.get_json(silent=True) or {}
    consent = check_consent_requirement(
        str(data.get("type", "auto")).strip().lower(),
        bool(data.get("consent_acknowledged", False)),
        enforce=True
    )
    if not consent.get("allowed", False):
        return jsonify({"error": consent.get("notice", "Authorization acknowledgement is required."), "consent_required": True}), 403
    raw_targets = data.get("targets") or data.get("queries") or []
    scan_type = str(data.get("type", "auto")).strip().lower()

    if isinstance(raw_targets, str):
        targets = [t.strip() for t in raw_targets.splitlines() if t.strip()]
    elif isinstance(raw_targets, list):
        targets = [str(t).strip() for t in raw_targets if str(t).strip()]
    else:
        targets = []

    if not targets:
        return jsonify({"error": "Please provide at least one target for batch scanning."}), 400

    if len(targets) > 20:
        targets = targets[:20]

    tasks = []
    for target in targets:
        # Auto-clean URL if social URL pasted
        clean_target = target
        if scan_type != "domain" and (clean_target.startswith(("http://", "https://")) or any(s in clean_target.lower() for s in ("instagram.com/", "twitter.com/", "x.com/", "github.com/", "linkedin.com/in/", "t.me/", "youtube.com/@"))):
            ext = extract_handle_from_url(clean_target)
            if ext:
                clean_target = ext

        try:
            t_id, r_type = start_scan(clean_target, scan_type=scan_type)
            tasks.append({
                "query": clean_target,
                "task_id": t_id,
                "scan_type": r_type,
                "status": "Scan initiated"
            })
        except Exception as ex:
            tasks.append({
                "query": clean_target,
                "task_id": None,
                "error": str(ex),
                "status": "Failed to queue"
            })

    return jsonify({
        "batch_count": len(tasks),
        "tasks": tasks
    }), 202


@app.route('/api/scan/<task_id>/deep', methods=['POST'])
def trigger_deep_scan(task_id: str):
    """Stage 2: Dispatches Deep Scan on discovered pivots and entity keywords."""
    try:
        res_id = start_deep_scan(task_id)
        return jsonify({
            "task_id": res_id,
            "status": "Deep scan initiated",
            "current_stage": "deep"
        }), 202
    except KeyError:
        return jsonify({"error": "Task not found"}), 404
    except RuntimeError as e:
        return jsonify({"error": str(e)}), 429
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route('/api/scan/<task_id>/dark', methods=['POST'])
def trigger_dark_scan(task_id: str):
    """Stage 3: Dispatches Dark Scan for cross-vector correlation and synthesis."""
    try:
        res_id = start_dark_scan(task_id)
        return jsonify({
            "task_id": res_id,
            "status": "Dark scan initiated",
            "current_stage": "dark"
        }), 202
    except KeyError:
        return jsonify({"error": "Task not found"}), 404
    except RuntimeError as e:
        return jsonify({"error": str(e)}), 429
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route('/api/scan/<scan_id>/item', methods=['DELETE', 'POST'])
@app.route('/api/scan/<scan_id>/item/delete', methods=['POST'])
def remove_scan_item(scan_id: str):
    """Part 1: Deletes an individual result item, profile card, email, link, or keyword from a scan."""
    data = request.get_json(silent=True) or {}
    item_type = data.get("type") or request.args.get("type", "match")
    item_value = data.get("value") or data.get("url") or data.get("id") or request.args.get("value", "")

    if not item_value:
        return jsonify({"error": "Missing item value to delete"}), 400

    result = exclude_item(scan_id, item_type, str(item_value))
    if item_type == "manual_keyword":
        remove_manual_pivot_item(scan_id, str(item_value))
    record_audit_event(scan_id, "exclude_item", target_type=item_type, target_value=str(item_value))
    return jsonify(result), 200


@app.route('/api/scan/<scan_id>/item/<path:item_id>', methods=['DELETE'])
def remove_scan_item_by_path(scan_id: str, item_id: str):
    """Path-based deletion endpoint for scan items."""
    item_type = request.args.get("type", "match")
    result = exclude_item(scan_id, item_type, str(item_id))
    if item_type == "manual_keyword":
        remove_manual_pivot_item(scan_id, str(item_id))
    return jsonify(result), 200


@app.route('/api/pivot', methods=['POST'])
@app.route('/api/scan/<parent_id>/pivot', methods=['POST'])
def trigger_parent_pivot(parent_id: str = ''):
    """Part 1: Dispatch async full 1,610+ vector pivot task and return pivot_task_id."""
    data = request.get_json(silent=True) or {}
    parent_id = (parent_id or data.get('parent_scan_id') or data.get('parent_id') or '').strip()
    raw_query = data.get('query') or data.get('target') or ''
    query = clean_pivot_selector(raw_query)
    if not query:
        return jsonify({"error": "Target query required for pivot"}), 400

    scan_type = str(data.get('type', 'auto') or 'auto').strip().lower()
    raw_via = data.get('discovered_via') or ''
    clean_via = clean_pivot_selector(raw_via) or query

    if data.get('manual') and parent_id:
        add_manual_pivot_item(parent_id, clean_pivot_selector(data.get('raw_value') or query), scan_type)

    try:
        pivot_meta = start_full_pivot_scan(
            parent_id=parent_id,
            raw_query=query,
            scan_type=scan_type,
            discovered_via=clean_via,
        )
        return jsonify(pivot_meta), 202
    except ValueError as err:
        return jsonify({"error": str(err)}), 400
    except Exception as exc:
        return jsonify({
            "status": "completed",
            "state": "FAILURE",
            "parent_scan_id": parent_id,
            "query": query,
            "scan_type": scan_type,
            "added_count": 0,
            "cards": [],
            "error": str(exc),
        }), 200


@app.route('/api/scan/<scan_id>/keywords', methods=['GET'])
def get_scan_keywords(scan_id: str):
    """Part 1: Returns top 20 ranked, high-signal keywords/entities for the scan."""
    status_info = get_scan_status(scan_id)
    if "result" in status_info and status_info["result"].get("top_keywords"):
        return jsonify({"keywords": status_info["result"]["top_keywords"][:20]}), 200

    db_dossier = get_investigation_dossier(scan_id)
    if db_dossier and db_dossier.get("dossier"):
        kw = db_dossier["dossier"].get("top_keywords", [])
        if kw:
            return jsonify({"keywords": kw[:20]}), 200

    kws = get_keyword_pivots(scan_id)
    return jsonify({"keywords": kws}), 200


@app.route('/api/scan/<scan_id>/keywords/<path:keyword>', methods=['DELETE'])
@app.route('/api/scan/<scan_id>/keywords/dismiss', methods=['POST'])
def dismiss_scan_keyword(scan_id: str, keyword: str = None):
    """Part 1: Dismisses/deletes a keyword from the pivot panel and blacklists it."""
    if not keyword:
        data = request.get_json(silent=True) or {}
        keyword = data.get("keyword", "")

    if not keyword:
        return jsonify({"error": "Keyword required"}), 400

    update_keyword_pivot_status(scan_id, keyword, "dismissed")
    exclude_item(scan_id, "keyword", keyword)
    return jsonify({"success": True, "dismissed": keyword}), 200


@app.route('/api/status/<task_id>', methods=['GET'])
def check_status(task_id: str):
    status_info = get_scan_status(task_id)
    if status_info.get("error") == "Task not found":
        # Check if it was saved in persistent database!
        db_dossier = get_investigation_dossier(task_id)
        if db_dossier and db_dossier.get("dossier"):
            d = db_dossier["dossier"]
            return jsonify({
                "task_id": task_id,
                "query": db_dossier["target_query"],
                "scan_type": db_dossier["scan_type"],
                "current_stage": d.get("current_stage", "scan"),
                "next_stage": d.get("next_stage", "deep"),
                "state": "SUCCESS",
                "status": f"Loaded from Persistent Vault ({db_dossier['created_at']})",
                "error": None,
                "result": d
            }), 200
        return jsonify(status_info), 404
    return jsonify(status_info), 200


@app.route('/api/cancel/<task_id>', methods=['POST'])
def abort_scan(task_id: str):
    success = cancel_scan(task_id)
    if not success:
        return jsonify({"error": "Task not found"}), 404
    return jsonify({"task_id": task_id, "status": "revoked"}), 200


@app.route('/api/investigations', methods=['GET'])
def get_investigations_list():
    """Returns list of past investigations from the SQLite vault."""
    try:
        items = list_investigations(limit=60)
        return jsonify({"investigations": items}), 200
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route('/api/investigations/<investigation_id>', methods=['GET'])
def load_investigation(investigation_id: str):
    """Loads a full investigation dossier from the database."""
    item = get_investigation_dossier(investigation_id)
    if not item:
        return jsonify({"error": "Investigation not found"}), 404
    return jsonify(item), 200


@app.route('/api/investigations/<investigation_id>/notes', methods=['POST'])
def save_notes(investigation_id: str):
    """Saves investigator notes and tags for a case."""
    data = request.get_json(silent=True) or {}
    notes = data.get("notes", "")
    tags = data.get("tags", "")
    update_investigation_notes(investigation_id, notes, tags)
    return jsonify({"success": True}), 200


@app.route('/api/investigations/<investigation_id>', methods=['DELETE'])
def remove_investigation(investigation_id: str):
    """Deletes an investigation from the database with auth validation (ERR-04)."""
    if not validate_auth_token(request):
        return jsonify({"error": "Unauthorized: invalid or missing local API token"}), 401
    success = delete_investigation(investigation_id)
    return jsonify({"success": success}), 200


@app.route('/api/investigations/clear', methods=['POST', 'DELETE'])
@app.route('/api/investigations', methods=['DELETE'])
def clear_vault():
    """Permanently clears all investigations and resets the vault with auth validation (ERR-04)."""
    if not validate_auth_token(request):
        return jsonify({"error": "Unauthorized: invalid or missing local API token"}), 401
    try:
        success = clear_all_investigations()
        return jsonify({"success": success, "message": "All investigations in Vault cleared."}), 200
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route('/api/investigations/<investigation_id>/export/pdf', methods=['GET'])
def export_investigation_pdf(investigation_id: str):
    """Exports full investigation dossier as a professional PDF report directly from SQLite."""
    item = get_investigation_dossier(investigation_id)
    if not item or not item.get("dossier"):
        return jsonify({"error": "Investigation not found"}), 404
    try:
        from reports.pdf_exporter import generate_dossier_pdf
        pdf_bytes = append_founder_note(generate_dossier_pdf(item["dossier"]))
        return Response(
            pdf_bytes,
            mimetype="application/pdf",
            headers={"Content-Disposition": f"attachment; filename=KeryxOSINT_{investigation_id}.pdf"}
        )
    except Exception as e:
        return jsonify({"error": f"PDF export failed: {e}"}), 500


@app.route('/api/investigations/<investigation_id>/export/json', methods=['GET'])
def export_investigation_json(investigation_id: str):
    """Exports raw investigation dossier as a structured JSON file."""
    item = get_investigation_dossier(investigation_id)
    if not item or not item.get("dossier"):
        return jsonify({"error": "Investigation not found"}), 404
    return Response(
        json.dumps(item["dossier"], indent=2),
        mimetype="application/json",
        headers={"Content-Disposition": f"attachment; filename=KeryxOSINT_{investigation_id}.json"}
    )


@app.route('/api/evidence/<path:filepath>', methods=['GET'])
def serve_evidence_file(filepath: str):
    """Serves locally cached avatars and web image artifacts securely."""
    clean_path = os.path.normpath(filepath).lstrip(r"\/")
    full_path = os.path.join(BASE_STORAGE_DIR, clean_path)
    if not full_path.startswith(BASE_STORAGE_DIR) or not os.path.exists(full_path):
        return jsonify({"error": "Evidence artifact not found"}), 404
    directory = os.path.dirname(full_path)
    filename = os.path.basename(full_path)
    return send_from_directory(directory, filename)


@app.route('/api/auth/token', methods=['GET'])
def get_auth_token_info():
    """Returns the local API token for local tool integrations."""
    token = get_or_create_api_token()
    return jsonify({"api_token": token, "status": "active"}), 200


@app.route('/api/investigations/<investigation_id>/export/csv', methods=['GET'])
def export_investigation_csv(investigation_id: str):
    """Exports full investigation dossier as a spreadsheet-ready CSV file."""
    item = get_investigation_dossier(investigation_id)
    if not item or not item.get("dossier"):
        return jsonify({"error": "Investigation not found"}), 404

    output = io.StringIO()
    writer = csv.writer(output, quoting=csv.QUOTE_MINIMAL)
    writer.writerow([
        "Platform", "Category", "Confidence Score (%)", "Confidence Level",
        "URL", "Title", "Display Name / Handle", "Avatar URL",
        "Bio / Snippet", "Source Engine", "Evidence SHA-256", "Pinned", "Dismissed",
        "Evidence ID", "Observed At", "Collector", "Collector Version", "HTTP Status", "Evidence Type"
    ])

    dossier = item["dossier"]
    matches = dossier.get("matches", [])
    for m in matches:
        conf = m.get("confidence", {})
        ids = m.get("ids_data", {})
        name_or_handle = ids.get("fullname") or ids.get("name") or ids.get("display_name") or m.get("handle") or ""
        bio = ids.get("bio") or ids.get("headline") or ids.get("about") or ids.get("details") or ""
        row = [
            m.get("platform", ""),
            m.get("category", ""),
            conf.get("score", 0),
            conf.get("level", ""),
            m.get("url", ""),
            m.get("title", ""),
            name_or_handle,
            m.get("avatar", ""),
            str(bio).replace("\r", " ").replace("\n", " "),
            m.get("source_engine", ""),
            m.get("evidence_hash", ""),
            "YES" if m.get("is_pinned") else "NO",
            "YES" if m.get("is_dismissed") else "NO",
            m.get("evidence_id"), m.get("observed_at"), m.get("module"),
            m.get("collector_version"), m.get("http_status"), m.get("evidence_type"),
        ]
        # Keep text from external sources literal when opened in a spreadsheet.
        writer.writerow([
            "'" + value if isinstance(value, str) and value.lstrip().startswith(("=", "+", "-", "@")) else value
            for value in row
        ])

    csv_bytes = output.getvalue().encode("utf-8-sig")
    return Response(
        csv_bytes,
        mimetype="text/csv",
        headers={"Content-Disposition": f"attachment; filename=KeryxOSINT_{investigation_id}.csv"}
    )


@app.route('/api/investigations/<investigation_id>/match_action', methods=['POST'])
def update_match_user_action(investigation_id: str):
    """Saves user manual Pin or Dismiss (False Positive) actions in SQLite."""
    data = request.get_json(silent=True) or {}
    url = data.get("url", "").strip()
    action = data.get("action", "").strip().lower()

    if not url or action not in ("pin", "unpin", "dismiss", "undismiss"):
        return jsonify({"error": "Invalid url or action (must be pin, unpin, dismiss, undismiss)"}), 400

    success = set_match_action(investigation_id, url, action)
    return jsonify({"success": success, "url": url, "action": action}), 200


@app.route('/api/pin-card', methods=['POST'])
def pin_card_endpoint():
    """Persistently pin or unpin a result card for a target and scan."""
    data = request.get_json(silent=True) or {}
    target = str(data.get("target") or "").strip()
    card = data.get("card") if isinstance(data.get("card"), dict) else {}
    pinned = bool(data.get("pinned", True))
    scan_id = str(data.get("scan_id") or data.get("investigation_id") or "").strip()

    if not target and not scan_id and not card:
        return jsonify({"error": "Missing target or card payload"}), 400

    res = pin_or_unpin_card(target=target, card=card, pinned=pinned, scan_id=scan_id)
    return jsonify(res), 200


@app.route('/api/pinned-cards', methods=['GET'])
def list_pinned_cards_endpoint():
    """Retrieve all actively pinned cards for a target or scan_id."""
    target = str(request.args.get("target") or "").strip()
    scan_id = str(request.args.get("scan_id") or "").strip()
    cards = get_pinned_cards(target=target, scan_id=scan_id)
    return jsonify({"target": target, "pinned_cards": cards}), 200


@app.route('/static/cache/<path:filepath>', methods=['GET'])
def serve_cached_media(filepath: str):
    """Serves locally cached media (Instagram profile pictures, thumbnails, web images)."""
    cache_root = os.path.join(app.root_path, "static", "cache")
    clean_path = os.path.normpath(filepath).lstrip(r"\/")
    full_path = os.path.join(cache_root, clean_path)
    if not full_path.startswith(cache_root) or not os.path.exists(full_path):
        return jsonify({"error": "Cached media artifact not found"}), 404
    directory = os.path.dirname(full_path)
    filename = os.path.basename(full_path)
    return send_from_directory(directory, filename)


@app.route('/api/archive', methods=['POST'])
def archive_evidence():
    """Submits evidence URL to Wayback Machine for permanent archival with SSRF protection and evidence logging."""
    data = request.get_json(silent=True) or {}
    url = data.get("url", "")
    investigation_id = data.get("investigation_id", "")
    if not url or not isinstance(url, str):
        return jsonify({"error": "Invalid or missing URL"}), 400

    clean_url = url.strip()
    parsed = urlparse(clean_url)
    if parsed.scheme not in ("http", "https"):
        return jsonify({"error": "SSRF Blocked: Only http and https URLs can be archived"}), 400

    hostname = (parsed.hostname or "").lower()
    if not hostname or hostname in ("localhost", "127.0.0.1", "::1", "0.0.0.0"):
        return jsonify({"error": "SSRF Blocked: Localhost and loopback addresses are prohibited"}), 400

    if not is_safe_url(clean_url):
        return jsonify({"error": "SSRF Blocked: Destination points to private or restricted network"}), 400

    res = asyncio.run(archive_url_wayback(clean_url, investigation_id=investigation_id))
    return jsonify(res), 200


@app.route('/api/proxy/status', methods=['GET'])
def get_proxy_status():
    """Checks the status of the configured proxy and reports current egress IP."""
    import httpx
    proxy_url = os.getenv("KERYXOSINT_PROXY_URL", "").strip() or None
    if not proxy_url:
        return jsonify({
            "proxy_configured": False,
            "proxy_url": None,
            "status": "direct",
            "message": "No proxy configured; using direct local network interface."
        }), 200

    try:
        with httpx.Client(proxy=proxy_url, timeout=6.0) as client:
            res = client.get("https://api.ipify.org?format=json")
            if res.status_code == 200:
                ip_data = res.json()
                return jsonify({
                    "proxy_configured": True,
                    "proxy_url": proxy_url,
                    "status": "active",
                    "egress_ip": ip_data.get("ip"),
                    "message": "Proxy connection active and routing traffic."
                }), 200
    except Exception as e:
        return jsonify({
            "proxy_configured": True,
            "proxy_url": proxy_url,
            "status": "error",
            "error": str(e),
            "message": "Configured proxy could not be reached or timed out."
        }), 200


@app.route('/api/ai-chat', methods=['POST'])
def ai_follow_up_chat():
    """Optional multi-turn Q&A endpoint grounded in the active scan report via local LM Studio."""
    data = request.get_json(silent=True) or {}
    target = str(data.get("target") or "").strip()
    scan_context = data.get("scan_context") if isinstance(data.get("scan_context"), dict) else {}
    initial_brief = str(data.get("initial_brief") or "").strip()
    messages = data.get("messages") if isinstance(data.get("messages"), list) else []

    result = chat_with_lmstudio_report(
        target=target,
        scan_context=scan_context,
        initial_brief=initial_brief,
        messages=messages,
    )
    return jsonify(result), 200


@app.route('/api/vault-search', methods=['GET'])
def vault_full_text_search():
    """Local SQLite FTS5 full-text search across all historical investigations, cards, bios, emails, and notes."""
    q = str(request.args.get("q") or "").strip()
    limit_raw = request.args.get("limit", "30")
    limit = int(limit_raw) if str(limit_raw).isdigit() else 30
    results = search_vault_fts(q, limit=max(1, min(limit, 100)))
    return jsonify({"query": q, "count": len(results), "results": results}), 200


def _resolve_dossier_for_export(scan_id: str) -> dict | None:
    """Resolve dossier from live task_store or persisted SQLite Vault."""
    status = get_scan_status(scan_id)
    if isinstance(status, dict) and status.get("result"):
        return dict(status["result"])
    item = get_investigation_dossier(scan_id)
    if item and isinstance(item.get("dossier"), dict):
        return dict(item["dossier"])
    return None


@app.route('/export/dossier/<scan_id>', methods=['GET'])
def export_hollowboat_dossier(scan_id: str):
    """Generate a branded 'HOLLOWBOAT INTELLIGENCE — KeryxOSINT Dossier' PDF (or print HTML if ?format=html)."""
    dossier = _resolve_dossier_for_export(scan_id)
    if not dossier:
        return jsonify({"error": "Investigation dossier not found"}), 404

    target = str(dossier.get("query") or scan_id)
    scan_type = str(dossier.get("scan_type") or "auto").upper()
    matches = [m for m in (dossier.get("matches") or []) if usable_card(m)]
    pinned = [
        m for m in (dossier.get("pinned_cards") or get_pinned_cards(target, scan_id) or [])
        if isinstance(m, dict)
    ]
    for m in matches:
        if (m.get("is_pinned") or m.get("pinned")) and not any(p.get("url") == m.get("url") for p in pinned if p.get("url")):
            pinned.append(m)

    risk_res = generate_executive_risk_matrix(matches)
    risk_data = risk_res.get("data") or {"axes": {"identity": 0, "infrastructure": 0, "dark_and_breach": 0, "corporate_kyb": 0, "on_chain": 0}, "overall_score": 0}
    axes = risk_data.get("axes") or {}
    timeline_events = (reconstruct_chronological_timeline(matches).get("data") or {}).get("events") or []
    ai_brief = dossier.get("ai_brief") or {}
    ai_paras = [str(p) for p in (ai_brief.get("paragraphs") or []) if p]
    about_sum = str((dossier.get("about_briefing") or {}).get("summary") or "").strip()
    ev_hash = dossier.get("evidence_hash") or compute_sha256(json.dumps({"scan_id": scan_id, "target": target, "count": len(matches)}, sort_keys=True))
    now_utc = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    if request.args.get("format", "pdf").lower() == "html":
        rows_html = "".join(
            f"<tr><td>{html_escape(str(m.get('platform') or ''))}</td>"
            f"<td>{html_escape(str(m.get('category') or ''))}</td>"
            f"<td>{(m.get('confidence') or {}).get('score', 50)}%</td>"
            f"<td>{html_escape(str(m.get('url') or ''))}</td></tr>"
            for m in matches[:100]
        )
        pinned_html = "".join(
            f"<li><b>{html_escape(str(p.get('platform') or 'Anchor'))}</b>: {html_escape(str(p.get('url') or p.get('identifier') or ''))}</li>"
            for p in pinned[:20]
        ) or "<li>No pinned anchor cards recorded.</li>"
        ai_html = "".join(f"<p>{html_escape(p)}</p>" for p in (ai_paras or ([about_sum] if about_sum else ["No automated brief recorded."])))
        tl_html = "".join(f"<li><code>{html_escape(e['date'])}</code> — {html_escape(e['source'])} ({html_escape(e['field'])})</li>" for e in timeline_events[:25]) or "<li>No timestamped events recorded.</li>"
        html_doc = f"""<!DOCTYPE html><html><head><meta charset="utf-8"><title>HOLLOWBOAT INTELLIGENCE — {html_escape(target)}</title>
<style>body{{font-family:Arial,sans-serif;color:#0f172a;margin:32px;line-height:1.45}}h1{{color:#065f46;border-bottom:2px solid #10b981;padding-bottom:6px}}h2{{color:#0e7490;margin-top:22px}}table{{width:100%;border-collapse:collapse;font-size:12px}}th,td{{border:1px solid #cbd5e1;padding:6px;text-align:left}}th{{background:#f1f5f9}}.hash{{font-family:monospace;font-size:11px;background:#f8fafc;padding:8px;border:1px solid #cbd5e1}}</style></head>
<body><h1>HOLLOWBOAT INTELLIGENCE — KeryxOSINT Dossier</h1>
<p><b>Target:</b> {html_escape(target)} &nbsp;|&nbsp; <b>Vector:</b> {html_escape(scan_type)} &nbsp;|&nbsp; <b>Generated:</b> {now_utc} &nbsp;|&nbsp; <b>Matches:</b> {len(matches)}</p>
<h2>1. Executive Risk Matrix (Overall: {risk_data.get('overall_score', 0)}/100)</h2>
<table><tr><th>Identity</th><th>Infrastructure</th><th>Dark &amp; Breach</th><th>Corporate / KYB</th><th>On-Chain</th></tr>
<tr><td>{axes.get('identity', 0)}</td><td>{axes.get('infrastructure', 0)}</td><td>{axes.get('dark_and_breach', 0)}</td><td>{axes.get('corporate_kyb', 0)}</td><td>{axes.get('on_chain', 0)}</td></tr></table>
<h2>2. Pinned Anchor Evidence ({len(pinned)})</h2><ul>{pinned_html}</ul>
<h2>3. AI Analyst Summary</h2>{ai_html}
<h2>4. Chronological Timeline ({len(timeline_events)})</h2><ul>{tl_html}</ul>
<h2>5. Categorized Findings Table</h2><table><tr><th>Platform</th><th>Category</th><th>Confidence</th><th>URL / Reference</th></tr>{rows_html}</table>
<h2>6. SHA-256 Chain-of-Custody Verification</h2><div class="hash">{html_escape(str(ev_hash))}</div></body></html>"""
        return Response(html_doc, mimetype="text/html")

    # Build executive PDF using ReportLab
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import letter
    from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
    from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

    buf = io.BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=letter, leftMargin=36, rightMargin=36, topMargin=36, bottomMargin=36)
    styles = getSampleStyleSheet()
    title_st = ParagraphStyle("HBTitle", parent=styles["Heading1"], fontSize=16, textColor=colors.HexColor("#065f46"), spaceAfter=6)
    h2_st = ParagraphStyle("HBH2", parent=styles["Heading2"], fontSize=11, textColor=colors.HexColor("#0e7490"), spaceBefore=10, spaceAfter=4)
    body_st = ParagraphStyle("HBBody", parent=styles["Normal"], fontSize=9, leading=12)
    cell_st = ParagraphStyle("HBCell", parent=styles["Normal"], fontSize=7.5, leading=9.5)

    story = [
        Paragraph("HOLLOWBOAT INTELLIGENCE — KeryxOSINT Dossier", title_st),
        Paragraph(
            f"<b>Target:</b> {html_escape(target)} &nbsp;&nbsp;|&nbsp;&nbsp; <b>Vector:</b> {html_escape(scan_type)} &nbsp;&nbsp;|&nbsp;&nbsp; "
            f"<b>Generated:</b> {now_utc} &nbsp;&nbsp;|&nbsp;&nbsp; <b>Verified Hits:</b> {len(matches)}",
            body_st,
        ),
        Spacer(1, 8),
        Paragraph(f"1. Executive Risk Matrix (Overall Score: {risk_data.get('overall_score', 0)}/100)", h2_st),
    ]

    risk_tbl = Table(
        [
            ["Identity", "Infrastructure", "Dark & Breach", "Corporate / KYB", "On-Chain"],
            [str(axes.get("identity", 0)), str(axes.get("infrastructure", 0)), str(axes.get("dark_and_breach", 0)), str(axes.get("corporate_kyb", 0)), str(axes.get("on_chain", 0))],
        ],
        colWidths=[105, 105, 105, 110, 105],
    )
    risk_tbl.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0f172a")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("FONTSIZE", (0, 0), (-1, -1), 8.5),
        ("ALIGN", (0, 0), (-1, -1), "CENTER"),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
    ]))
    story.extend([risk_tbl, Spacer(1, 6), Paragraph(f"2. Pinned Anchor Evidence ({len(pinned)})", h2_st)])

    if pinned:
        for p in pinned[:15]:
            story.append(Paragraph(f"• <b>{html_escape(str(p.get('platform') or 'Anchor'))}</b>: {html_escape(str(p.get('url') or p.get('identifier') or ''))}", body_st))
    else:
        story.append(Paragraph("No pinned anchor cards selected.", body_st))

    story.append(Paragraph("3. AI Analyst Summary", h2_st))
    for para in (ai_paras or ([about_sum] if about_sum else ["No automated narrative brief generated."])):
        story.append(Paragraph(html_escape(para), body_st))
        story.append(Spacer(1, 3))

    story.append(Paragraph(f"4. Chronological Timeline ({len(timeline_events)} events)", h2_st))
    if timeline_events:
        for ev in timeline_events[:20]:
            story.append(Paragraph(f"• <b>{html_escape(ev['date'])}</b> — {html_escape(ev['source'])} ({html_escape(ev['field'])})", body_st))
    else:
        story.append(Paragraph("No timestamped timeline events recorded.", body_st))

    story.append(Paragraph("5. Categorized Findings Table", h2_st))
    tbl_rows = [[Paragraph("<b>Platform</b>", cell_st), Paragraph("<b>Category</b>", cell_st), Paragraph("<b>Score</b>", cell_st), Paragraph("<b>URL / Reference</b>", cell_st)]]
    for m in matches[:80]:
        tbl_rows.append([
            Paragraph(html_escape(str(m.get("platform") or "")[:36]), cell_st),
            Paragraph(html_escape(str(m.get("category") or "")[:30]), cell_st),
            Paragraph(f"{(m.get('confidence') or {}).get('score', 50)}%", cell_st),
            Paragraph(html_escape(str(m.get("url") or "")[:95]), cell_st),
        ])
    findings_tbl = Table(tbl_rows, colWidths=[115, 105, 45, 265], repeatRows=1)
    findings_tbl.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1e293b")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#cbd5e1")),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
    ]))
    story.extend([
        findings_tbl,
        Spacer(1, 8),
        Paragraph("6. SHA-256 Chain-of-Custody Verification Hash", h2_st),
        Paragraph(f"<font name='Courier'>{html_escape(str(ev_hash))}</font>", body_st),
    ])

    doc.build(story)
    pdf_bytes = append_founder_note(buf.getvalue())
    buf.close()
    return Response(
        pdf_bytes,
        mimetype="application/pdf",
        headers={"Content-Disposition": f"attachment; filename=hollowboat_dossier_{scan_id}.pdf"},
    )


@app.route('/export/stix/<scan_id>', methods=['GET'])
def export_stix_bundle(scan_id: str):
    """Export discovered IPs, domains, URLs, file hashes, emails, and CVEs as a valid STIX 2.1 JSON bundle."""
    dossier = _resolve_dossier_for_export(scan_id)
    if not dossier:
        return jsonify({"error": "Investigation dossier not found"}), 404

    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")
    target = str(dossier.get("query") or scan_id)
    root_id = f"identity--{uuid.uuid4()}"
    objects: list[dict] = [{
        "type": "identity",
        "spec_version": "2.1",
        "id": root_id,
        "created": now_iso,
        "modified": now_iso,
        "name": target,
        "identity_class": "individual",
    }]
    seen_vals: set[tuple[str, str]] = set()

    def _add_observable(stix_type: str, key: str, val: str, extra: dict | None = None) -> None:
        v = str(val or "").strip()
        if not v or (stix_type, v.lower()) in seen_vals:
            return
        seen_vals.add((stix_type, v.lower()))
        obj_id = f"{stix_type}--{uuid.uuid4()}"
        obj = {"type": stix_type, "spec_version": "2.1", "id": obj_id, key: v}
        if extra:
            obj.update(extra)
        objects.append(obj)
        objects.append({
            "type": "relationship",
            "spec_version": "2.1",
            "id": f"relationship--{uuid.uuid4()}",
            "created": now_iso,
            "modified": now_iso,
            "relationship_type": "related-to",
            "source_ref": root_id,
            "target_ref": obj_id,
        })

    corpus_parts: list[str] = [target]
    for em in (dossier.get("registered_emails") or []) + ((dossier.get("discovered_emails_and_links") or {}).get("emails") or []):
        em_s = em.get("email") if isinstance(em, dict) else str(em)
        if "@" in em_s:
            _add_observable("email-addr", "value", em_s.lower())

    for m in dossier.get("matches") or []:
        if not isinstance(m, dict):
            continue
        u = str(m.get("url") or "").strip()
        if u.startswith(("http://", "https://")):
            _add_observable("url", "value", u)
            host = (urlparse(u).netloc or "").split(":", 1)[0].lower()
            if host and "." in host and not re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", host):
                _add_observable("domain-name", "value", host)
        corpus_parts.append(json.dumps(m.get("ids_data") or {}, default=str)[:3000])

    corpus = "\n".join(corpus_parts)
    for ip_v4 in re.findall(r"\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b", corpus)[:40]:
        _add_observable("ipv4-addr", "value", ip_v4)
    for em_s in re.findall(r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}", corpus)[:30]:
        _add_observable("email-addr", "value", em_s.lower())
    for cve in re.findall(r"\bCVE-\d{4}-\d{4,8}\b", corpus, re.IGNORECASE)[:30]:
        cve_u = cve.upper()
        if ("vulnerability", cve_u) not in seen_vals:
            seen_vals.add(("vulnerability", cve_u))
            vuln_id = f"vulnerability--{uuid.uuid4()}"
            objects.append({
                "type": "vulnerability",
                "spec_version": "2.1",
                "id": vuln_id,
                "created": now_iso,
                "modified": now_iso,
                "name": cve_u,
                "external_references": [{"source_name": "cve", "external_id": cve_u}],
            })
            objects.append({
                "type": "relationship",
                "spec_version": "2.1",
                "id": f"relationship--{uuid.uuid4()}",
                "created": now_iso,
                "modified": now_iso,
                "relationship_type": "related-to",
                "source_ref": root_id,
                "target_ref": vuln_id,
            })
    for h64 in re.findall(r"\b[0-9a-fA-F]{64}\b", corpus)[:20]:
        h_low = h64.lower()
        if ("file", h_low) not in seen_vals:
            seen_vals.add(("file", h_low))
            file_id = f"file--{uuid.uuid4()}"
            objects.append({
                "type": "file",
                "spec_version": "2.1",
                "id": file_id,
                "hashes": {"SHA-256": h_low},
            })
            objects.append({
                "type": "relationship",
                "spec_version": "2.1",
                "id": f"relationship--{uuid.uuid4()}",
                "created": now_iso,
                "modified": now_iso,
                "relationship_type": "related-to",
                "source_ref": root_id,
                "target_ref": file_id,
            })

    bundle = {"type": "bundle", "id": f"bundle--{uuid.uuid4()}", "objects": objects}
    return Response(
        json.dumps(bundle, indent=2),
        mimetype="application/stix+json",
        headers={"Content-Disposition": f"attachment; filename=stix_bundle_{scan_id}.json"},
    )


@app.route('/api/metrics', methods=['GET'])
def get_metrics():
    """Return local collector observability metrics snapshot."""
    return jsonify(metrics_registry.snapshot()), 200


@app.route('/api/scan/<scan_id>/audit', methods=['GET'])
def get_scan_audit_trail(scan_id: str):
    """Return case audit trail events for the given scan/investigation."""
    events = get_audit_trail(scan_id)
    return jsonify({"scan_id": scan_id, "events": events, "count": len(events)}), 200


@app.route('/api/cache/stats', methods=['GET'])
def get_cache_stats():
    """Return TTL public response cache statistics."""
    return jsonify(public_cache.stats()), 200


@app.route('/api/cache/purge', methods=['POST'])
def purge_cache_expired():
    """Purge expired entries from the public response cache."""
    removed = public_cache.purge_expired()
    return jsonify({"purged": removed}), 200


@app.route('/api/rate-limits', methods=['GET'])
def get_rate_limit_status():
    """Return active per-source cooldowns and request counts."""
    return jsonify(rate_limiter.status()), 200


@app.route('/api/consent/check', methods=['POST'])
def check_scan_consent():
    """Evaluate sensitive-person authorization consent requirement."""
    data = request.get_json(silent=True) or {}
    scan_type = str(data.get("type", "username")).strip().lower()
    acknowledged = bool(data.get("consent_acknowledged", False))
    enforce = bool(data.get("enforce", False))
    return jsonify(check_consent_requirement(scan_type, acknowledged, enforce=enforce)), 200


@app.route('/api/scan/<scan_id>/retention', methods=['GET', 'POST'])
def handle_case_retention(scan_id: str):
    """Get or set per-case retention policy."""
    if request.method == 'GET':
        policy = get_case_retention(scan_id)
        if not policy:
            return jsonify({"investigation_id": scan_id, "retention_days": None}), 200
        return jsonify(policy), 200

    data = request.get_json(silent=True) or {}
    try:
        days = int(data.get("retention_days", 90))
        policy = set_case_retention(scan_id, days)
        record_audit_event(scan_id, "set_retention", target_type="case", target_value=str(days))
        return jsonify(policy), 200
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400


@app.route('/api/health', methods=['GET'])
def health_check():
    optional_dependencies = {
        "pillow": bool(importlib.util.find_spec("PIL")),
        "pypdf": bool(importlib.util.find_spec("pypdf") or importlib.util.find_spec("PyPDF2")),
        "reportlab": bool(importlib.util.find_spec("reportlab")),
        "redis": bool(importlib.util.find_spec("redis")),
        "celery": bool(importlib.util.find_spec("celery")),
        "lmstudio_local": False,
    }
    return jsonify({
        "status": "healthy",
        "mode": "standalone-local",
        "version": "4.2",
        "runtime": {
            "host": os.getenv("HOST", "127.0.0.1"),
            "data_directory": BASE_STORAGE_DIR,
            "privacy": "local-first",
            "network_required_for_sources": True,
        },
        "optional_dependencies": optional_dependencies,
        "capabilities": get_scanner_capabilities()
    }), 200


if __name__ == '__main__':
    port = int(os.getenv("PORT", 5000))
    host = os.getenv("HOST", "127.0.0.1")
    debug = os.getenv("FLASK_DEBUG", "False").lower() in ("true", "1")
    app.run(host=host, port=port, debug=debug)
