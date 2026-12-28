from html import escape
from urllib.parse import urlparse
from core.finding_quality import usable_card
import io
import logging
from reportlab.lib.pagesizes import letter
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, HRFlowable, PageBreak
)
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib import colors

logger = logging.getLogger("KeryxOSINT_pdf")


def _is_http_url(value: object) -> bool:
    """Allow clickable links only for http:// and https:// URLs."""
    if not isinstance(value, str):
        return False
    raw = value.strip()
    if not raw:
        return False
    try:
        parsed = urlparse(raw)
        return parsed.scheme.lower() in ("http", "https") and bool(parsed.netloc)
    except Exception:
        return False


def _format_literal_url(raw_url: object) -> str:
    """Render URL text literally, adding a ReportLab link only for HTTP(S) URLs."""
    if raw_url is None or not str(raw_url).strip():
        return "Unknown"
    text = str(raw_url).strip()
    escaped = escape(text)
    if _is_http_url(text):
        return f"<link href='{escape(text, quote=True)}' color='#0369a1'><u>{escaped}</u></link>"
    return escaped


def _str_or_unknown(value: object) -> str:
    if value is None:
        return "Unknown"
    text = str(value).strip()
    return text if text else "Unknown"


def _http_status_label(match: dict) -> str:
    val = match.get("http_status")
    if val is None:
        return "Unknown"
    text = str(val).strip()
    return text if text else "Unknown"


def _build_source_appendix_records(matches: list[dict]) -> list[dict]:
    """Collect visible source appendix rows keyed by evidence_id without dropping distinct records."""
    records: list[dict] = []
    seen_exact: set[tuple[str, ...]] = set()
    id_counts: dict[str, int] = {}

    for m in matches:
        raw_ev_id = m.get("evidence_id")
        ev_id = str(raw_ev_id).strip() if raw_ev_id is not None and str(raw_ev_id).strip() else "Unknown"
        collector = _str_or_unknown(m.get("module") or m.get("source_engine"))
        source_engine = _str_or_unknown(m.get("source_engine"))
        collector_version = _str_or_unknown(m.get("collector_version"))
        observed_at = _str_or_unknown(m.get("observed_at"))
        http_status = _http_status_label(m)
        evidence_type = _str_or_unknown(m.get("evidence_type"))
        evidence_hash = _str_or_unknown(m.get("evidence_hash"))
        platform = _str_or_unknown(m.get("platform"))
        raw_url = str(m.get("url")).strip() if m.get("url") is not None and str(m.get("url")).strip() else None

        dedup_sig = (
            ev_id,
            raw_url or "",
            collector,
            source_engine,
            collector_version,
            observed_at,
            http_status,
            evidence_type,
            evidence_hash,
            platform,
        )
        if dedup_sig in seen_exact:
            continue
        seen_exact.add(dedup_sig)

        display_id = ev_id
        if ev_id != "Unknown":
            id_counts[ev_id] = id_counts.get(ev_id, 0) + 1
            if id_counts[ev_id] > 1:
                display_id = f"{ev_id} (#{id_counts[ev_id]})"

        records.append({
            "evidence_id": display_id,
            "raw_evidence_id": ev_id,
            "platform": platform,
            "collector": collector,
            "source_engine": source_engine,
            "collector_version": collector_version,
            "observed_at": observed_at,
            "http_status": http_status,
            "evidence_type": evidence_type,
            "evidence_hash": evidence_hash,
            "url": raw_url,
        })

    return records


def generate_dossier_pdf(dossier_data: dict) -> bytes:
    """Generates an executive intelligence report PDF using ReportLab from an KeryxOSINT dossier dict."""
    buffer = io.BytesIO()
    doc = SimpleDocTemplate(
        buffer,
        pagesize=letter,
        rightMargin=40,
        leftMargin=40,
        topMargin=40,
        bottomMargin=40
    )

    styles = getSampleStyleSheet()

    # Custom styles
    title_style = ParagraphStyle(
        "DocTitle",
        parent=styles["Heading1"],
        fontName="Helvetica-Bold",
        fontSize=20,
        leading=24,
        textColor=colors.HexColor("#0f172a")
    )

    subtitle_style = ParagraphStyle(
        "DocSubtitle",
        parent=styles["Normal"],
        fontName="Helvetica",
        fontSize=10,
        leading=14,
        textColor=colors.HexColor("#64748b")
    )

    section_style = ParagraphStyle(
        "SectionHeading",
        parent=styles["Heading2"],
        fontName="Helvetica-Bold",
        fontSize=12,
        leading=16,
        textColor=colors.HexColor("#047857"),
        spaceBefore=12,
        spaceAfter=6
    )

    body_style = ParagraphStyle(
        "BodyTextCustom",
        parent=styles["Normal"],
        fontName="Helvetica",
        fontSize=9,
        leading=13,
        textColor=colors.HexColor("#334155")
    )

    conflict_style = ParagraphStyle(
        "ConflictStyle",
        parent=styles["Normal"],
        fontName="Helvetica-Bold",
        fontSize=9,
        leading=13,
        textColor=colors.HexColor("#e11d48")
    )

    wrap_body_style = ParagraphStyle(
        "WrapBodyStyle",
        parent=body_style,
        fontSize=7.5,
        leading=10,
        wordWrap="CJK",
    )

    wrap_mono_style = ParagraphStyle(
        "WrapMonoStyle",
        parent=body_style,
        fontName="Courier",
        fontSize=7,
        leading=9.5,
        wordWrap="CJK",
    )

    elements = []

    # 1. Header & Metadata
    query = escape(str(dossier_data.get("query") or "Target"))
    scan_type = escape(str(dossier_data.get("scan_type") or "OSINT").upper())
    stage = escape(str(dossier_data.get("current_stage") or "COMPLETED").upper())
    ev_hash = escape(str(dossier_data.get("evidence_hash") or "N/A"))

    elements.append(Paragraph("KERYXOSINT INTELLIGENCE DOSSIER", title_style))
    elements.append(Paragraph(f"Target: <b>{query}</b> | Classification: {scan_type} | Stage: {stage}", subtitle_style))
    elements.append(Paragraph(f"Evidence SHA-256 Hash: <font face='Courier'>{ev_hash}</font>", subtitle_style))
    elements.append(Spacer(1, 10))
    elements.append(HRFlowable(width="100%", thickness=1.5, color=colors.HexColor("#059669"), spaceBefore=4, spaceAfter=12))

    # 2. Executive Summary / ABOUT Target
    about = dossier_data.get("about_briefing") or {}
    if isinstance(about, dict) and about.get("summary"):
        elements.append(Paragraph("EXECUTIVE ABOUT BRIEFING", section_style))
        raw_summary = str(about.get("summary", ""))
        truncated = raw_summary[:1200] + ("..." if len(raw_summary) > 1200 else "")
        clean_summary = escape(truncated).replace("\n", "<br/>")
        elements.append(Paragraph(clean_summary, body_style))
        elements.append(Spacer(1, 10))

    # 3. Entity Resolution & Assessment
    dossier = dossier_data.get("identity_dossier") or {}
    if isinstance(dossier, dict) and dossier:
        elements.append(Paragraph("ENTITY RESOLUTION ASSESSMENT", section_style))
        status_text = str(dossier.get("status") or "Exploratory Lead")
        conf_score = dossier.get("average_confidence", 0)

        status_color = "#059669" if "CONFIRMED" in status_text or "STRONG" in status_text else ("#e11d48" if "CONFLICT" in status_text else "#d97706")
        elements.append(Paragraph(f"Cluster Status: <b><font color='{status_color}'>{escape(status_text)}</font></b> (Average Confidence: {escape(str(conf_score))}%)", body_style))

        if dossier.get("associated_names"):
            names = ", ".join(escape(str(x)) for x in dossier["associated_names"])
            elements.append(Paragraph(f"Discovered Real Names: {names}", body_style))
        if dossier.get("associated_emails"):
            emails = ", ".join(escape(str(x)) for x in dossier["associated_emails"])
            elements.append(Paragraph(f"Associated Emails: {emails}", body_style))
        if dossier.get("associated_locations"):
            locs = ", ".join(escape(str(x)) for x in dossier["associated_locations"])
            elements.append(Paragraph(f"Associated Locations: {locs}", body_style))

        # Conflicts
        if dossier.get("conflicts"):
            elements.append(Spacer(1, 4))
            elements.append(Paragraph("⚠️ CONFLICTS &amp; CONTRADICTIONS DETECTED:", conflict_style))
            for c in dossier["conflicts"]:
                elements.append(Paragraph(f"• {escape(str(c))}", conflict_style))

        elements.append(Spacer(1, 10))

    # 4. Verified Profiles Table
    matches = [m for m in (dossier_data.get("matches") or []) if usable_card(m)]
    if matches:
        elements.append(Paragraph(f"CANDIDATE PROFILES &amp; IDENTITIES ({len(matches)} matches)", section_style))
        table_data = [["Platform", "Confidence", "Level", "Canonical URL"]]
        for m in matches[:25]:  # Top 25
            conf = m.get("confidence") if isinstance(m.get("confidence"), dict) else {}
            score = conf.get("score", 50)
            level = escape(str(conf.get("level", "LEAD")))
            plat = str(m.get("platform") or "Unknown")
            u = str(m.get("url") or "")
            via = m.get("discovered_via")
            display_plat = f"{plat} ({via})" if via else plat
            source = "<br/>".join(escape(str(v)) for v in (u, m.get("observed_at"), m.get("evidence_id")) if v)
            table_data.append([
                Paragraph(escape(display_plat), wrap_body_style), f"{escape(str(score))}%", level,
                Paragraph(source or "Unknown", wrap_mono_style),
            ])

        t = Table(table_data, colWidths=[120, 50, 90, 250], repeatRows=1)
        t.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor("#f1f5f9")),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.HexColor("#0f172a")),
            ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
            ('FONTSIZE', (0, 0), (-1, 0), 8),
            ('VALIGN', (0, 0), (-1, -1), 'TOP'),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 4),
            ('TOPPADDING', (0, 0), (-1, -1), 4),
            ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
        ]))
        elements.append(t)
        elements.append(Spacer(1, 10))

    # 5. Top 20 Ranked Keywords & Entity Pivots (Part 1 Feature 2)
    top_kws = dossier_data.get("top_keywords") or []
    if top_kws:
        elements.append(Paragraph("TOP RANKED KEYWORD PIVOTS &amp; ENTITIES", section_style))
        kw_items = []
        for k in top_kws[:20]:
            k_val = escape(str(k.get("keyword") if isinstance(k, dict) else k))
            k_type = escape(str(k.get("type", "general") if isinstance(k, dict) else "general"))
            k_score = escape(str(k.get("score", 0) if isinstance(k, dict) else 0))
            kw_items.append(f"<b>{k_val}</b> ({k_type}, score: {k_score})")
        elements.append(Paragraph(" • ".join(kw_items), body_style))
        elements.append(Spacer(1, 10))

    # 6. Visually Verified dHash Avatar Clusters (Collector #8)
    vis_fp = dossier_data.get("visual_fingerprints") or {}
    clusters = dossier_data.get("dhash_clusters") or (vis_fp.get("verified_clusters", []) if isinstance(vis_fp, dict) else [])
    if clusters:
        elements.append(Paragraph("SIMILAR AVATARS (dHash Hamming Distance &lt;= 6)", section_style))
        for i, c in enumerate(clusters, 1):
            members = [f"{escape(str(m.get('platform')))}: {escape(str(m.get('url')))}" for m in c.get("profiles", [])]
            elements.append(Paragraph(f"• <b>Cluster #{i}</b> ({escape(str(c.get('cluster_size', len(members))))} profiles): {'; '.join(members[:4])}", body_style))
        elements.append(Spacer(1, 10))

    # 7. Discovered Emails & Domain Infrastructure
    disc = dossier_data.get("discovered_emails_and_links") or {}
    if isinstance(disc, dict) and disc.get("emails"):
        elements.append(Paragraph("DISCOVERED EMAILS &amp; CONTACT INTELLIGENCE", section_style))
        elements.append(Paragraph(", ".join(escape(str(x)) for x in disc["emails"]), body_style))
        elements.append(Spacer(1, 6))

    dom_intel = dossier_data.get("domain_intelligence") or {}
    dns_fingerprint = (dom_intel.get("dns_mail") if isinstance(dom_intel, dict) else None) or dossier_data.get("dns_mail_fingerprint") or {}
    if isinstance(dns_fingerprint, dict) and dns_fingerprint.get("integrated_saas_services"):
        elements.append(Paragraph("DETECTED THIRD-PARTY SAAS INFRASTRUCTURE", section_style))
        elements.append(Paragraph(", ".join(escape(str(x)) for x in dns_fingerprint["integrated_saas_services"]), body_style))
        elements.append(Spacer(1, 6))

    # 8. Activity Heatmap & Timezone Estimation (Collector #21)
    heatmap = dossier_data.get("activity_heatmap") or {}
    if isinstance(heatmap, dict) and heatmap.get("estimated_timezone"):
        elements.append(Paragraph("ACTIVITY HEATMAP &amp; TIMEZONE INFERENCE", section_style))
        elements.append(Paragraph(f"Estimated Timezone: <b>{escape(str(heatmap.get('estimated_timezone')))}</b>", body_style))
        elements.append(Spacer(1, 10))

    # 9. Source Appendix keyed by evidence_id
    appendix_records = _build_source_appendix_records(matches)
    if appendix_records:
        elements.append(PageBreak())
        elements.append(Paragraph(f"SOURCE APPENDIX (KEYED BY EVIDENCE ID · {len(appendix_records)} RECORDS)", section_style))
        elements.append(Paragraph(
            "Each row records source provenance for a visible finding. An omitted or null HTTP status is reported as Unknown. "
            "The evidence ID identifies a record, while the evidence hash describes recorded evidence; neither establishes identity.",
            subtitle_style,
        ))
        elements.append(Spacer(1, 6))

        appendix_rows = [["Evidence ID", "Collector & Observation", "Source URL & Evidence Hash"]]
        for rec in appendix_records:
            id_cell = Paragraph(f"<b>{escape(rec['evidence_id'])}</b><br/>{escape(rec['platform'])}", wrap_mono_style)
            meta_lines = [
                f"<b>Collector:</b> {escape(rec['collector'])}",
                f"<b>Engine:</b> {escape(rec['source_engine'])} (v{escape(rec['collector_version'])})",
                f"<b>Observed:</b> {escape(rec['observed_at'])}",
                f"<b>HTTP Status:</b> {escape(rec['http_status'])}",
                f"<b>Type:</b> {escape(rec['evidence_type'])}",
            ]
            meta_cell = Paragraph("<br/>".join(meta_lines), wrap_body_style)
            url_html = _format_literal_url(rec["url"])
            src_lines = [
                f"<b>URL:</b> {url_html}",
                f"<b>Hash:</b> {escape(rec['evidence_hash'])}",
            ]
            src_cell = Paragraph("<br/>".join(src_lines), wrap_mono_style)
            appendix_rows.append([id_cell, meta_cell, src_cell])

        appendix_table = Table(appendix_rows, colWidths=[115, 175, 222], repeatRows=1)
        appendix_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor("#f1f5f9")),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.HexColor("#0f172a")),
            ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
            ('FONTSIZE', (0, 0), (-1, 0), 8),
            ('VALIGN', (0, 0), (-1, -1), 'TOP'),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 5),
            ('TOPPADDING', (0, 0), (-1, -1), 5),
            ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
        ]))
        elements.append(appendix_table)
        elements.append(Spacer(1, 10))

    # 10. Footer & Notice
    elements.append(Spacer(1, 14))
    elements.append(HRFlowable(width="100%", thickness=0.5, color=colors.HexColor("#94a3b8"), spaceBefore=4, spaceAfter=6))
    elements.append(Paragraph("KERYXOSINT v4 • LOCAL PERSONAL INTELLIGENCE WORKSTATION • AIR-GAPPED VAULT", subtitle_style))

    doc.build(elements)
    buffer.seek(0)
    return buffer.getvalue()
