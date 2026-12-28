"""Collector #12: Public Document & PDF Metadata Extractor.

When public PDFs, resumes, or brochures are discovered on a target domain,
downloads them locally and extracts Author, Creator, Producer, creation timestamps,
and embedded hyperlinks without external binaries.
"""

import re
import io
import logging
import httpx

logger = logging.getLogger("KeryxOSINT_doc_metadata")


def extract_pdf_metadata_bytes(pdf_bytes: bytes) -> dict:
    """Parses PDF info dictionary and embedded streams using regex and pypdf fallback."""
    meta = {
        "author": "",
        "creator": "",
        "producer": "",
        "title": "",
        "creation_date": "",
        "mod_date": "",
        "embedded_links": []
    }

    if not pdf_bytes or len(pdf_bytes) < 32 or not pdf_bytes.startswith(b"%PDF"):
        return meta

    # 1. Try pypdf if installed
    try:
        from pypdf import PdfReader
        reader = PdfReader(io.BytesIO(pdf_bytes))
        doc_info = reader.metadata
        if doc_info:
            meta["author"] = str(doc_info.author or "").strip()
            meta["creator"] = str(doc_info.creator or "").strip()
            meta["producer"] = str(doc_info.producer or "").strip()
            meta["title"] = str(doc_info.title or "").strip()
            meta["creation_date"] = str(doc_info.creation_date or "").strip()
            meta["mod_date"] = str(doc_info.modification_date or "").strip()
        # Extract URI annotations
        for page in reader.pages[:10]:
            if "/Annots" in page:
                for annot in page["/Annots"]:
                    obj = annot.get_object()
                    if "/A" in obj and "/URI" in obj["/A"]:
                        uri = str(obj["/A"]["/URI"])
                        if uri.startswith("http") and uri not in meta["embedded_links"]:
                            meta["embedded_links"].append(uri)
        return meta
    except Exception:
        pass

    # 2. Pure Python fallback trailer regex parser
    try:
        text = pdf_bytes.decode("latin-1", errors="ignore")
        for key in ("Author", "Creator", "Producer", "Title", "CreationDate", "ModDate"):
            m = re.search(rf"/{key}\s*\(([^)]+)\)", text)
            if m:
                meta[key.lower()] = m.group(1).strip()
        # Find raw http links
        for link_m in re.findall(r"https?://[^\s()<>\"']+", text):
            clean_l = link_m.rstrip(".,;:")
            if clean_l not in meta["embedded_links"]:
                meta["embedded_links"].append(clean_l)
    except Exception as e:
        logger.debug(f"Fallback PDF regex error: {e}")

    return meta


async def run(pdf_url: str, timeout: float = 6.0) -> dict:
    clean_url = pdf_url.strip()
    if not clean_url or not clean_url.startswith("http"):
        return {"status": "skipped", "metadata": {}}

    headers = {"User-Agent": "KeryxOSINT/2.0"}
    try:
        async with httpx.AsyncClient(headers=headers, timeout=timeout, follow_redirects=True) as client:
            resp = await client.get(clean_url)
            if resp.status_code == 200 and resp.content.startswith(b"%PDF"):
                meta = extract_pdf_metadata_bytes(resp.content)
                meta["file_size_bytes"] = len(resp.content)
                meta["url"] = clean_url
                return {
                    "status": "success",
                    "metadata": meta
                }
    except Exception as e:
        logger.debug(f"Document download/parse error for {clean_url}: {e}")

    return {"status": "no_hits", "metadata": {}}
