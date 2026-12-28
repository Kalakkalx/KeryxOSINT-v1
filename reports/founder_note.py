"""Append the dashboard's founder note to downloaded reports."""

from io import BytesIO
from pathlib import Path

from bs4 import BeautifulSoup


def append_founder_note(pdf: bytes) -> bytes:
    try:
        from pypdf import PdfReader, PdfWriter
    except ImportError:
        from PyPDF2 import PdfReader, PdfWriter
    from reportlab.lib.colors import HexColor
    from reportlab.lib.styles import ParagraphStyle
    from reportlab.pdfgen.canvas import Canvas
    from reportlab.platypus import Paragraph

    original = PdfReader(BytesIO(pdf))
    box = original.pages[-1].mediabox
    width, height = float(box.width), float(box.height)
    template = Path(__file__).resolve().parents[1] / "templates" / "founder_note.html"
    article = BeautifulSoup(template.read_text(encoding="utf-8"), "html.parser").article
    note = BytesIO()
    page = Canvas(note, pagesize=(width, height))
    margin = 0.115 * width
    green = HexColor("#047857")
    page.setFillColor(green)
    page.setFont("Helvetica-Bold", 13)
    page.drawString(margin, height - 94, "KeryxOSINT")
    page.setStrokeColor(green)
    page.line(margin, height - 111, width - margin, height - 111)
    page.setFillColor(HexColor("#0f172a"))
    page.setFont("Helvetica-Bold", 22)
    page.drawString(margin, height - 161, article.h2.get_text(strip=True))
    body = ParagraphStyle("Founder", fontName="Helvetica", fontSize=12, leading=20,
                          textColor=HexColor("#334155"))
    y = height - 188
    for tag in article.find_all("p"):
        for link in tag.find_all("a"):
            link.attrs = {"href": link["href"], "color": "#047857", "underline": "1"}
        paragraph = Paragraph(tag.decode_contents(), body)
        _, size = paragraph.wrap(width - 2 * margin, height)
        y -= size
        paragraph.drawOn(page, margin, y)
        y -= 16
    page.setFillColor(green)
    page.setFont("Helvetica-Bold", 11)
    page.drawString(margin, 70, "Made By Hollowboat")
    page.save()

    writer = PdfWriter()
    writer.append_pages_from_reader(original)
    writer.add_page(PdfReader(note).pages[0])
    if original.metadata:
        writer.add_metadata({k: str(v) for k, v in original.metadata.items() if v is not None})
    output = BytesIO()
    writer.write(output)
    return output.getvalue()
