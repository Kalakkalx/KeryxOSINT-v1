from io import BytesIO
import unittest

from reportlab.pdfgen.canvas import Canvas

from reports.founder_note import append_founder_note

try:
    from pypdf import PdfReader
except ImportError:
    from PyPDF2 import PdfReader


class FounderNoteTests(unittest.TestCase):
    def test_dedicated_last_page_with_contact_links(self):
        for size in ((612, 792), (595, 842)):
            with self.subTest(size=size):
                source = BytesIO()
                page = Canvas(source, pagesize=size)
                page.drawString(50, 70, "Case content")
                page.save()
                report = PdfReader(BytesIO(append_founder_note(source.getvalue())))
                self.assertEqual(len(report.pages), 2)
                self.assertIn("Case content", report.pages[0].extract_text())
                note = report.pages[-1]
                text = note.extract_text()
                for phrase in ("Karthikeyan T.", "KeryxOSINT", "Made By Hollowboat",
                               "devfromasia@gmail.com", "@hollowboat"):
                    self.assertIn(phrase, text)
                links = {ref.get_object()["/A"]["/URI"] for ref in note["/Annots"]}
                self.assertEqual(links, {"mailto:devfromasia@gmail.com", "https://www.instagram.com/hollowboat/"})
