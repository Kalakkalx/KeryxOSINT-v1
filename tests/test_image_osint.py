import io
import unittest
from unittest.mock import MagicMock, patch

from PIL import Image

from app import app
from modules.images.image_osint import (
    extract_full_image_forensics,
    search_image_across_internet,
)


def _make_jpeg_with_exif() -> bytes:
    img = Image.new("RGB", (64, 64), color=(34, 139, 34))
    exif = Image.Exif()
    exif[0x010F] = "Canon"          # Make
    exif[0x0110] = "EOS R5"         # Model
    exif[0x0131] = "Lightroom 13"   # Software
    exif[0x0132] = "2026:11:10 14:22:05"  # DateTime
    exif[0x9003] = "2026:11:10 09:15:30"  # DateTimeOriginal
    buf = io.BytesIO()
    img.save(buf, format="JPEG", exif=exif.tobytes())
    return buf.getvalue()


class TestImageOsint(unittest.TestCase):
    def setUp(self):
        app.config["TESTING"] = True
        self.client = app.test_client()

    def test_extract_full_image_forensics_exif_and_hashes(self):
        raw = _make_jpeg_with_exif()
        f = extract_full_image_forensics(raw, filename="holiday_snap.jpg")
        self.assertEqual(f["format"], "JPEG")
        self.assertEqual(f["width"], 64)
        self.assertEqual(f["height"], 64)
        self.assertEqual(len(f["hashes"]["sha256"]), 64)
        self.assertEqual(len(f["hashes"]["sha1"]), 40)
        self.assertEqual(len(f["hashes"]["md5"]), 32)
        self.assertIsNotNone(f["hashes"]["dhash"])
        self.assertEqual(f["camera"]["make"], "Canon")
        self.assertEqual(f["camera"]["model"], "EOS R5")
        self.assertEqual(f["camera"]["software"], "Lightroom 13")
        self.assertIn("2026:11:10", f["timestamps"]["datetime_taken"])
        self.assertTrue(f["features"]["has_exif"])
        self.assertTrue(len(f["features"]["dominant_colors"]) >= 1)

    @patch("modules.images.image_osint.safe_get")
    @patch("modules.images.image_osint._dork_ddg_bing")
    def test_search_image_across_internet_sha256_matches(self, mock_dork, mock_get):
        raw = _make_jpeg_with_exif()
        f = extract_full_image_forensics(raw, filename="unique_evidence_9912.jpg")
        sha = f["hashes"]["sha256"]

        mock_dork.return_value = ([{"title": "Repo Hit", "url": "https://example.org/evidence", "snippet": sha}], [])
        g_resp = MagicMock()
        g_resp.status_code = 200
        g_resp.text = f'<a href="https://archive.example.net/item?h={sha}">hit</a>'
        mock_get.return_value = (g_resp, None, None)

        res = search_image_across_internet(raw, f, filename="unique_evidence_9912.jpg", image_url="https://example.com/pic.jpg")
        urls = [m["url"] for m in res["sha256_matches"]]
        self.assertIn("https://example.org/evidence", urls)
        self.assertIn("https://archive.example.net/item?h=" + sha, urls)
        self.assertIn("google_sha256", res["reverse_search_links"])
        self.assertIn("google_lens", res["reverse_search_links"])
        self.assertIn("yandex_images", res["reverse_search_links"])

    def test_image_upload_and_ssrf_url_endpoints(self):
        raw = _make_jpeg_with_exif()
        resp = self.client.post(
            "/api/images/analyze",
            data={"profile_image": (io.BytesIO(raw), "test_cam.jpg"), "search_web": "false"},
            content_type="multipart/form-data",
        )
        self.assertEqual(resp.status_code, 200)
        data = resp.get_json()
        self.assertEqual(data["forensics"]["camera"]["make"], "Canon")
        self.assertIn("sha256", data["forensics"]["hashes"])
        self.assertIn("internet_search", data)

        ssrf_resp = self.client.post("/api/images/analyze-url", json={"image_url": "http://127.0.0.1/secret.jpg"})
        self.assertEqual(ssrf_resp.status_code, 400)


if __name__ == "__main__":
    unittest.main()
