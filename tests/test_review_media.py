from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
import unittest

import imageio_ffmpeg

from review_media import page_references, review_video, verify_review


class ReviewMediaTests(unittest.TestCase):
    def test_page_references(self):
        html = b"""
            <link href="/site.ico" rel="shortcut icon">
            <a href="/notes/post#view">post</a><a href="/notes/post">duplicate</a>
            <a href="/?redirect=/q/test">query</a><a href="javascript:void(0)">invalid</a>
        """
        data = page_references(html, "https://example.org/page")
        self.assertEqual(data["declared_site_icons"], ["https://example.org/site.ico"])
        self.assertEqual(data["unverified_links"], ["https://example.org/notes/post"])

    def test_media_silence_and_activity(self):
        with TemporaryDirectory() as folder:
            clip = Path(folder) / "sample.mp4"
            output = Path(folder) / "review"
            subprocess.run([
                imageio_ffmpeg.get_ffmpeg_exe(), "-nostdin", "-v", "error",
                "-f", "lavfi", "-i", "testsrc=size=96x64:rate=5",
                "-f", "lavfi", "-i", "anoisesrc=seed=4:d=1,adelay=1000:all=1,apad=pad_dur=1",
                "-t", "3", str(clip),
            ], check=True, timeout=20)
            report = review_video(clip, output, audio=True)
            self.assertEqual(len(report["thumbnail_dhash"]), 16)
            self.assertAlmostEqual(report["audio"]["active_seconds"], 1, delta=0.08)
            self.assertEqual(len(report["audio"]["quiet_intervals_seconds"]), 2)
            with self.assertRaises(FileExistsError):
                review_video(clip, output)

            self.assertTrue(verify_review(clip, output)["checksums_match"])
            (output / "audio.wav").write_bytes(b"changed")
            with self.assertRaisesRegex(ValueError, "audio.wav"):
                verify_review(clip, output)
