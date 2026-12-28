import importlib.util
from pathlib import Path
import shutil
from tempfile import TemporaryDirectory
import unittest


class ReviewStorageTests(unittest.TestCase):
    def setUp(self):
        folder = TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        path = Path(folder.name) / "storage" / "database.py"
        path.parent.mkdir()
        shutil.copyfile(Path(__file__).resolve().parents[1] / "storage" / "database.py", path)
        spec = importlib.util.spec_from_file_location("review_test_storage", path)
        self.db = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.db)
        self.url = "https://example.org/test"
        self.case = {
            "query": "fixture", "scan_type": "auto",
            "matches": [{"url": self.url, "platform": "UniqueFixtureSource", "ids_data": {"title": "Original"}}],
        }
        self.db.save_investigation("case", "fixture", "auto", self.case)

    def test_dismissal_and_undo_refresh_search(self):
        search = self.db.search_vault_fts
        self.assertEqual(len(search("UniqueFixtureSource")), 1)
        self.assertTrue(self.db.set_match_action("case", self.url, "dismiss"))
        self.assertEqual(search("UniqueFixtureSource"), [])
        self.assertTrue(self.db.set_match_action("case", self.url, "undismiss"))
        self.assertEqual(len(search("UniqueFixtureSource")), 1)

    def test_integrity_after_review_and_changed_data(self):
        self.db.set_match_action("case", self.url, "pin")
        read = self.db.get_investigation_dossier
        self.assertEqual(read("case")["observation_integrity"], "consistent")
        conn = self.db.get_db_connection()
        with conn:
            conn.execute("UPDATE dossiers SET dossier_json=replace(dossier_json,'Original','Replaced')")
        conn.close()
        self.assertEqual(read("case")["observation_integrity"], "mismatch")
        self.db.set_match_action("case", self.url, "dismiss")
        self.assertEqual(read("case")["observation_integrity"], "mismatch")

    def test_substring_search_treats_wildcards_literally(self):
        self.assertEqual(self.db.search_vault_fts("%"), [])
        self.assertEqual(self.db.search_vault_fts("_"), [])
        self.assertEqual(len(self.db.search_vault_fts("FixtureSour")), 1)
