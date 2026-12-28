from contextlib import closing
from pathlib import Path
import sqlite3
import tarfile
from tempfile import TemporaryDirectory
import unittest

from archive_evidence import check_restore, create_archive, verify_archive


class ArchiveEvidenceTests(unittest.TestCase):
    def setUp(self):
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.folder = Path(temporary.name)
        self.database = self.folder / "test #1.db"
        self.output = self.folder / "backup.tar.xz"
        self.live = sqlite3.connect(self.database)
        self.addCleanup(self.live.close)
        self.live.execute("PRAGMA journal_mode=WAL")
        self.live.execute("CREATE TABLE records (value TEXT)")
        self.live.execute("INSERT INTO records VALUES ('committed')")
        self.live.commit()

    def test_restore_snapshot_and_pdf(self):
        self.live.execute("INSERT INTO records VALUES ('pending')")
        pdf = self.folder / "report.pdf"
        pdf.write_bytes(b"%PDF-1.4\n%%EOF")
        create_archive(self.output, self.database, [pdf])
        restored = self.folder / "restored.db"
        with tarfile.open(self.output, "r:xz") as archive:
            self.assertEqual(archive.getnames(), [self.database.name, "reports/report.pdf", "manifest.json"])
            self.assertEqual(archive.extractfile("reports/report.pdf").read(), pdf.read_bytes())
            restored.write_bytes(archive.extractfile(self.database.name).read())
        with closing(sqlite3.connect(restored)) as connection:
            self.assertEqual(connection.execute("SELECT * FROM records").fetchall(), [("committed",)])

    def test_failure_keeps_existing_backup_and_discards_partial_output(self):
        with self.assertRaises(ValueError):
            create_archive(self.output, self.database, [self.folder / "missing.pdf"])
        self.assertFalse(self.output.exists())
        self.output.write_bytes(b"prior")
        with self.assertRaises(FileExistsError):
            create_archive(self.output, self.database, [])
        self.assertEqual(self.output.read_bytes(), b"prior")

    def test_verify_detects_truncated_archive(self):
        create_archive(self.output, self.database, [])
        self.assertEqual(verify_archive(self.output), 1)
        self.output.write_bytes(self.output.read_bytes()[:-12])
        with self.assertRaises((EOFError, tarfile.TarError)):
            verify_archive(self.output)

    def test_missing_pdf_fails_even_with_valid_remaining_checksums(self):
        pdf = self.folder / "report.pdf"
        pdf.write_bytes(b"%PDF-1.4")
        create_archive(self.output, self.database, [pdf])
        damaged = self.folder / "incomplete.tar.xz"
        with tarfile.open(self.output, "r:xz") as source, tarfile.open(damaged, "w:xz") as target:
            for member in source:
                if member.name != "reports/report.pdf":
                    with source.extractfile(member) as body:
                        target.addfile(member, body)
        with self.assertRaisesRegex(ValueError, "manifest"):
            verify_archive(damaged)

    def test_scratch_restore_checks_constraints_and_size(self):
        create_archive(self.output, self.database, [])
        self.assertEqual(check_restore(self.output)["tables"], 1)
        with self.assertRaisesRegex(ValueError, "oversized"):
            check_restore(self.output, limit_bytes=10)
        self.live.executescript("""
            PRAGMA foreign_keys=OFF;
            CREATE TABLE parents (id INTEGER PRIMARY KEY);
            CREATE TABLE children (id INTEGER REFERENCES parents(id));
            INSERT INTO children VALUES (42);
        """)
        invalid = self.folder / "orphan.tar.xz"
        create_archive(invalid, self.database, [])
        with self.assertRaisesRegex(ValueError, "broken foreign keys"):
            check_restore(invalid)

    def test_restore_validates_dossiers_and_reports_legacy_records(self):
        import json
        from core.evidence import seal_observations

        case = {"matches": [{"platform": "fixture"}]}
        seal_observations(case)
        with self.live:
            self.live.execute("CREATE TABLE dossiers (dossier_json TEXT)")
            self.live.executemany("INSERT INTO dossiers VALUES (?)", [("{}",), (json.dumps(case),)])
        create_archive(self.output, self.database, [])
        checks = check_restore(self.output)["observations"]
        self.assertEqual(checks, {"consistent": 1, "unknown": 1, "mismatch": 0})
        with self.live:
            self.live.execute("UPDATE dossiers SET dossier_json=replace(dossier_json,'fixture','changed')")
        invalid = self.folder / "changed.tar.xz"
        create_archive(invalid, self.database, [])
        with self.assertRaisesRegex(ValueError, "Observation checksum mismatch"):
            check_restore(invalid)
