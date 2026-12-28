"""Create a local backup with python archive_evidence.py backup.tar.xz KeryxOSINT.db --reports reports.

Pass explicit PDF filenames to include individual files. Restore by extracting
the archive into a new directory with a tar.xz reader.
"""

import argparse
import hashlib
import io
import json
from contextlib import closing
import lzma
import os
from pathlib import Path
import sqlite3
import tarfile
from tempfile import TemporaryDirectory


def snapshot_database(source: Path, snapshot: Path) -> None:
    # SQLite's online backup includes committed WAL pages while writers are active.
    with closing(sqlite3.connect(source.as_uri() + "?mode=ro", uri=True)) as live:
        with closing(sqlite3.connect(snapshot)) as backup:
            live.backup(backup, pages=256)
            if backup.execute("PRAGMA quick_check").fetchone() != ("ok",):
                raise sqlite3.DatabaseError("SQLite snapshot failed quick_check")


def _digest(stream) -> str:
    checksum = hashlib.sha256()
    for chunk in iter(lambda: stream.read(1024 * 1024), b""):
        checksum.update(chunk)
    return checksum.hexdigest()


def _add_checked(archive: tarfile.TarFile, path: Path, name: str) -> dict:
    with path.open("rb") as source:
        member = archive.gettarinfo(fileobj=source, arcname=name)
        if not member.isfile():
            raise ValueError(f"Expected a regular file at {path}")
        member.pax_headers["KeryxOSINT.sha256"] = _digest(source)
        source.seek(0)
        archive.addfile(member, source)
        return {"size": member.size, "sha256": member.pax_headers["KeryxOSINT.sha256"]}


def _write_manifest(archive: tarfile.TarFile, entries: dict) -> None:
    manifest = json.dumps({"version": 1, "files": entries}, sort_keys=True).encode("utf-8")
    if len(manifest) > 8 * 1024 * 1024:
        raise ValueError("Archive manifest exceeds 8 MiB")
    member = tarfile.TarInfo("manifest.json")
    member.size = len(manifest)
    archive.addfile(member, io.BytesIO(manifest))


def verify_archive(path: Path) -> int:
    """Recompute each archived member's digest, without extracting to disk."""
    seen = set()
    records = {}
    manifest = None
    with lzma.open(path, "rb") as stream:
        with tarfile.open(fileobj=stream, mode="r|") as archive:
            for member in archive:
                if not member.isfile() or member.name.casefold() in seen:
                    raise ValueError(f"Unexpected archive member {member.name}")
                if manifest is not None:
                    raise ValueError("Unexpected file following archive manifest")
                if member.name == "manifest.json":
                    if member.size > 8 * 1024 * 1024:
                        raise ValueError("Oversized archive manifest")
                    with archive.extractfile(member) as source:
                        manifest = json.load(source)
                    if not isinstance(manifest, dict) or manifest.get("version") != 1:
                        raise ValueError("Invalid archive manifest")
                    continue
                expected = member.pax_headers.get("KeryxOSINT.sha256")
                if not expected:
                    raise ValueError(f"Missing checksum for {member.name}")
                with archive.extractfile(member) as source:
                    if _digest(source) != expected:
                        raise ValueError(f"Checksum mismatch for {member.name}")
                seen.add(member.name.casefold())
                records[member.name] = {"size": member.size, "sha256": expected}
        # Read the XZ trailer as well, so a truncated stream fails verification.
        while stream.read(1024 * 1024):
            pass
    if not seen:
        raise ValueError("Empty archive")
    if manifest is None or manifest.get("files") != records:
        raise ValueError("Archive contents do not match the manifest")
    return len(seen)


def _check_case_records(db: sqlite3.Connection) -> dict:
    """Check case snapshots one row at a time. Legacy records lack observation hashes."""
    from core.evidence import observation_integrity

    columns = {row[1] for row in db.execute("PRAGMA table_info(dossiers)")}
    if "dossier_json" not in columns:
        return {}
    counts = {"consistent": 0, "unknown": 0, "mismatch": 0}
    for (payload,) in db.execute("SELECT dossier_json FROM dossiers"):
        case = json.loads(payload)
        if not isinstance(case, dict) or not isinstance(case.get("matches", []), list):
            raise ValueError("Malformed dossier in restored database")
        counts[observation_integrity(case)] += 1
    if counts["mismatch"]:
        raise ValueError(f"Observation checksum mismatch in {counts['mismatch']} restored cases")
    return counts


def check_restore(path: Path, limit_bytes: int = 2 * 1024 ** 3) -> dict:
    """Test the database in a disposable folder, never using an archive name as a path."""
    with TemporaryDirectory() as temp:
        restored = Path(temp) / "restore.db"
        with tarfile.open(path, "r|xz") as archive:
            member = archive.next()
            if member is None or not member.isfile() or "/" in member.name or member.size > limit_bytes:
                raise ValueError("Missing or oversized database snapshot")
            with archive.extractfile(member) as source, restored.open("xb") as output:
                for chunk in iter(lambda: source.read(1024 * 1024), b""):
                    output.write(chunk)
            with restored.open("rb") as stream:
                checksum = _digest(stream)
            if checksum != member.pax_headers.get("KeryxOSINT.sha256"):
                raise ValueError("Restored database checksum mismatch")
        with closing(sqlite3.connect(restored.as_uri() + "?mode=ro&immutable=1", uri=True)) as db:
            db.execute("PRAGMA trusted_schema=OFF")
            db.execute("PRAGMA query_only=ON")
            if db.execute("PRAGMA integrity_check").fetchone() != ("ok",):
                raise ValueError("Database integrity check failed")
            if db.execute("PRAGMA foreign_key_check").fetchone():
                raise ValueError("Restored database contains broken foreign keys")
            tables = db.execute("SELECT count(*) FROM sqlite_master WHERE type='table'").fetchone()[0]
            return {
                "restored_bytes": member.size,
                "tables": tables,
                "sha256": checksum,
                "observations": _check_case_records(db),
            }


def create_archive(destination: Path, database: Path, pdfs: list[Path]) -> None:
    if destination.exists():
        raise FileExistsError(f"Archive already exists at {destination}")
    database = database.resolve(strict=True)
    if database.name.casefold() in {"manifest.json", "reports"}:
        raise ValueError("Reserved archive filename")
    if not database.is_file() or not database.stat().st_size:
        raise ValueError("Expected a nonempty SQLite database")

    names = set()
    with TemporaryDirectory(dir=destination.parent) as staging:
        snapshot = Path(staging) / "snapshot.db"
        snapshot_database(database, snapshot)
        staged_archive = Path(staging) / "backup.tar.xz"
        with (
            lzma.LZMAFile(staged_archive, "wb", preset=3) as stream,
            tarfile.open(fileobj=stream, mode="w|") as archive,
        ):
            entries = {database.name: _add_checked(archive, snapshot, database.name)}
            for pdf in pdfs:
                if pdf.is_symlink() or not pdf.is_file() or pdf.suffix.lower() != ".pdf":
                    raise ValueError(f"Expected a regular PDF file at {pdf}")
                if pdf.name.casefold() in names:
                    raise ValueError(f"Duplicate PDF filename {pdf.name}")
                names.add(pdf.name.casefold())
                name = f"reports/{pdf.name}"
                entries[name] = _add_checked(archive, pdf, name)
            _write_manifest(archive, entries)
        verify_archive(staged_archive)
        # Publish the finished file atomically, including when two backups race.
        os.link(staged_archive, destination)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("destination", type=Path)
    parser.add_argument("database", type=Path, nargs="?")
    parser.add_argument("--restore-check", action="store_true", help="Verify archive and test a temporary SQLite restore up to 2 GiB")
    parser.add_argument("--verify", action="store_true", help="Verify an existing archive")
    parser.add_argument("pdfs", type=Path, nargs="*")
    parser.add_argument("--reports", type=Path, help="Include PDFs from this folder")
    args = parser.parse_args()
    try:
        if args.verify or args.restore_check:
            if args.database or args.reports or args.pdfs:
                parser.error("--verify takes only the archive path")
            print(f"Verified {verify_archive(args.destination)} archived files")
            if args.restore_check:
                print(json.dumps(check_restore(args.destination)))
            return
        if not args.database:
            parser.error("Specify the SQLite file to archive")
        if args.reports:
            if not args.reports.is_dir():
                parser.error(f"Missing reports directory {args.reports}")
            args.pdfs.extend(sorted(args.reports.rglob("*.[pP][dD][fF]")))
        create_archive(args.destination, args.database, args.pdfs)
    except (OSError, EOFError, lzma.LZMAError, ValueError, sqlite3.Error, tarfile.TarError) as error:
        parser.error(str(error))
    print(f"Saved SQLite snapshot and {len(args.pdfs)} PDF(s) to {args.destination}")


if __name__ == "__main__":
    main()
