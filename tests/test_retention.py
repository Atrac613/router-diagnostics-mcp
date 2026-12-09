from __future__ import annotations

import json
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from router_diagnostics_mcp.config import AppConfig
from router_diagnostics_mcp.service import RouterDiagnosticsService
from router_diagnostics_mcp.storage import SQLiteRepository


class SyslogRetentionTests(unittest.TestCase):
    def test_purge_removes_expired_raw_records_and_linked_events_in_batches(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "router.db"
            config = AppConfig(db_path=db_path)
            repository = SQLiteRepository(db_path)
            repository.initialize()
            service = RouterDiagnosticsService(repository, config)
            now = datetime.now(timezone.utc)
            try:
                service.ingest_syslog(
                    "old unknown syslog line",
                    received_at=now - timedelta(days=200),
                    vendor_override="unknown",
                )
                service.ingest_syslog(
                    "recent unknown syslog line",
                    received_at=now - timedelta(days=2),
                    vendor_override="unknown",
                )

                deleted_raw, deleted_events = repository.purge_before(
                    now - timedelta(days=180), batch_size=1
                )

                self.assertEqual(deleted_raw, 1)
                self.assertEqual(deleted_events, 1)
                self.assertEqual(
                    repository._conn.execute("SELECT COUNT(*) FROM raw_syslog").fetchone()[0],
                    1,
                )
                self.assertEqual(
                    repository._conn.execute("SELECT COUNT(*) FROM normalized_events").fetchone()[0],
                    1,
                )
            finally:
                repository.close()

    def test_archive_rotates_by_size_and_keeps_configured_generations(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            archive_path = root / "raw_syslog.jsonl"
            config = AppConfig(
                db_path=root / "router.db",
                raw_syslog_archive_path=archive_path,
                raw_syslog_archive_max_bytes=1024 * 1024,
                raw_syslog_archive_backup_count=2,
            )
            repository = SQLiteRepository(config.db_path)
            repository.initialize()
            service = RouterDiagnosticsService(repository, config)
            message = "unrecognized syslog payload " + ("x" * 48)
            received_at = datetime(2026, 1, 1, tzinfo=timezone.utc)
            try:
                service.ingest_syslog(message, received_at=received_at, vendor_override="unknown")
                first_size = archive_path.stat().st_size
                config.raw_syslog_archive_max_bytes = first_size + 1

                service.ingest_syslog(message, received_at=received_at, vendor_override="unknown")
                service.ingest_syslog(message, received_at=received_at, vendor_override="unknown")

                self.assertTrue(archive_path.exists())
                self.assertTrue(Path(f"{archive_path}.1").exists())
                self.assertTrue(Path(f"{archive_path}.2").exists())
                self.assertLessEqual(
                    len(list(root.glob("raw_syslog.jsonl*"))),
                    config.raw_syslog_archive_backup_count + 1,
                )
                archived_records = []
                for path in root.glob("raw_syslog.jsonl*"):
                    archived_records.extend(
                        json.loads(line)
                        for line in path.read_text(encoding="utf-8").splitlines()
                    )
                self.assertEqual(len(archived_records), 3)
                self.assertTrue(all(item["raw_message"] == message for item in archived_records))
            finally:
                repository.close()

    def test_service_start_rotates_an_oversized_existing_archive(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            archive_path = root / "raw_syslog.jsonl"
            old_contents = "old archive data\n" * 20
            archive_path.write_text(old_contents, encoding="utf-8")
            Path(f"{archive_path}.3").write_text("stale generation\n", encoding="utf-8")
            config = AppConfig(
                db_path=root / "router.db",
                raw_syslog_archive_path=archive_path,
                raw_syslog_archive_max_bytes=16,
                raw_syslog_archive_backup_count=2,
            )
            repository = SQLiteRepository(config.db_path)
            repository.initialize()
            try:
                RouterDiagnosticsService(repository, config)
                self.assertEqual(Path(f"{archive_path}.1").read_text(encoding="utf-8"), old_contents)
                self.assertFalse(Path(f"{archive_path}.3").exists())
                self.assertFalse(archive_path.exists())
            finally:
                repository.close()


if __name__ == "__main__":
    unittest.main()
