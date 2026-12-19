from __future__ import annotations

import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from router_diagnostics_mcp.storage import SQLiteRepository


class StorageMigrationTests(unittest.TestCase):
    def test_retention_batch_uses_raw_event_index(self) -> None:
        repository = SQLiteRepository(Path(":memory:"))
        self.addCleanup(repository.close)
        repository.initialize()
        placeholders = ",".join("?" for _ in range(500))
        plan = repository._conn.execute(
            f"EXPLAIN QUERY PLAN DELETE FROM normalized_events WHERE raw_event_id IN ({placeholders})",
            tuple(range(500)),
        )
        self.assertIn("idx_normalized_events_raw_event_id", " ".join(row["detail"] for row in plan))

    def test_initialize_migrates_legacy_metadata_columns(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "legacy.db"
            conn = sqlite3.connect(db_path)
            conn.executescript(
                """
                CREATE TABLE device_metadata (
                    device_id TEXT PRIMARY KEY,
                    vendor TEXT NOT NULL,
                    hostname TEXT,
                    mgmt_ip TEXT,
                    model TEXT,
                    notes TEXT
                );

                CREATE TABLE interface_metadata (
                    device_id TEXT NOT NULL,
                    interface_name TEXT NOT NULL,
                    interface_alias TEXT,
                    PRIMARY KEY(device_id, interface_name)
                );
                """
            )
            conn.close()

            repository = SQLiteRepository(db_path)
            repository.initialize()

            device_columns = {
                row["name"] for row in repository._conn.execute("PRAGMA table_info(device_metadata)").fetchall()
            }
            interface_columns = {
                row["name"] for row in repository._conn.execute("PRAGMA table_info(interface_metadata)").fetchall()
            }

            self.assertIn("last_seen", device_columns)
            self.assertIn("description", interface_columns)
            self.assertIn("admin_state", interface_columns)
            self.assertIn("oper_state", interface_columns)
            self.assertIn("last_seen", interface_columns)

            repository.close()


if __name__ == "__main__":
    unittest.main()
