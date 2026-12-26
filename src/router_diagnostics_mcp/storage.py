from __future__ import annotations

import sqlite3
import threading
from dataclasses import asdict
from datetime import datetime
from pathlib import Path
from typing import Protocol

from .models import DeviceMetadata, InterfaceMetadata, NormalizedEvent, RawSyslogRecord, SearchFilters


class Repository(Protocol):
    def initialize(self) -> None: ...

    def insert_raw_syslog(self, record: RawSyslogRecord) -> int: ...

    def update_raw_syslog_parse(
        self, raw_id: int, parse_status: str, vendor_guess: str, parse_error: str | None
    ) -> None: ...

    def insert_normalized_event(self, event: NormalizedEvent) -> int: ...

    def search_events(self, filters: SearchFilters) -> list[NormalizedEvent]: ...

    def get_raw_records(self, raw_ids: list[int]) -> dict[int, RawSyslogRecord]: ...

    def purge_before(self, cutoff: datetime, batch_size: int = 500) -> tuple[int, int]: ...

    def list_device_metadata(self) -> list[DeviceMetadata]: ...

    def upsert_device_metadata(self, metadata: DeviceMetadata) -> None: ...

    def list_interface_metadata(self) -> list[InterfaceMetadata]: ...

    def upsert_interface_metadata(self, metadata: InterfaceMetadata) -> None: ...

    def close(self) -> None: ...


class SQLiteRepository:
    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row

    def initialize(self) -> None:
        with self._lock, self._conn:
            self._conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS raw_syslog (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    received_at TEXT NOT NULL,
                    sender_ip TEXT NOT NULL,
                    raw_message TEXT NOT NULL,
                    vendor_guess TEXT NOT NULL,
                    parse_status TEXT NOT NULL,
                    parse_error TEXT
                );

                CREATE TABLE IF NOT EXISTS normalized_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts TEXT NOT NULL,
                    vendor TEXT NOT NULL,
                    device_id TEXT,
                    hostname TEXT,
                    mgmt_ip TEXT,
                    interface_name TEXT,
                    interface_alias TEXT,
                    src_ip TEXT,
                    dst_ip TEXT,
                    protocol TEXT,
                    route_prefix TEXT,
                    next_hop TEXT,
                    event_type TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    reason_code TEXT,
                    message TEXT NOT NULL,
                    raw_event_id INTEGER,
                    parser_version TEXT NOT NULL,
                    FOREIGN KEY(raw_event_id) REFERENCES raw_syslog(id)
                );

                CREATE TABLE IF NOT EXISTS device_metadata (
                    device_id TEXT PRIMARY KEY,
                    vendor TEXT NOT NULL,
                    hostname TEXT,
                    mgmt_ip TEXT,
                    model TEXT,
                    notes TEXT,
                    last_seen TEXT
                );

                CREATE TABLE IF NOT EXISTS interface_metadata (
                    device_id TEXT NOT NULL,
                    interface_name TEXT NOT NULL,
                    interface_alias TEXT,
                    description TEXT,
                    admin_state TEXT,
                    oper_state TEXT,
                    last_seen TEXT,
                    PRIMARY KEY(device_id, interface_name),
                    FOREIGN KEY(device_id) REFERENCES device_metadata(device_id)
                );

                CREATE INDEX IF NOT EXISTS idx_raw_syslog_received_at
                    ON raw_syslog(received_at);
                CREATE INDEX IF NOT EXISTS idx_raw_syslog_received_at_julianday
                    ON raw_syslog(julianday(received_at));
                CREATE INDEX IF NOT EXISTS idx_raw_syslog_vendor_guess
                    ON raw_syslog(vendor_guess);
                CREATE INDEX IF NOT EXISTS idx_normalized_events_raw_event_id
                    ON normalized_events(raw_event_id);
                CREATE INDEX IF NOT EXISTS idx_normalized_events_ts
                    ON normalized_events(ts);
                CREATE INDEX IF NOT EXISTS idx_normalized_events_ts_julianday
                    ON normalized_events(julianday(ts));
                CREATE INDEX IF NOT EXISTS idx_normalized_events_device_id
                    ON normalized_events(device_id);
                CREATE INDEX IF NOT EXISTS idx_normalized_events_interface_name
                    ON normalized_events(interface_name);
                CREATE INDEX IF NOT EXISTS idx_normalized_events_event_type
                    ON normalized_events(event_type);
                CREATE INDEX IF NOT EXISTS idx_normalized_events_vendor
                    ON normalized_events(vendor);
                CREATE INDEX IF NOT EXISTS idx_normalized_events_route_prefix
                    ON normalized_events(route_prefix);
                CREATE INDEX IF NOT EXISTS idx_normalized_events_src_ip
                    ON normalized_events(src_ip);
                """
            )
            self._ensure_column("device_metadata", "last_seen", "TEXT")
            self._ensure_column("interface_metadata", "description", "TEXT")
            self._ensure_column("interface_metadata", "admin_state", "TEXT")
            self._ensure_column("interface_metadata", "oper_state", "TEXT")
            self._ensure_column("interface_metadata", "last_seen", "TEXT")

    def insert_raw_syslog(self, record: RawSyslogRecord) -> int:
        with self._lock, self._conn:
            cursor = self._conn.execute(
                """
                INSERT INTO raw_syslog (
                    received_at, sender_ip, raw_message, vendor_guess, parse_status, parse_error
                ) VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    record.received_at.isoformat(),
                    record.sender_ip,
                    record.raw_message,
                    record.vendor_guess,
                    record.parse_status,
                    record.parse_error,
                ),
            )
            return int(cursor.lastrowid)

    def update_raw_syslog_parse(
        self, raw_id: int, parse_status: str, vendor_guess: str, parse_error: str | None
    ) -> None:
        with self._lock, self._conn:
            self._conn.execute(
                """
                UPDATE raw_syslog
                SET parse_status = ?, vendor_guess = ?, parse_error = ?
                WHERE id = ?
                """,
                (parse_status, vendor_guess, parse_error, raw_id),
            )

    def insert_normalized_event(self, event: NormalizedEvent) -> int:
        payload = asdict(event)
        payload["ts"] = event.ts.isoformat()
        with self._lock, self._conn:
            cursor = self._conn.execute(
                """
                INSERT INTO normalized_events (
                    ts, vendor, device_id, hostname, mgmt_ip, interface_name,
                    interface_alias, src_ip, dst_ip, protocol, route_prefix,
                    next_hop, event_type, severity, reason_code, message,
                    raw_event_id, parser_version
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    payload["ts"],
                    payload["vendor"],
                    payload["device_id"],
                    payload["hostname"],
                    payload["mgmt_ip"],
                    payload["interface_name"],
                    payload["interface_alias"],
                    payload["src_ip"],
                    payload["dst_ip"],
                    payload["protocol"],
                    payload["route_prefix"],
                    payload["next_hop"],
                    payload["event_type"],
                    payload["severity"],
                    payload["reason_code"],
                    payload["message"],
                    payload["raw_event_id"],
                    payload["parser_version"],
                ),
            )
            return int(cursor.lastrowid)

    def search_events(self, filters: SearchFilters) -> list[NormalizedEvent]:
        clauses = ["ts >= ?"]
        params: list[object] = [filters.since.isoformat()]
        if filters.until is not None:
            clauses.append("ts < ?")
            params.append(filters.until.isoformat())
        if filters.vendor:
            clauses.append("vendor = ?")
            params.append(filters.vendor)
        if filters.device_id:
            clauses.append("device_id = ?")
            params.append(filters.device_id)
        if filters.hostname:
            clauses.append("hostname = ?")
            params.append(filters.hostname)
        if filters.mgmt_ip:
            clauses.append("mgmt_ip = ?")
            params.append(filters.mgmt_ip)
        if filters.interface_name:
            clauses.append("(interface_name = ? OR interface_alias = ?)")
            params.extend((filters.interface_name, filters.interface_name))
        if filters.event_type:
            clauses.append("event_type = ?")
            params.append(filters.event_type)
        if filters.reason_code:
            clauses.append("reason_code = ?")
            params.append(filters.reason_code)
        if filters.severity:
            clauses.append("severity = ?")
            params.append(filters.severity)
        if filters.query:
            like_value = f"%{filters.query.lower()}%"
            clauses.append(
                """
                (
                    lower(coalesce(device_id, '')) LIKE ?
                    OR lower(coalesce(hostname, '')) LIKE ?
                    OR lower(coalesce(mgmt_ip, '')) LIKE ?
                    OR lower(coalesce(interface_name, '')) LIKE ?
                    OR lower(coalesce(interface_alias, '')) LIKE ?
                    OR lower(coalesce(src_ip, '')) LIKE ?
                    OR lower(coalesce(dst_ip, '')) LIKE ?
                    OR lower(coalesce(protocol, '')) LIKE ?
                    OR lower(coalesce(route_prefix, '')) LIKE ?
                    OR lower(coalesce(next_hop, '')) LIKE ?
                    OR lower(coalesce(event_type, '')) LIKE ?
                    OR lower(coalesce(reason_code, '')) LIKE ?
                    OR lower(coalesce(message, '')) LIKE ?
                )
                """
            )
            params.extend([like_value] * 13)
        query = f"""
            SELECT *
            FROM normalized_events
            WHERE {' AND '.join(clauses)}
            ORDER BY ts DESC
            LIMIT ?
        """
        params.append(max(1, min(filters.limit, 10000)))
        with self._lock:
            rows = self._conn.execute(query, params).fetchall()
        return [self._row_to_normalized_event(row) for row in rows]

    def get_raw_records(self, raw_ids: list[int]) -> dict[int, RawSyslogRecord]:
        if not raw_ids:
            return {}
        placeholders = ", ".join(["?"] * len(raw_ids))
        query = f"SELECT * FROM raw_syslog WHERE id IN ({placeholders})"
        with self._lock:
            rows = self._conn.execute(query, raw_ids).fetchall()
        return {
            int(row["id"]): RawSyslogRecord(
                id=int(row["id"]),
                received_at=datetime.fromisoformat(row["received_at"]),
                sender_ip=row["sender_ip"],
                raw_message=row["raw_message"],
                vendor_guess=row["vendor_guess"],
                parse_status=row["parse_status"],
                parse_error=row["parse_error"],
            )
            for row in rows
        }

    def purge_before(self, cutoff: datetime, batch_size: int = 500) -> tuple[int, int]:
        """Delete expired raw records and their normalized events in small transactions."""
        if batch_size < 1:
            raise ValueError("batch_size must be greater than zero")

        cutoff_text = cutoff.isoformat()
        deleted_raw = 0
        deleted_events = 0
        while True:
            with self._lock:
                rows = self._conn.execute(
                    """
                    SELECT id FROM raw_syslog
                    WHERE julianday(received_at) < julianday(?)
                    ORDER BY id LIMIT ?
                    """,
                    (cutoff_text, batch_size),
                ).fetchall()
                raw_ids = [int(row["id"]) for row in rows]
                if not raw_ids:
                    break
                placeholders = ", ".join("?" for _ in raw_ids)
                with self._conn:
                    cursor = self._conn.execute(
                        f"DELETE FROM normalized_events WHERE raw_event_id IN ({placeholders})",
                        raw_ids,
                    )
                    deleted_events += max(cursor.rowcount, 0)
                    cursor = self._conn.execute(
                        f"DELETE FROM raw_syslog WHERE id IN ({placeholders})",
                        raw_ids,
                    )
                    deleted_raw += max(cursor.rowcount, 0)

        while True:
            with self._lock:
                rows = self._conn.execute(
                    """
                    SELECT id FROM normalized_events
                    WHERE raw_event_id IS NULL AND julianday(ts) < julianday(?)
                    ORDER BY id LIMIT ?
                    """,
                    (cutoff_text, batch_size),
                ).fetchall()
                event_ids = [int(row["id"]) for row in rows]
                if not event_ids:
                    break
                placeholders = ", ".join("?" for _ in event_ids)
                with self._conn:
                    cursor = self._conn.execute(
                        f"DELETE FROM normalized_events WHERE id IN ({placeholders})",
                        event_ids,
                    )
                    deleted_events += max(cursor.rowcount, 0)

        return deleted_raw, deleted_events

    def list_device_metadata(self) -> list[DeviceMetadata]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM device_metadata ORDER BY coalesce(hostname, device_id), device_id"
            ).fetchall()
        return [self._row_to_device_metadata(row) for row in rows]

    def upsert_device_metadata(self, metadata: DeviceMetadata) -> None:
        with self._lock, self._conn:
            self._conn.execute(
                """
                INSERT INTO device_metadata (
                    device_id, vendor, hostname, mgmt_ip, model, notes, last_seen
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(device_id) DO UPDATE SET
                    vendor = excluded.vendor,
                    hostname = coalesce(excluded.hostname, device_metadata.hostname),
                    mgmt_ip = coalesce(excluded.mgmt_ip, device_metadata.mgmt_ip),
                    model = coalesce(excluded.model, device_metadata.model),
                    notes = coalesce(excluded.notes, device_metadata.notes),
                    last_seen = coalesce(excluded.last_seen, device_metadata.last_seen)
                """,
                (
                    metadata.device_id,
                    metadata.vendor,
                    metadata.hostname,
                    metadata.mgmt_ip,
                    metadata.model,
                    metadata.notes,
                    metadata.last_seen,
                ),
            )

    def list_interface_metadata(self) -> list[InterfaceMetadata]:
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT *
                FROM interface_metadata
                ORDER BY device_id, interface_name
                """
            ).fetchall()
        return [self._row_to_interface_metadata(row) for row in rows]

    def upsert_interface_metadata(self, metadata: InterfaceMetadata) -> None:
        with self._lock, self._conn:
            self._conn.execute(
                """
                INSERT INTO interface_metadata (
                    device_id, interface_name, interface_alias, description,
                    admin_state, oper_state, last_seen
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(device_id, interface_name) DO UPDATE SET
                    interface_alias = coalesce(excluded.interface_alias, interface_metadata.interface_alias),
                    description = coalesce(excluded.description, interface_metadata.description),
                    admin_state = coalesce(excluded.admin_state, interface_metadata.admin_state),
                    oper_state = coalesce(excluded.oper_state, interface_metadata.oper_state),
                    last_seen = coalesce(excluded.last_seen, interface_metadata.last_seen)
                """,
                (
                    metadata.device_id,
                    metadata.interface_name,
                    metadata.interface_alias,
                    metadata.description,
                    metadata.admin_state,
                    metadata.oper_state,
                    metadata.last_seen,
                ),
            )

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def _ensure_column(self, table_name: str, column_name: str, column_type: str) -> None:
        existing_columns = {
            row["name"] for row in self._conn.execute(f"PRAGMA table_info({table_name})").fetchall()
        }
        if column_name not in existing_columns:
            self._conn.execute(
                f"ALTER TABLE {table_name} ADD COLUMN {column_name} {column_type}"
            )

    @staticmethod
    def _row_to_normalized_event(row: sqlite3.Row) -> NormalizedEvent:
        return NormalizedEvent(
            id=int(row["id"]),
            ts=datetime.fromisoformat(row["ts"]),
            vendor=row["vendor"],
            device_id=row["device_id"],
            hostname=row["hostname"],
            mgmt_ip=row["mgmt_ip"],
            interface_name=row["interface_name"],
            interface_alias=row["interface_alias"],
            src_ip=row["src_ip"],
            dst_ip=row["dst_ip"],
            protocol=row["protocol"],
            route_prefix=row["route_prefix"],
            next_hop=row["next_hop"],
            event_type=row["event_type"],
            severity=row["severity"],
            reason_code=row["reason_code"],
            message=row["message"],
            raw_event_id=row["raw_event_id"],
            parser_version=row["parser_version"],
        )

    @staticmethod
    def _row_to_device_metadata(row: sqlite3.Row) -> DeviceMetadata:
        return DeviceMetadata(
            device_id=row["device_id"],
            vendor=row["vendor"],
            hostname=row["hostname"],
            mgmt_ip=row["mgmt_ip"],
            model=row["model"],
            notes=row["notes"],
            last_seen=row["last_seen"],
        )

    @staticmethod
    def _row_to_interface_metadata(row: sqlite3.Row) -> InterfaceMetadata:
        return InterfaceMetadata(
            device_id=row["device_id"],
            interface_name=row["interface_name"],
            interface_alias=row["interface_alias"],
            description=row["description"],
            admin_state=row["admin_state"],
            oper_state=row["oper_state"],
            last_seen=row["last_seen"],
        )
