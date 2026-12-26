from __future__ import annotations

import json
import logging
import os
import threading
from collections import Counter
from datetime import datetime
from pathlib import Path
from typing import Any

from .analytics import RouterAnalytics
from .config import AppConfig
from .models import DeviceMetadata, InterfaceMetadata, ParseOutcome, ParseStatus, RawSyslogRecord, Vendor, utc_now
from .parsers import CiscoParser, GenericParser, YamahaParser
from .storage import Repository
from .vendor_detection import VendorDetector


logger = logging.getLogger(__name__)


class RouterDiagnosticsService:
    def __init__(self, repository: Repository, config: AppConfig) -> None:
        self.repository = repository
        self.config = config
        self.vendor_detector = VendorDetector()
        parser_tzinfo = config.syslog_timestamp_tzinfo
        self.parsers = {
            Vendor.CISCO.value: CiscoParser(parser_tzinfo),
            Vendor.YAMAHA.value: YamahaParser(parser_tzinfo),
            Vendor.UNKNOWN.value: GenericParser(parser_tzinfo),
        }
        self.analytics = RouterAnalytics(repository, config)
        self._archive_lock = threading.Lock()
        if config.raw_syslog_archive_path is not None:
            try:
                self._rotate_raw_archive(config.raw_syslog_archive_path, incoming_bytes=0)
            except OSError as exc:
                logger.warning("failed to rotate raw syslog archive at startup: %s", exc)

    def ingest_syslog(
        self,
        raw_message: str,
        *,
        sender_ip: str = "0.0.0.0",
        received_at: datetime | None = None,
        vendor_override: str | None = None,
    ) -> dict[str, Any]:
        timestamp = received_at or utc_now()
        vendor = self._resolve_vendor(raw_message, vendor_override)
        record = RawSyslogRecord(
            id=None,
            received_at=timestamp,
            sender_ip=sender_ip,
            raw_message=raw_message.strip(),
            vendor_guess=vendor,
            parse_status=ParseStatus.RECEIVED.value,
            parse_error=None,
        )
        raw_id = self.repository.insert_raw_syslog(record)
        record.id = raw_id

        parser = self.parsers.get(vendor, self.parsers[Vendor.UNKNOWN.value])
        try:
            outcome = parser.parse(record)
        except Exception as exc:  # pragma: no cover - defensive fallback
            fallback = self.parsers[Vendor.UNKNOWN.value].build_unknown_event(
                record,
                vendor=vendor,
                error=str(exc),
            )
            outcome = ParseOutcome(status=ParseStatus.FAILED, event=fallback.event, error=str(exc))

        self.repository.update_raw_syslog_parse(raw_id, outcome.status.value, vendor, outcome.error)
        self._archive_raw_syslog(
            record=record,
            parse_status=outcome.status.value,
            parse_error=outcome.error,
            vendor=vendor,
        )

        event_id: int | None = None
        if outcome.event is not None:
            event_id = self.repository.insert_normalized_event(outcome.event)
            self._upsert_metadata_from_event(outcome.event)

        return {
            "raw_event_id": raw_id,
            "normalized_event_id": event_id,
            "vendor_detected": vendor,
            "parse_status": outcome.status.value,
            "event_type": outcome.event.event_type if outcome.event else None,
            "parse_error": outcome.error,
        }

    def ingest_sample_logs(self, file_path: str, vendor: str | None = None) -> dict[str, Any]:
        path = self._resolve_sample_log_path(file_path)
        total_lines = 0
        parsed_lines = 0
        failed_lines = 0
        detected_vendors: list[str] = []
        for line in path.read_text(encoding="utf-8").splitlines():
            stripped = line.strip()
            if not stripped:
                continue
            total_lines += 1
            result = self.ingest_syslog(stripped, sender_ip="127.0.0.1", vendor_override=vendor)
            detected_vendors.append(result["vendor_detected"])
            if result["parse_status"] in {ParseStatus.PARSED.value, ParseStatus.UNKNOWN_EVENT.value}:
                parsed_lines += 1
            else:
                failed_lines += 1
        return {
            "total_lines": total_lines,
            "parsed_lines": parsed_lines,
            "failed_lines": failed_lines,
            "vendor_detected": Counter(detected_vendors).most_common(1)[0][0]
            if detected_vendors
            else (vendor or Vendor.UNKNOWN.value),
            "sample_normalized_events": self.analytics.search_router_events(
                limit=5,
                minutes=24 * 60,
                vendor=vendor.lower() if vendor else None,
            ),
        }

    def get_looping_packets(self, minutes: int = 60, device_id: str | None = None) -> dict[str, Any]:
        return self.analytics.get_looping_packets(minutes, device_id)

    def get_router_health(self, minutes: int | None = None) -> dict[str, Any]:
        return self.analytics.get_router_health(minutes or self.config.default_lookback_minutes)

    def compare_router_windows(self, window_minutes: int = 5) -> dict[str, Any]:
        return self.analytics.compare_router_windows(window_minutes)

    def get_wan_status(self, device_id: str | None = None, minutes: int = 60) -> dict[str, Any]:
        return self.analytics.get_wan_status(device_id, minutes)

    def get_interface_status(
        self,
        interface_name: str,
        device_id: str | None = None,
        minutes: int = 60,
    ) -> dict[str, Any]:
        return self.analytics.get_interface_status(interface_name, device_id, minutes)

    def get_route_flaps(
        self, minutes: int = 60, device_id: str | None = None, top_n: int = 10
    ) -> dict[str, Any]:
        return self.analytics.get_route_flaps(minutes, device_id, top_n)

    def get_firewall_denies(
        self, minutes: int = 60, device_id: str | None = None, top_n: int = 10
    ) -> dict[str, Any]:
        return self.analytics.get_firewall_denies(minutes, device_id, top_n)

    def get_dns_dhcp_issues(
        self, minutes: int = 60, device_id: str | None = None, top_n: int = 10
    ) -> dict[str, Any]:
        return self.analytics.get_dns_dhcp_issues(minutes, device_id, top_n)

    def search_router_events(self, **kwargs: Any) -> dict[str, Any]:
        return {"matched_events": self.analytics.search_router_events(**kwargs)}

    def explain_network_slowdown_context(self, lookback_minutes: int = 30) -> dict[str, Any]:
        return self.analytics.explain_network_slowdown_context(lookback_minutes)

    def parser_inventory(self) -> list[dict[str, Any]]:
        return [
            {
                "vendor": vendor,
                "parser": parser.__class__.__name__,
                "parser_version": parser.parser_version,
                "fallback": vendor == Vendor.UNKNOWN.value,
            }
            for vendor, parser in self.parsers.items()
        ]

    def list_device_metadata(self) -> list[dict[str, Any]]:
        return [item.as_dict() for item in self.repository.list_device_metadata()]

    def list_interface_metadata(self) -> list[dict[str, Any]]:
        return [item.as_dict() for item in self.repository.list_interface_metadata()]

    def _resolve_sample_log_path(self, file_path: str) -> Path:
        candidate = Path(file_path).expanduser()
        if not candidate.is_absolute():
            candidate = Path.cwd() / candidate
        resolved = candidate.resolve()
        allowed_roots = tuple(root.expanduser().resolve() for root in self.config.sample_log_roots)
        if not any(resolved == root or root in resolved.parents for root in allowed_roots):
            allowed_display = ", ".join(str(root) for root in allowed_roots)
            raise PermissionError(
                "sample log ingestion is restricted to configured sample roots: "
                f"{allowed_display}"
            )
        if not resolved.exists() or not resolved.is_file():
            raise FileNotFoundError(f"sample log file not found: {file_path}")
        return resolved

    def _resolve_vendor(self, raw_message: str, vendor_override: str | None) -> str:
        if vendor_override:
            normalized = vendor_override.strip().lower()
            if normalized == "generic":
                return Vendor.UNKNOWN.value
            if normalized in self.parsers:
                return normalized
        if self.config.enable_vendor_auto_detect:
            return self.vendor_detector.detect(raw_message).value
        return Vendor.UNKNOWN.value

    def _upsert_metadata_from_event(self, event) -> None:
        device_id = event.device_id or event.hostname or event.mgmt_ip
        if device_id:
            self.repository.upsert_device_metadata(
                DeviceMetadata(
                    device_id=device_id,
                    vendor=event.vendor,
                    hostname=event.hostname,
                    mgmt_ip=event.mgmt_ip,
                    last_seen=event.ts.isoformat(),
                )
            )
        if device_id and event.interface_name:
            self.repository.upsert_interface_metadata(
                InterfaceMetadata(
                    device_id=device_id,
                    interface_name=event.interface_name,
                    interface_alias=event.interface_alias,
                    oper_state=self._oper_state_for_event(event.event_type),
                    last_seen=event.ts.isoformat(),
                )
            )

    @staticmethod
    def _oper_state_for_event(event_type: str) -> str | None:
        if event_type in {"interface_up", "wan_up"}:
            return "up"
        if event_type in {"interface_down", "wan_down"}:
            return "down"
        return None

    def _archive_raw_syslog(
        self,
        *,
        record: RawSyslogRecord,
        parse_status: str,
        parse_error: str | None,
        vendor: str,
    ) -> None:
        archive_path = self.config.raw_syslog_archive_path
        if archive_path is None:
            return
        try:
            archive_path.parent.mkdir(parents=True, exist_ok=True)
            payload = {
                "id": record.id,
                "received_at": record.received_at.isoformat(),
                "sender_ip": record.sender_ip,
                "vendor_guess": vendor,
                "parse_status": parse_status,
                "parse_error": parse_error,
                "raw_message": record.raw_message,
            }
            line = json.dumps(payload, ensure_ascii=False) + "\n"
            with self._archive_lock:
                self._rotate_raw_archive(archive_path, incoming_bytes=len(line.encode("utf-8")))
                with archive_path.open("a", encoding="utf-8") as handle:
                    handle.write(line)
        except OSError as exc:  # pragma: no cover - defensive logging path
            logger.warning("failed to archive raw syslog to %s: %s", archive_path, exc)

    def _rotate_raw_archive(self, archive_path: Path, *, incoming_bytes: int) -> None:
        backup_count = self.config.raw_syslog_archive_backup_count
        for backup in archive_path.parent.glob(f"{archive_path.name}.*"):
            suffix = backup.name.removeprefix(f"{archive_path.name}.")
            if suffix.isdigit() and int(suffix) > backup_count:
                backup.unlink(missing_ok=True)

        if not archive_path.exists():
            return
        current_size = archive_path.stat().st_size
        max_bytes = self.config.raw_syslog_archive_max_bytes
        if current_size == 0 or current_size + incoming_bytes <= max_bytes:
            return

        if backup_count == 0:
            archive_path.unlink()
            return

        oldest_backup = archive_path.with_name(f"{archive_path.name}.{backup_count}")
        oldest_backup.unlink(missing_ok=True)
        for index in range(backup_count - 1, 0, -1):
            source = archive_path.with_name(f"{archive_path.name}.{index}")
            if source.exists():
                os.replace(source, archive_path.with_name(f"{archive_path.name}.{index + 1}"))
        os.replace(archive_path, archive_path.with_name(f"{archive_path.name}.1"))
