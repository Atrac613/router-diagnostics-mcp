from __future__ import annotations

import re
from abc import ABC, abstractmethod
from calendar import month_abbr
from datetime import UTC, datetime, timedelta, timezone, tzinfo

from ..models import EventType, NormalizedEvent, ParseOutcome, ParseStatus, RawSyslogRecord, Severity


IP_PATTERN = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
ROUTE_PREFIX_PATTERN = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}/\d{1,2}\b")
PROTOCOL_PATTERN = re.compile(r"\b(tcp|udp|icmp|gre|esp|ah)\b", re.IGNORECASE)
SYSLOG_TS_PATTERN = re.compile(
    r"(?:<\d+>)?(?P<month>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+"
    r"(?:(?P<year>\d{4})\s+)?"
    r"(?P<hour>\d{2}):(?P<minute>\d{2}):(?P<second>\d{2})(?:\.(?P<fraction>\d+))?"
    r"(?:[ \t]*(?P<zone>JST|UTC|GMT|Z|[+-](?:[01]\d|2[0-3]):?[0-5]\d)(?=:(?:\s|$)|\s|$))?"
)
SYSLOG_ZONES = {"JST": timezone(timedelta(hours=9)), "UTC": UTC, "GMT": UTC, "Z": UTC}

CISCO_SEQUENCE_HOST_PATTERN = re.compile(
    r"(?:<\d+>)?\d+:\s+(?P<hostname>[A-Za-z0-9._-]+):\s+"
    r"[.*]?[A-Z][a-z]{2}\s+\d{1,2}\s+(?:\d{4}\s+)?\d{2}:\d{2}:\d{2}"
)
CISCO_SEQUENCE_WITHOUT_HOST_PATTERN = re.compile(
    r"(?:<\d+>)?\d+:\s+[.*]?[A-Z][a-z]{2}\s+\d{1,2}\s+"
    r"(?:\d{4}\s+)?\d{2}:\d{2}:\d{2}"
)


class BaseParser(ABC):
    vendor_name = "unknown"
    parser_version = "base-1.0"

    def __init__(self, syslog_timestamp_tzinfo: tzinfo = UTC) -> None:
        self.syslog_timestamp_tzinfo = syslog_timestamp_tzinfo

    @abstractmethod
    def parse(self, record: RawSyslogRecord) -> ParseOutcome:
        raise NotImplementedError

    def build_unknown_event(
        self,
        record: RawSyslogRecord,
        *,
        vendor: str | None = None,
        error: str | None = None,
        reason_code: str | None = None,
        severity: Severity | None = None,
    ) -> ParseOutcome:
        src_ip, dst_ip = self.extract_ips(record.raw_message)
        hostname = self.extract_hostname(record.raw_message)
        device_id = self.extract_device_id(record.raw_message) or hostname or record.sender_ip
        return ParseOutcome(
            status=ParseStatus.UNKNOWN_EVENT,
            event=NormalizedEvent(
                ts=self.extract_timestamp(record),
                vendor=vendor or self.vendor_name,
                device_id=device_id,
                hostname=hostname,
                mgmt_ip=record.sender_ip,
                interface_name=self.extract_interface_name(record.raw_message),
                interface_alias=self.extract_interface_alias(record.raw_message),
                src_ip=src_ip,
                dst_ip=dst_ip,
                protocol=self.extract_protocol(record.raw_message),
                route_prefix=self.extract_route_prefix(record.raw_message),
                next_hop=self.extract_next_hop(record.raw_message),
                event_type=EventType.UNKNOWN_ROUTER_EVENT.value,
                severity=(severity or self.extract_severity(record.raw_message)).value,
                reason_code=reason_code or self.extract_reason_code(record.raw_message),
                message=record.raw_message,
                raw_event_id=record.id,
                parser_version=self.parser_version,
            ),
            error=error,
        )

    def make_event(
        self,
        record: RawSyslogRecord,
        *,
        event_type: EventType,
        vendor: str | None = None,
        message: str | None = None,
        device_id: str | None = None,
        hostname: str | None = None,
        mgmt_ip: str | None = None,
        interface_name: str | None = None,
        interface_alias: str | None = None,
        src_ip: str | None = None,
        dst_ip: str | None = None,
        protocol: str | None = None,
        route_prefix: str | None = None,
        next_hop: str | None = None,
        severity: Severity | None = None,
        reason_code: str | None = None,
    ) -> NormalizedEvent:
        extracted_src_ip, extracted_dst_ip = self.extract_ips(record.raw_message)
        resolved_hostname = hostname or self.extract_hostname(record.raw_message)
        resolved_interface = normalize_interface_name(interface_name or self.extract_interface_name(record.raw_message))
        resolved_device_id = device_id or self.extract_device_id(record.raw_message) or resolved_hostname or record.sender_ip
        return NormalizedEvent(
            ts=self.extract_timestamp(record),
            vendor=vendor or self.vendor_name,
            device_id=resolved_device_id,
            hostname=resolved_hostname,
            mgmt_ip=mgmt_ip or record.sender_ip,
            interface_name=resolved_interface,
            interface_alias=interface_alias or self.extract_interface_alias(record.raw_message),
            src_ip=src_ip or extracted_src_ip,
            dst_ip=dst_ip or extracted_dst_ip,
            protocol=normalize_protocol(protocol or self.extract_protocol(record.raw_message)),
            route_prefix=route_prefix or self.extract_route_prefix(record.raw_message),
            next_hop=next_hop or self.extract_next_hop(record.raw_message),
            event_type=event_type.value,
            severity=(severity or self.extract_severity(record.raw_message)).value,
            reason_code=reason_code,
            message=message or record.raw_message,
            raw_event_id=record.id,
            parser_version=self.parser_version,
        )

    def extract_timestamp(self, record: RawSyslogRecord) -> datetime:
        match = SYSLOG_TS_PATTERN.search(record.raw_message)
        if not match:
            return record.received_at.astimezone(UTC)
        values = match.groupdict()
        month = list(month_abbr).index(values["month"])
        zone = values["zone"]
        source_tz = self.syslog_timestamp_tzinfo
        if zone in SYSLOG_ZONES:
            source_tz = SYSLOG_ZONES[zone]
        elif zone:
            offset = zone.replace(":", "")
            delta = timedelta(hours=int(offset[1:3]), minutes=int(offset[3:]))
            source_tz = timezone(-delta if offset[0] == "-" else delta)
        microsecond = int((values["fraction"] or "")[:6].ljust(6, "0"))
        anchor = record.received_at.astimezone(source_tz)
        candidates: list[datetime] = []
        explicit_year = values.get("year")
        candidate_years = (
            (int(explicit_year),)
            if explicit_year is not None
            else (anchor.year - 1, anchor.year, anchor.year + 1)
        )
        for year in candidate_years:
            try:
                candidates.append(
                    datetime(
                        year=year,
                        month=month,
                        day=int(values["day"]),
                        hour=int(values["hour"]),
                        minute=int(values["minute"]),
                        second=int(values["second"]),
                        microsecond=microsecond,
                        tzinfo=source_tz,
                    )
                )
            except ValueError:
                continue
        if not candidates:
            return record.received_at.astimezone(UTC)
        parsed = min(candidates, key=lambda candidate: abs((candidate - anchor).total_seconds()))
        return parsed.astimezone(UTC)

    @staticmethod
    def extract_severity(raw_message: str) -> Severity:
        cisco_match = re.search(r"%[A-Z0-9_-]+-(?P<level>[0-7])-", raw_message)
        if cisco_match:
            mapping = {
                "0": Severity.CRITICAL,
                "1": Severity.CRITICAL,
                "2": Severity.CRITICAL,
                "3": Severity.ERROR,
                "4": Severity.WARNING,
                "5": Severity.NOTICE,
                "6": Severity.INFO,
                "7": Severity.DEBUG,
            }
            return mapping.get(cisco_match.group("level"), Severity.INFO)

        lowered = raw_message.lower()
        if "critical" in lowered or "panic" in lowered:
            return Severity.CRITICAL
        if "memory low" in lowered or "exhaust" in lowered or "denied" in lowered:
            return Severity.ERROR
        if "error" in lowered or "failed" in lowered or "timeout" in lowered:
            return Severity.ERROR
        if "warning" in lowered or "down" in lowered or "drop" in lowered:
            return Severity.WARNING
        if "notice" in lowered or "config" in lowered:
            return Severity.NOTICE
        if "debug" in lowered or "keepalive" in lowered:
            return Severity.DEBUG
        return Severity.INFO

    @staticmethod
    def extract_hostname(raw_message: str) -> str | None:
        sequence_match = CISCO_SEQUENCE_HOST_PATTERN.search(raw_message)
        if sequence_match:
            return sequence_match.group("hostname")
        if CISCO_SEQUENCE_WITHOUT_HOST_PATTERN.match(raw_message.lstrip()):
            return None

        for pattern in (
            re.compile(
                r"(?:<\d+>)?[A-Z][a-z]{2}\s+\d{1,2}\s+(?:\d{4}\s+)?"
                r"\d{2}:\d{2}:\d{2}(?:\.\d+)?\s+(?P<hostname>[A-Za-z0-9._-]+)"
            ),
            re.compile(r"%[A-Z0-9_-]+-\d-[A-Z_]+:\s+(?P<hostname>[A-Za-z0-9._-]+)\s+"),
            re.compile(r"^host=(?P<hostname>[A-Za-z0-9._-]+)\b"),
        ):
            match = pattern.search(raw_message)
            if match:
                return match.group("hostname")
        return None

    @staticmethod
    def extract_device_id(raw_message: str) -> str | None:
        match = re.search(r"\bdevice[_ -]?id[=:](?P<device_id>[A-Za-z0-9._:-]+)", raw_message, re.IGNORECASE)
        if match:
            return match.group("device_id")
        return None

    @staticmethod
    def extract_interface_name(raw_message: str) -> str | None:
        for pattern in (
            re.compile(r"\bInterface\s+(?P<interface_name>[A-Za-z0-9./_\[\]-]+)", re.IGNORECASE),
            re.compile(r"\bon\s+(?P<interface_name>(?:LAN|WAN)\d+|PP\[\d+\])\b", re.IGNORECASE),
            re.compile(r"\b(?P<interface_name>(?:LAN|WAN)\d+|PP\[\d+\]|Dialer\d+)\s+link\b", re.IGNORECASE),
        ):
            match = pattern.search(raw_message)
            if match:
                return normalize_interface_name(match.group("interface_name"))
        return None

    @staticmethod
    def extract_interface_alias(raw_message: str) -> str | None:
        match = re.search(r"\balias[=: ]+(?P<alias>[A-Za-z0-9._/-]+)", raw_message, re.IGNORECASE)
        return match.group("alias") if match else None

    @staticmethod
    def extract_ips(raw_message: str) -> tuple[str | None, str | None]:
        matches = IP_PATTERN.findall(raw_message)
        src_ip = matches[0] if matches else None
        dst_ip = matches[1] if len(matches) > 1 else None
        return src_ip, dst_ip

    @staticmethod
    def extract_protocol(raw_message: str) -> str | None:
        match = PROTOCOL_PATTERN.search(raw_message)
        return normalize_protocol(match.group(1)) if match else None

    @staticmethod
    def extract_route_prefix(raw_message: str) -> str | None:
        match = ROUTE_PREFIX_PATTERN.search(raw_message)
        return match.group(0) if match else None

    @staticmethod
    def extract_next_hop(raw_message: str) -> str | None:
        match = re.search(r"\b(?:via|gateway)\s+(?P<next_hop>(?:\d{1,3}\.){3}\d{1,3})", raw_message, re.IGNORECASE)
        return match.group("next_hop") if match else None

    @staticmethod
    def extract_reason_code(raw_message: str) -> str | None:
        match = re.search(r"\breason(?:_code)?[=: ]+(?P<reason>[A-Za-z0-9._:-]+)", raw_message, re.IGNORECASE)
        return match.group("reason") if match else None


def normalize_interface_name(value: str | None) -> str | None:
    if value is None:
        return None
    return value.rstrip(",:.")


def normalize_protocol(value: str | None) -> str | None:
    if value is None:
        return None
    return value.lower()


def slugify_reason(value: str | None) -> str | None:
    if value is None:
        return None
    normalized = re.sub(r"[^A-Za-z0-9]+", "_", value.strip().lower()).strip("_")
    return normalized or None


def is_wan_interface(value: str | None) -> bool:
    if value is None:
        return False
    lowered = value.lower()
    return lowered.startswith(("wan", "dialer", "pp")) or "wan" in lowered or "pppoe" in lowered
