from __future__ import annotations

import re

from ..models import (
    EventType,
    NormalizedEvent,
    ParseOutcome,
    ParseStatus,
    RawSyslogRecord,
    Severity,
    Vendor,
)
from .base import BaseParser, is_wan_interface, slugify_reason


class GenericParser(BaseParser):
    vendor_name = Vendor.UNKNOWN.value
    parser_version = "generic-regex-1.0"

    _route_flap = re.compile(r"\broute\s+flap\b.*?(?P<route_prefix>\b(?:\d{1,3}\.){3}\d{1,3}/\d{1,2}\b)", re.IGNORECASE)
    _route_change = re.compile(r"\broute\s+(?:add|change|delete|update)\b.*?(?P<route_prefix>\b(?:\d{1,3}\.){3}\d{1,3}/\d{1,2}\b)", re.IGNORECASE)
    _firewall_deny = re.compile(r"\b(?:firewall\s+deny|denied)\b", re.IGNORECASE)
    _packet_drop = re.compile(r"\b(?:packet\s+drop|dropped)\b", re.IGNORECASE)
    _nat_exhaustion = re.compile(
        r"\b(?:nat|masquerade).*(?:exhaust(?:ed|ion)?|full)\b",
        re.IGNORECASE,
    )
    _dhcp_issue = re.compile(r"\bdhcp\b.*\b(?:fail|timeout|conflict|issue|error)\w*", re.IGNORECASE)
    _dns_issue = re.compile(r"\bdns\b.*\b(?:fail|timeout|issue|error)\w*", re.IGNORECASE)
    _high_cpu = re.compile(r"\bcpu\b.*?(?P<value>\d{1,3})%", re.IGNORECASE)
    _high_memory = re.compile(r"\bmemory\b.*?(?P<value>\d{1,3})%", re.IGNORECASE)
    _config_change = re.compile(r"\bconfig(?:uration)?\s+chang(?:e|ed)\b", re.IGNORECASE)
    _device_boot = re.compile(r"\b(?:system\s+boot|device\s+boot|restarted)\b", re.IGNORECASE)
    _device_down = re.compile(r"\bdevice\s+down\b", re.IGNORECASE)
    _pppoe = re.compile(r"\bpppoe\b.*\b(?P<state>up|established|connected|down|disconnected)\b", re.IGNORECASE)
    # Kept as separate patterns: joining them with ".*" backtracks cubically, so one
    # long untrusted message could stall the whole process.
    _interface_name = re.compile(
        r"\b(?:interface\s+)?(?P<interface_name>[A-Za-z][A-Za-z0-9/_\[\].-]+)(?:\b|\Z)",
        re.IGNORECASE,
    )
    _link_word = re.compile(r"\b(?:state|link)\b", re.IGNORECASE)
    _link_state = re.compile(r"\b(?:up|down)\b", re.IGNORECASE)

    def parse(self, record: RawSyslogRecord) -> ParseOutcome:
        text = record.raw_message

        for pattern, builder in (
            (self._route_flap, self._build_route_flap),
            (self._route_change, self._build_route_change),
            (self._firewall_deny, self._build_firewall_deny),
            (self._packet_drop, self._build_packet_drop),
            (self._nat_exhaustion, self._build_nat_exhaustion),
            (self._dhcp_issue, self._build_dhcp_issue),
            (self._dns_issue, self._build_dns_issue),
            (self._pppoe, self._build_pppoe),
            (self._link_word, self._build_interface),
            (self._high_cpu, self._build_high_cpu),
            (self._high_memory, self._build_high_memory),
            (self._config_change, self._build_config_change),
            (self._device_boot, self._build_device_boot),
            (self._device_down, self._build_device_down),
        ):
            match = pattern.search(text)
            event = builder(record, match) if match else None
            if event is not None:
                return ParseOutcome(status=ParseStatus.PARSED, event=event)

        if "keepalive" in text.lower():
            return self.build_unknown_event(
                record,
                vendor=record.vendor_guess,
                reason_code=f"noise:{slugify_reason(text) or 'keepalive'}",
                severity=Severity.DEBUG,
            )

        return self.build_unknown_event(record, vendor=record.vendor_guess)

    def _build_route_flap(self, record: RawSyslogRecord, match: re.Match[str]):
        return self.make_event(
            record,
            vendor=record.vendor_guess,
            event_type=EventType.ROUTE_FLAP,
            route_prefix=match.group("route_prefix"),
            reason_code="generic_route_flap",
            severity=Severity.ERROR,
        )

    def _build_route_change(self, record: RawSyslogRecord, match: re.Match[str]):
        return self.make_event(
            record,
            vendor=record.vendor_guess,
            event_type=EventType.ROUTE_CHANGE,
            route_prefix=match.group("route_prefix"),
            reason_code="generic_route_change",
            severity=Severity.INFO,
        )

    def _build_firewall_deny(self, record: RawSyslogRecord, match: re.Match[str]):
        return self.make_event(
            record,
            vendor=record.vendor_guess,
            event_type=EventType.FIREWALL_DENY,
            reason_code="generic_firewall_deny",
            severity=Severity.WARNING,
        )

    def _build_packet_drop(self, record: RawSyslogRecord, match: re.Match[str]):
        return self.make_event(
            record,
            vendor=record.vendor_guess,
            event_type=EventType.PACKET_DROP,
            reason_code="generic_packet_drop",
            severity=Severity.WARNING,
        )

    def _build_nat_exhaustion(self, record: RawSyslogRecord, match: re.Match[str]):
        return self.make_event(
            record,
            vendor=record.vendor_guess,
            event_type=EventType.NAT_EXHAUSTION,
            reason_code="generic_nat_exhaustion",
            severity=Severity.ERROR,
        )

    def _build_dhcp_issue(self, record: RawSyslogRecord, match: re.Match[str]):
        return self.make_event(
            record,
            vendor=record.vendor_guess,
            event_type=EventType.DHCP_ISSUE,
            reason_code="generic_dhcp_issue",
            severity=Severity.ERROR,
        )

    def _build_dns_issue(self, record: RawSyslogRecord, match: re.Match[str]):
        return self.make_event(
            record,
            vendor=record.vendor_guess,
            event_type=EventType.DNS_ISSUE,
            reason_code="generic_dns_issue",
            severity=Severity.ERROR,
        )

    def _build_pppoe(self, record: RawSyslogRecord, match: re.Match[str]):
        state = match.group("state").lower()
        event_type = EventType.PPPOE_UP if state in {"up", "established", "connected"} else EventType.PPPOE_DOWN
        severity = Severity.INFO if event_type == EventType.PPPOE_UP else Severity.WARNING
        return self.make_event(
            record,
            vendor=record.vendor_guess,
            event_type=event_type,
            interface_alias="wan",
            reason_code=f"generic_pppoe_{state}",
            severity=severity,
        )

    @classmethod
    def _find_interface_state(cls, text: str) -> tuple[str, str] | None:
        """Find `<name> ... state|link ... up|down` on one line in linear time."""
        for line in text.split("\n"):
            states = list(cls._link_state.finditer(line))
            if not states:
                continue
            link_words = list(cls._link_word.finditer(line, 0, states[-1].start()))
            if not link_words:
                continue
            name = cls._interface_name.search(line[: link_words[-1].start()])
            if name:
                return name.group("interface_name"), states[-1].group().lower()
        return None

    def _build_interface(
        self, record: RawSyslogRecord, match: re.Match[str]
    ) -> NormalizedEvent | None:
        found = self._find_interface_state(record.raw_message)
        if found is None:
            return None
        interface_name, state = found
        if is_wan_interface(interface_name):
            event_type = EventType.WAN_UP if state == "up" else EventType.WAN_DOWN
            interface_alias = "wan"
        else:
            event_type = EventType.INTERFACE_UP if state == "up" else EventType.INTERFACE_DOWN
            interface_alias = None
        severity = Severity.INFO if state == "up" else Severity.WARNING
        return self.make_event(
            record,
            vendor=record.vendor_guess,
            event_type=event_type,
            interface_name=interface_name,
            interface_alias=interface_alias,
            reason_code=f"generic_link_{state}",
            severity=severity,
        )

    def _build_high_cpu(self, record: RawSyslogRecord, match: re.Match[str]):
        return self.make_event(
            record,
            vendor=record.vendor_guess,
            event_type=EventType.HIGH_CPU,
            reason_code=f"cpu_usage:{match.group('value')}",
            severity=Severity.ERROR,
        )

    def _build_high_memory(self, record: RawSyslogRecord, match: re.Match[str]):
        return self.make_event(
            record,
            vendor=record.vendor_guess,
            event_type=EventType.HIGH_MEMORY,
            reason_code=f"memory_usage:{match.group('value')}",
            severity=Severity.ERROR,
        )

    def _build_config_change(self, record: RawSyslogRecord, match: re.Match[str]):
        return self.make_event(
            record,
            vendor=record.vendor_guess,
            event_type=EventType.CONFIG_CHANGE,
            reason_code="generic_config_change",
            severity=Severity.NOTICE,
        )

    def _build_device_boot(self, record: RawSyslogRecord, match: re.Match[str]):
        return self.make_event(
            record,
            vendor=record.vendor_guess,
            event_type=EventType.DEVICE_BOOT,
            reason_code="generic_device_boot",
            severity=Severity.INFO,
        )

    def _build_device_down(self, record: RawSyslogRecord, match: re.Match[str]):
        return self.make_event(
            record,
            vendor=record.vendor_guess,
            event_type=EventType.DEVICE_DOWN,
            reason_code="generic_device_down",
            severity=Severity.ERROR,
        )
