from __future__ import annotations

import re

from ..models import EventType, ParseOutcome, ParseStatus, RawSyslogRecord, Severity, Vendor
from .base import BaseParser, slugify_reason


class YamahaParser(BaseParser):
    vendor_name = Vendor.YAMAHA.value
    parser_version = "yamaha-regex-1.0"

    # The lookbehind before each hostname stops the search from retrying at every
    # character of a long token, which is quadratic on untrusted messages.
    _interface = re.compile(
        r"(?:(?:<\d+>)?[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\s+)?(?<![A-Za-z0-9._-])(?P<hostname>[A-Za-z0-9._-]+)\s+"
        r"(?:rtx\d+\s+)?(?P<interface_name>(?:LAN|WAN)\d+)\s+link\s+(?P<state>up|down)",
        re.IGNORECASE,
    )
    _pppoe = re.compile(
        r"(?:(?:<\d+>)?[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\s+)?(?<![A-Za-z0-9._-])(?P<hostname>[A-Za-z0-9._-]+)\s+"
        r"(?:rtx\d+\s+)?(?P<interface_name>PP\[\d+\])\s+PPPoE connection\s+"
        r"(?P<state>established|connected|down|disconnected)(?::\s+(?P<reason>.+))?",
        re.IGNORECASE,
    )
    _dhcp_issue = re.compile(
        r"(?:(?:<\d+>)?[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\s+)?(?<![A-Za-z0-9._-])(?P<hostname>[A-Za-z0-9._-]+)\s+"
        r"(?:rtx\d+\s+)?DHCP .*?failed on (?P<interface_name>[A-Za-z0-9._\[\]-]+)(?::\s+(?P<reason>.+))?",
        re.IGNORECASE,
    )
    _dns_issue = re.compile(
        r"(?:(?:<\d+>)?[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\s+)?(?<![A-Za-z0-9._-])(?P<hostname>[A-Za-z0-9._-]+)\s+"
        r"(?:rtx\d+\s+)?DNS forwarder timeout to (?P<dst_ip>(?:\d{1,3}\.){3}\d{1,3})(?: on (?P<interface_name>[A-Za-z0-9._\[\]-]+))?(?: for (?P<reason>.+))?",
        re.IGNORECASE,
    )
    _route_flap = re.compile(
        r"(?:(?:<\d+>)?[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\s+)?(?<![A-Za-z0-9._-])(?P<hostname>[A-Za-z0-9._-]+)\s+"
        r"(?:rtx\d+\s+)?route flap (?P<route_prefix>(?:\d{1,3}\.){3}\d{1,3}/\d{1,2}) gateway (?P<next_hop>(?:\d{1,3}\.){3}\d{1,3})",
        re.IGNORECASE,
    )
    _route_change = re.compile(
        r"(?:(?:<\d+>)?[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\s+)?(?<![A-Za-z0-9._-])(?P<hostname>[A-Za-z0-9._-]+)\s+"
        r"(?:rtx\d+\s+)?route (?:add|change|delete) (?P<route_prefix>(?:\d{1,3}\.){3}\d{1,3}/\d{1,2}) gateway (?P<next_hop>(?:\d{1,3}\.){3}\d{1,3})",
        re.IGNORECASE,
    )
    _nat_exhaustion = re.compile(
        r"(?:(?:<\d+>)?[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\s+)?(?<![A-Za-z0-9._-])(?P<hostname>[A-Za-z0-9._-]+)\s+"
        r"(?:rtx\d+\s+)?NAT descriptor (?P<descriptor>\d+) masquerade table exhausted",
        re.IGNORECASE,
    )
    _firewall_deny = re.compile(
        r"(?:(?:<\d+>)?[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\s+)?(?<![A-Za-z0-9._-])(?P<hostname>[A-Za-z0-9._-]+)\s+"
        r"(?:rtx\d+\s+)?firewall deny (?P<protocol>\w+)\s+"
        r"(?P<src_ip>(?:\d{1,3}\.){3}\d{1,3}):\d+\s+->\s+"
        r"(?P<dst_ip>(?:\d{1,3}\.){3}\d{1,3}):\d+(?: on (?P<interface_name>[A-Za-z0-9._\[\]-]+))?",
        re.IGNORECASE,
    )
    _packet_drop = re.compile(
        r"(?:(?:<\d+>)?[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\s+)?(?<![A-Za-z0-9._-])(?P<hostname>[A-Za-z0-9._-]+)\s+"
        r"(?:rtx\d+\s+)?packet drop (?P<protocol>\w+)\s+"
        r"(?P<src_ip>(?:\d{1,3}\.){3}\d{1,3}):\d+\s+->\s+"
        r"(?P<dst_ip>(?:\d{1,3}\.){3}\d{1,3}):\d+(?: on (?P<interface_name>[A-Za-z0-9._\[\]-]+))?",
        re.IGNORECASE,
    )
    _high_cpu = re.compile(
        r"(?:(?:<\d+>)?[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\s+)?(?<![A-Za-z0-9._-])(?P<hostname>[A-Za-z0-9._-]+)\s+"
        r"(?:rtx\d+\s+)?CPU usage (?P<value>\d{1,3})%",
        re.IGNORECASE,
    )
    _high_memory = re.compile(
        r"(?:(?:<\d+>)?[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\s+)?(?<![A-Za-z0-9._-])(?P<hostname>[A-Za-z0-9._-]+)\s+"
        r"(?:rtx\d+\s+)?Memory usage (?P<value>\d{1,3})%",
        re.IGNORECASE,
    )
    _device_boot = re.compile(
        r"(?:(?:<\d+>)?[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\s+)?(?<![A-Za-z0-9._-])(?P<hostname>[A-Za-z0-9._-]+)\s+"
        r"(?:rtx\d+\s+)?system boot completed",
        re.IGNORECASE,
    )
    _device_down = re.compile(
        r"(?:(?:<\d+>)?[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\s+)?(?<![A-Za-z0-9._-])(?P<hostname>[A-Za-z0-9._-]+)\s+"
        r"(?:rtx\d+\s+)?device down(?::\s+(?P<reason>.+))?",
        re.IGNORECASE,
    )
    _config_change = re.compile(
        r"(?:(?:<\d+>)?[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\s+)?(?<![A-Za-z0-9._-])(?P<hostname>[A-Za-z0-9._-]+)\s+"
        r"(?:rtx\d+\s+)?configuration changed(?: by (?P<reason>.+))?",
        re.IGNORECASE,
    )

    def parse(self, record: RawSyslogRecord) -> ParseOutcome:
        text = record.raw_message
        for pattern, builder in (
            (self._interface, self._build_interface),
            (self._pppoe, self._build_pppoe),
            (self._dhcp_issue, self._build_dhcp_issue),
            (self._dns_issue, self._build_dns_issue),
            (self._route_flap, self._build_route_flap),
            (self._route_change, self._build_route_change),
            (self._nat_exhaustion, self._build_nat_exhaustion),
            (self._firewall_deny, self._build_firewall_deny),
            (self._packet_drop, self._build_packet_drop),
            (self._high_cpu, self._build_high_cpu),
            (self._high_memory, self._build_high_memory),
            (self._device_boot, self._build_device_boot),
            (self._device_down, self._build_device_down),
            (self._config_change, self._build_config_change),
        ):
            match = pattern.search(text)
            if match:
                return ParseOutcome(status=ParseStatus.PARSED, event=builder(record, match))
        return self.build_unknown_event(record, vendor=self.vendor_name)

    def _build_interface(self, record: RawSyslogRecord, match: re.Match[str]):
        state = match.group("state").lower()
        interface_name = match.group("interface_name")
        event_type = EventType.WAN_UP if interface_name.upper().startswith("WAN") and state == "up" else None
        if event_type is None:
            event_type = EventType.WAN_DOWN if interface_name.upper().startswith("WAN") else None
        if event_type is None:
            event_type = EventType.INTERFACE_UP if state == "up" else EventType.INTERFACE_DOWN
        return self.make_event(
            record,
            event_type=event_type,
            hostname=match.group("hostname"),
            interface_name=interface_name,
            interface_alias="wan" if interface_name.upper().startswith("WAN") else None,
            reason_code=f"link_{state}",
            severity=Severity.INFO if state == "up" else Severity.WARNING,
        )

    def _build_pppoe(self, record: RawSyslogRecord, match: re.Match[str]):
        state = match.group("state").lower()
        event_type = EventType.PPPOE_UP if state in {"established", "connected"} else EventType.PPPOE_DOWN
        return self.make_event(
            record,
            event_type=event_type,
            hostname=match.group("hostname"),
            interface_name=match.group("interface_name"),
            interface_alias="wan",
            reason_code=slugify_reason(match.group("reason")) or f"pppoe_{state}",
            severity=Severity.INFO if event_type == EventType.PPPOE_UP else Severity.WARNING,
        )

    def _build_dhcp_issue(self, record: RawSyslogRecord, match: re.Match[str]):
        return self.make_event(
            record,
            event_type=EventType.DHCP_ISSUE,
            hostname=match.group("hostname"),
            interface_name=match.group("interface_name"),
            reason_code=slugify_reason(match.group("reason")) or "dhcp_failed",
            severity=Severity.ERROR,
        )

    def _build_dns_issue(self, record: RawSyslogRecord, match: re.Match[str]):
        return self.make_event(
            record,
            event_type=EventType.DNS_ISSUE,
            hostname=match.group("hostname"),
            interface_name=match.group("interface_name"),
            dst_ip=match.group("dst_ip"),
            reason_code=slugify_reason(match.group("reason")) or "dns_timeout",
            severity=Severity.ERROR,
        )

    def _build_route_flap(self, record: RawSyslogRecord, match: re.Match[str]):
        return self.make_event(
            record,
            event_type=EventType.ROUTE_FLAP,
            hostname=match.group("hostname"),
            route_prefix=match.group("route_prefix"),
            next_hop=match.group("next_hop"),
            reason_code="route_flap",
            severity=Severity.ERROR,
        )

    def _build_route_change(self, record: RawSyslogRecord, match: re.Match[str]):
        return self.make_event(
            record,
            event_type=EventType.ROUTE_CHANGE,
            hostname=match.group("hostname"),
            route_prefix=match.group("route_prefix"),
            next_hop=match.group("next_hop"),
            reason_code="route_change",
            severity=Severity.INFO,
        )

    def _build_nat_exhaustion(self, record: RawSyslogRecord, match: re.Match[str]):
        return self.make_event(
            record,
            event_type=EventType.NAT_EXHAUSTION,
            hostname=match.group("hostname"),
            reason_code=f"nat_descriptor:{match.group('descriptor')}",
            severity=Severity.ERROR,
        )

    def _build_firewall_deny(self, record: RawSyslogRecord, match: re.Match[str]):
        return self.make_event(
            record,
            event_type=EventType.FIREWALL_DENY,
            hostname=match.group("hostname"),
            interface_name=match.group("interface_name"),
            src_ip=match.group("src_ip"),
            dst_ip=match.group("dst_ip"),
            protocol=match.group("protocol"),
            reason_code="firewall_deny",
            severity=Severity.WARNING,
        )

    def _build_packet_drop(self, record: RawSyslogRecord, match: re.Match[str]):
        return self.make_event(
            record,
            event_type=EventType.PACKET_DROP,
            hostname=match.group("hostname"),
            interface_name=match.group("interface_name"),
            src_ip=match.group("src_ip"),
            dst_ip=match.group("dst_ip"),
            protocol=match.group("protocol"),
            reason_code="packet_drop",
            severity=Severity.WARNING,
        )

    def _build_high_cpu(self, record: RawSyslogRecord, match: re.Match[str]):
        return self.make_event(
            record,
            event_type=EventType.HIGH_CPU,
            hostname=match.group("hostname"),
            reason_code=f"cpu_usage:{match.group('value')}",
            severity=Severity.ERROR,
        )

    def _build_high_memory(self, record: RawSyslogRecord, match: re.Match[str]):
        return self.make_event(
            record,
            event_type=EventType.HIGH_MEMORY,
            hostname=match.group("hostname"),
            reason_code=f"memory_usage:{match.group('value')}",
            severity=Severity.ERROR,
        )

    def _build_device_boot(self, record: RawSyslogRecord, match: re.Match[str]):
        return self.make_event(
            record,
            event_type=EventType.DEVICE_BOOT,
            hostname=match.group("hostname"),
            reason_code="device_boot",
            severity=Severity.INFO,
        )

    def _build_device_down(self, record: RawSyslogRecord, match: re.Match[str]):
        return self.make_event(
            record,
            event_type=EventType.DEVICE_DOWN,
            hostname=match.group("hostname"),
            reason_code=slugify_reason(match.group("reason")) or "device_down",
            severity=Severity.ERROR,
        )

    def _build_config_change(self, record: RawSyslogRecord, match: re.Match[str]):
        return self.make_event(
            record,
            event_type=EventType.CONFIG_CHANGE,
            hostname=match.group("hostname"),
            reason_code=slugify_reason(match.group("reason")) or "config_change",
            severity=Severity.NOTICE,
        )
