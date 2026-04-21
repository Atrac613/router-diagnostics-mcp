from __future__ import annotations

import re

from ..models import EventType, ParseOutcome, ParseStatus, RawSyslogRecord, Severity, Vendor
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
    _interface = re.compile(
        r"\b(?:interface\s+)?(?P<interface_name>[A-Za-z][A-Za-z0-9/_\[\].-]+)\b.*\b(?:state|link)\b.*\b(?P<state>up|down)\b",
        re.IGNORECASE,
    )

    def parse(self, record: RawSyslogRecord) -> ParseOutcome:
        text = record.raw_message
        vendor = record.vendor_guess or self.vendor_name

        match = self._route_flap.search(text)
        if match:
            return ParseOutcome(
                status=ParseStatus.PARSED,
                event=self.make_event(
                    record,
                    vendor=vendor,
                    event_type=EventType.ROUTE_FLAP,
                    route_prefix=match.group("route_prefix"),
                    reason_code="generic_route_flap",
                    severity=Severity.ERROR,
                ),
            )

        match = self._route_change.search(text)
        if match:
            return ParseOutcome(
                status=ParseStatus.PARSED,
                event=self.make_event(
                    record,
                    vendor=vendor,
                    event_type=EventType.ROUTE_CHANGE,
                    route_prefix=match.group("route_prefix"),
                    reason_code="generic_route_change",
                    severity=Severity.INFO,
                ),
            )

        if self._firewall_deny.search(text):
            return ParseOutcome(
                status=ParseStatus.PARSED,
                event=self.make_event(
                    record,
                    vendor=vendor,
                    event_type=EventType.FIREWALL_DENY,
                    reason_code="generic_firewall_deny",
                    severity=Severity.WARNING,
                ),
            )

        if self._packet_drop.search(text):
            return ParseOutcome(
                status=ParseStatus.PARSED,
                event=self.make_event(
                    record,
                    vendor=vendor,
                    event_type=EventType.PACKET_DROP,
                    reason_code="generic_packet_drop",
                    severity=Severity.WARNING,
                ),
            )

        if self._nat_exhaustion.search(text):
            return ParseOutcome(
                status=ParseStatus.PARSED,
                event=self.make_event(
                    record,
                    vendor=vendor,
                    event_type=EventType.NAT_EXHAUSTION,
                    reason_code="generic_nat_exhaustion",
                    severity=Severity.ERROR,
                ),
            )

        if self._dhcp_issue.search(text):
            return ParseOutcome(
                status=ParseStatus.PARSED,
                event=self.make_event(
                    record,
                    vendor=vendor,
                    event_type=EventType.DHCP_ISSUE,
                    reason_code="generic_dhcp_issue",
                    severity=Severity.ERROR,
                ),
            )

        if self._dns_issue.search(text):
            return ParseOutcome(
                status=ParseStatus.PARSED,
                event=self.make_event(
                    record,
                    vendor=vendor,
                    event_type=EventType.DNS_ISSUE,
                    reason_code="generic_dns_issue",
                    severity=Severity.ERROR,
                ),
            )

        match = self._pppoe.search(text)
        if match:
            state = match.group("state").lower()
            event_type = EventType.PPPOE_UP if state in {"up", "established", "connected"} else EventType.PPPOE_DOWN
            severity = Severity.INFO if event_type == EventType.PPPOE_UP else Severity.WARNING
            return ParseOutcome(
                status=ParseStatus.PARSED,
                event=self.make_event(
                    record,
                    vendor=vendor,
                    event_type=event_type,
                    interface_alias="wan",
                    reason_code=f"generic_pppoe_{state}",
                    severity=severity,
                ),
            )

        match = self._interface.search(text)
        if match:
            interface_name = match.group("interface_name")
            state = match.group("state").lower()
            if is_wan_interface(interface_name):
                event_type = EventType.WAN_UP if state == "up" else EventType.WAN_DOWN
                interface_alias = "wan"
            else:
                event_type = EventType.INTERFACE_UP if state == "up" else EventType.INTERFACE_DOWN
                interface_alias = None
            severity = Severity.INFO if state == "up" else Severity.WARNING
            return ParseOutcome(
                status=ParseStatus.PARSED,
                event=self.make_event(
                    record,
                    vendor=vendor,
                    event_type=event_type,
                    interface_name=interface_name,
                    interface_alias=interface_alias,
                    reason_code=f"generic_link_{state}",
                    severity=severity,
                ),
            )

        match = self._high_cpu.search(text)
        if match:
            return ParseOutcome(
                status=ParseStatus.PARSED,
                event=self.make_event(
                    record,
                    vendor=vendor,
                    event_type=EventType.HIGH_CPU,
                    reason_code=f"cpu_usage:{match.group('value')}",
                    severity=Severity.ERROR,
                ),
            )

        match = self._high_memory.search(text)
        if match:
            return ParseOutcome(
                status=ParseStatus.PARSED,
                event=self.make_event(
                    record,
                    vendor=vendor,
                    event_type=EventType.HIGH_MEMORY,
                    reason_code=f"memory_usage:{match.group('value')}",
                    severity=Severity.ERROR,
                ),
            )

        if self._config_change.search(text):
            return ParseOutcome(
                status=ParseStatus.PARSED,
                event=self.make_event(
                    record,
                    vendor=vendor,
                    event_type=EventType.CONFIG_CHANGE,
                    reason_code="generic_config_change",
                    severity=Severity.NOTICE,
                ),
            )

        if self._device_boot.search(text):
            return ParseOutcome(
                status=ParseStatus.PARSED,
                event=self.make_event(
                    record,
                    vendor=vendor,
                    event_type=EventType.DEVICE_BOOT,
                    reason_code="generic_device_boot",
                    severity=Severity.INFO,
                ),
            )

        if self._device_down.search(text):
            return ParseOutcome(
                status=ParseStatus.PARSED,
                event=self.make_event(
                    record,
                    vendor=vendor,
                    event_type=EventType.DEVICE_DOWN,
                    reason_code="generic_device_down",
                    severity=Severity.ERROR,
                ),
            )

        if "keepalive" in text.lower():
            return self.build_unknown_event(
                record,
                vendor=vendor,
                reason_code=f"noise:{slugify_reason(text) or 'keepalive'}",
                severity=Severity.DEBUG,
            )

        return self.build_unknown_event(record, vendor=vendor)
