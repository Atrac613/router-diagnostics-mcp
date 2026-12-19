from __future__ import annotations

import re

from ..models import EventType, ParseOutcome, ParseStatus, RawSyslogRecord, Severity, Vendor
from .base import BaseParser, is_wan_interface, slugify_reason


class CiscoParser(BaseParser):
    vendor_name = Vendor.CISCO.value
    parser_version = "cisco-regex-1.5"

    _interface = re.compile(
        r"%(?:LINK|LINEPROTO)-\d-UPDOWN:\s+(?:(?P<hostname>[A-Za-z0-9._-]+)\s+)?Interface\s+"
        r"(?P<interface_name>[A-Za-z0-9./_-]+),\s+changed\s+state\s+to\s+(?P<state>up|down)",
        re.IGNORECASE,
    )
    _line_protocol = re.compile(
        r"%LINEPROTO-\d-UPDOWN:\s+Line protocol on Interface\s+"
        r"(?P<interface_name>[A-Za-z0-9./_-]+),\s+changed\s+state\s+to\s+(?P<state>up|down)",
        re.IGNORECASE,
    )
    _pppoe = re.compile(
        r"%(?:PPPOE|DIALER)-\d-[A-Z_]+:\s+(?:(?P<hostname>[A-Za-z0-9._-]+)\s+)?PPPoE Session on Interface\s+"
        r"(?P<interface_name>[A-Za-z0-9./_-]+)\s+(?P<state>up|down)(?::\s+(?P<reason>.+))?",
        re.IGNORECASE,
    )
    _dhcp_issue = re.compile(
        r"%DHCP(?:D)?-\d-[A-Z_]+:\s+(?:(?P<hostname>[A-Za-z0-9._-]+)\s+)?DHCP issue on Interface\s+"
        r"(?P<interface_name>[A-Za-z0-9./_-]+):\s+(?P<reason>.+)",
        re.IGNORECASE,
    )
    _dns_issue = re.compile(
        r"%DNS-\d-[A-Z_]+:\s+(?:(?P<hostname>[A-Za-z0-9._-]+)\s+)?DNS timeout to server\s+"
        r"(?P<dst_ip>(?:\d{1,3}\.){3}\d{1,3})(?:\s+on Interface\s+(?P<interface_name>[A-Za-z0-9./_-]+))?"
        r":\s+(?P<reason>.+)",
        re.IGNORECASE,
    )
    _route_flap = re.compile(
        r"%ROUTING-\d-ROUTE_FLAP:\s+(?:(?P<hostname>[A-Za-z0-9._-]+)\s+)?Route\s+"
        r"(?P<route_prefix>(?:\d{1,3}\.){3}\d{1,3}/\d{1,2})\s+via\s+"
        r"(?P<next_hop>(?:\d{1,3}\.){3}\d{1,3}).*?(?:flap|flapping)",
        re.IGNORECASE,
    )
    _route_change = re.compile(
        r"%ROUTING-\d-ROUTE_UPDATE:\s+(?:(?P<hostname>[A-Za-z0-9._-]+)\s+)?Route\s+"
        r"(?P<route_prefix>(?:\d{1,3}\.){3}\d{1,3}/\d{1,2})\s+via\s+"
        r"(?P<next_hop>(?:\d{1,3}\.){3}\d{1,3}).*(?:installed|changed|removed)",
        re.IGNORECASE,
    )
    _dual_nbrchange = re.compile(
        r"%DUAL-\d-NBRCHANGE:\s+(?P<protocol>[A-Za-z0-9-]+)\s+(?P<instance>\d+):\s+Neighbor\s+"
        r"(?P<neighbor>(?:\d{1,3}\.){3}\d{1,3})\s+\((?P<interface_name>[^)]+)\)\s+is\s+"
        r"(?P<state>up|down):\s+(?P<reason>.+)",
        re.IGNORECASE,
    )
    _nat_exhaustion = re.compile(
        r"%NAT-\d-[A-Z_]+:\s+(?:(?P<hostname>[A-Za-z0-9._-]+)\s+)?NAT\s+(?P<reason>.+(?:exhaust(?:ed|ion)|full).*)",
        re.IGNORECASE,
    )
    _firewall_deny = re.compile(
        r"%SEC-\d-IPACCESSLOGP:\s+(?:(?P<hostname>[A-Za-z0-9._-]+)\s+)?list\s+(?P<acl>[A-Za-z0-9._-]+)\s+"
        r"denied\s+(?P<protocol>\w+)\s+(?P<src_ip>(?:\d{1,3}\.){3}\d{1,3})\(\d+\)\s+->\s+"
        r"(?P<dst_ip>(?:\d{1,3}\.){3}\d{1,3})\(\d+\)(?:\s+on Interface\s+(?P<interface_name>[A-Za-z0-9./_-]+))?",
        re.IGNORECASE,
    )
    _packet_drop = re.compile(
        r"%DROP-\d-[A-Z_]+:\s+(?:(?P<hostname>[A-Za-z0-9._-]+)\s+)?Dropped\s+(?P<protocol>\w+)\s+packet\s+from\s+"
        r"(?P<src_ip>(?:\d{1,3}\.){3}\d{1,3})\s+to\s+(?P<dst_ip>(?:\d{1,3}\.){3}\d{1,3})\s+on\s+"
        r"(?P<interface_name>[A-Za-z0-9./_-]+)",
        re.IGNORECASE,
    )
    _fw_drop_pkt = re.compile(
        r"%FW-\d-DROP_PKT:\s+Dropping\s+(?P<protocol>\w+)\s+session\s+"
        r"(?P<src_ip>(?:\d{1,3}\.){3}\d{1,3}):(?P<src_port>\d+)\s+"
        r"(?P<dst_ip>(?:\d{1,3}\.){3}\d{1,3}):(?P<dst_port>\d+)\s+"
        r"due\s+to\s+(?P<reason>.+?)(?:\s+with\s+ip\s+ident\s+\d+.*)?$",
        re.IGNORECASE,
    )
    _looping_packet = re.compile(
        r"%IP-\d-LOOPPAK:\s+Looping packet detected and dropped(?:\s+-.*)?$",
        re.IGNORECASE,
    )
    _crypto_replay_error = re.compile(
        r"%CRYPTO-\d-PKT_REPLAY_ERR:\s+decrypt:\s+replay check failed connection id=\d+,\s+"
        r"sequence number=\d+",
        re.IGNORECASE,
    )
    _crypto_invalid_spi = re.compile(
        r"%CRYPTO-\d-RECVD_PKT_INV_SPI:\s+decaps:\s+rec'd IPSEC packet has invalid spi for\s+"
        r"destaddr=(?P<dst_ip>(?:\d{1,3}\.){3}\d{1,3}),\s+prot=(?P<protocol_num>\d+),\s+"
        r"spi=0x[0-9A-Fa-f]+\(\d+\),\s+srcaddr=(?P<src_ip>(?:\d{1,3}\.){3}\d{1,3}),\s+"
        r"input interface=(?P<interface_name>[A-Za-z0-9./_-]+)",
        re.IGNORECASE,
    )
    _crypto_mac_error = re.compile(
        r"%CRYPTO-\d-RECVD_PKT_MAC_ERR:\s+decrypt:\s+mac verify failed for connection id=\d+"
        r"(?:\s+local=(?P<local_ip>(?:\d{1,3}\.){3}\d{1,3})"
        r"\s+remote=(?P<remote_ip>(?:\d{1,3}\.){3}\d{1,3}))?"
        r"\s+spi=[0-9A-Fa-f]+\s+seqno=[0-9A-Fa-f]+",
        re.IGNORECASE,
    )
    _high_cpu = re.compile(
        r"%SYS-\d-CPUHOG:\s+(?:(?P<hostname>[A-Za-z0-9._-]+)\s+)?Task.*?(?P<value>\d{1,3})%\s+CPU",
        re.IGNORECASE,
    )
    _high_memory = re.compile(
        r"%SYS-\d-MEMORY_LOW:\s+(?:(?P<hostname>[A-Za-z0-9._-]+)\s+)?Memory usage crossed\s+(?P<value>\d{1,3})\s+percent",
        re.IGNORECASE,
    )
    _device_boot = re.compile(
        r"%SYS-\d-(?:RESTART|RELOAD):\s+(?P<reason>.+)",
        re.IGNORECASE,
    )
    _device_down = re.compile(
        r"%SYS-\d-DEVICE_DOWN:\s+(?P<reason>.+)",
        re.IGNORECASE,
    )
    _config_change = re.compile(
        r"%SYS-\d-CONFIG_I:\s+(?P<reason>.+)",
        re.IGNORECASE,
    )
    _logging_host_change = re.compile(
        r"%SYS-\d-LOGGINGHOST_STARTSTOP:\s+(?:(?P<hostname>[A-Za-z0-9._-]+)\s+)?"
        r"Logging to host\s+(?P<dst_ip>(?:\d{1,3}\.){3}\d{1,3})(?:\s+port\s+(?P<port>\d+))?"
        r"(?:\s+(?P<detail>.+))?",
        re.IGNORECASE,
    )
    _privcfg_encrypt_success = re.compile(
        r"%SYS-\d-PRIVCFG_ENCRYPT_SUCCESS:\s+(?P<reason>.+)",
        re.IGNORECASE,
    )

    def parse(self, record: RawSyslogRecord) -> ParseOutcome:
        text = record.raw_message
        for pattern, builder in (
            (self._interface, self._build_interface),
            (self._line_protocol, self._build_interface),
            (self._pppoe, self._build_pppoe),
            (self._dhcp_issue, self._build_dhcp_issue),
            (self._dns_issue, self._build_dns_issue),
            (self._route_flap, self._build_route_flap),
            (self._route_change, self._build_route_change),
            (self._dual_nbrchange, self._build_dual_nbrchange),
            (self._nat_exhaustion, self._build_nat_exhaustion),
            (self._firewall_deny, self._build_firewall_deny),
            (self._packet_drop, self._build_packet_drop),
            (self._fw_drop_pkt, self._build_fw_drop_pkt),
            (self._looping_packet, self._build_looping_packet),
            (self._crypto_replay_error, self._build_crypto_replay_error),
            (self._crypto_invalid_spi, self._build_crypto_invalid_spi),
            (self._crypto_mac_error, self._build_crypto_mac_error),
            (self._high_cpu, self._build_high_cpu),
            (self._high_memory, self._build_high_memory),
            (self._device_boot, self._build_device_boot),
            (self._device_down, self._build_device_down),
            (self._config_change, self._build_config_change),
            (self._logging_host_change, self._build_logging_host_change),
            (self._privcfg_encrypt_success, self._build_privcfg_encrypt_success),
        ):
            match = pattern.search(text)
            if match:
                built = builder(record, match)
                if isinstance(built, ParseOutcome):
                    return built
                return ParseOutcome(status=ParseStatus.PARSED, event=built)
        return self.build_unknown_event(record, vendor=self.vendor_name)

    def _build_interface(self, record: RawSyslogRecord, match: re.Match[str]):
        interface_name = match.group("interface_name")
        state = match.group("state").lower()
        event_type = EventType.WAN_UP if is_wan_interface(interface_name) and state == "up" else None
        if event_type is None:
            event_type = EventType.WAN_DOWN if is_wan_interface(interface_name) else None
        if event_type is None:
            event_type = EventType.INTERFACE_UP if state == "up" else EventType.INTERFACE_DOWN
        severity = Severity.INFO if state == "up" else Severity.WARNING
        return self.make_event(
            record,
            event_type=event_type,
            hostname=self._hostname(match, record),
            interface_name=interface_name,
            interface_alias="wan" if is_wan_interface(interface_name) else None,
            reason_code=f"link_{state}",
            severity=severity,
        )

    def _build_pppoe(self, record: RawSyslogRecord, match: re.Match[str]):
        state = match.group("state").lower()
        event_type = EventType.PPPOE_UP if state == "up" else EventType.PPPOE_DOWN
        severity = Severity.INFO if event_type == EventType.PPPOE_UP else Severity.WARNING
        reason = slugify_reason(match.group("reason")) or f"pppoe_{state}"
        return self.make_event(
            record,
            event_type=event_type,
            hostname=self._hostname(match, record),
            interface_name=match.group("interface_name"),
            interface_alias="wan",
            reason_code=reason,
            severity=severity,
        )

    def _build_dhcp_issue(self, record: RawSyslogRecord, match: re.Match[str]):
        return self.make_event(
            record,
            event_type=EventType.DHCP_ISSUE,
            hostname=self._hostname(match, record),
            interface_name=match.group("interface_name"),
            reason_code=slugify_reason(match.group("reason")),
            severity=Severity.ERROR,
        )

    def _build_dns_issue(self, record: RawSyslogRecord, match: re.Match[str]):
        return self.make_event(
            record,
            event_type=EventType.DNS_ISSUE,
            hostname=self._hostname(match, record),
            interface_name=match.group("interface_name"),
            dst_ip=match.group("dst_ip"),
            reason_code=slugify_reason(match.group("reason")),
            severity=Severity.ERROR,
        )

    def _build_route_flap(self, record: RawSyslogRecord, match: re.Match[str]):
        return self.make_event(
            record,
            event_type=EventType.ROUTE_FLAP,
            hostname=self._hostname(match, record),
            route_prefix=match.group("route_prefix"),
            next_hop=match.group("next_hop"),
            reason_code="route_flap",
            severity=Severity.ERROR,
        )

    def _build_route_change(self, record: RawSyslogRecord, match: re.Match[str]):
        return self.make_event(
            record,
            event_type=EventType.ROUTE_CHANGE,
            hostname=self._hostname(match, record),
            route_prefix=match.group("route_prefix"),
            next_hop=match.group("next_hop"),
            reason_code="route_change",
            severity=Severity.INFO,
        )

    def _build_dual_nbrchange(self, record: RawSyslogRecord, match: re.Match[str]):
        state = match.group("state").lower()
        event_type = EventType.ROUTE_CHANGE if state == "up" else EventType.ROUTE_FLAP
        protocol = self._normalize_routing_protocol(match.group("protocol"))
        instance = match.group("instance")
        reason = slugify_reason(match.group("reason"))
        reason_prefix = "neighbor_up" if state == "up" else "neighbor_down"
        reason_code = (
            f"{protocol}{instance}_{reason_prefix}:{reason}"
            if reason
            else f"{protocol}{instance}_{reason_prefix}"
        )
        return self.make_event(
            record,
            event_type=event_type,
            hostname=self._hostname(match, record),
            interface_name=match.group("interface_name"),
            next_hop=match.group("neighbor"),
            protocol=protocol,
            reason_code=reason_code,
            severity=Severity.INFO if state == "up" else Severity.ERROR,
        )

    def _build_nat_exhaustion(self, record: RawSyslogRecord, match: re.Match[str]):
        return self.make_event(
            record,
            event_type=EventType.NAT_EXHAUSTION,
            hostname=self._hostname(match, record),
            reason_code=slugify_reason(match.group("reason")),
            severity=Severity.ERROR,
        )

    def _build_firewall_deny(self, record: RawSyslogRecord, match: re.Match[str]):
        return self.make_event(
            record,
            event_type=EventType.FIREWALL_DENY,
            hostname=self._hostname(match, record),
            interface_name=match.group("interface_name"),
            src_ip=match.group("src_ip"),
            dst_ip=match.group("dst_ip"),
            protocol=match.group("protocol"),
            reason_code=f"acl:{match.group('acl').lower()}",
            severity=Severity.WARNING,
        )

    def _build_packet_drop(self, record: RawSyslogRecord, match: re.Match[str]):
        return self.make_event(
            record,
            event_type=EventType.PACKET_DROP,
            hostname=self._hostname(match, record),
            interface_name=match.group("interface_name"),
            src_ip=match.group("src_ip"),
            dst_ip=match.group("dst_ip"),
            protocol=match.group("protocol"),
            reason_code="packet_drop",
            severity=Severity.WARNING,
        )

    def _build_fw_drop_pkt(self, record: RawSyslogRecord, match: re.Match[str]):
        reason = slugify_reason(match.group("reason"))
        return self.make_event(
            record,
            event_type=EventType.PACKET_DROP,
            hostname=self._hostname(match, record),
            src_ip=match.group("src_ip"),
            dst_ip=match.group("dst_ip"),
            protocol=match.group("protocol"),
            reason_code=f"fw_drop:{reason}" if reason else "fw_drop",
            severity=Severity.WARNING,
        )

    def _build_looping_packet(self, record: RawSyslogRecord, match: re.Match[str]):
        return self.make_event(
            record,
            event_type=EventType.PACKET_DROP,
            hostname=self._hostname(match, record),
            reason_code="ip_looping_packet",
            severity=Severity.ERROR,
        )

    def _build_crypto_replay_error(self, record: RawSyslogRecord, match: re.Match[str]):
        return self.make_event(
            record,
            event_type=EventType.PACKET_DROP,
            hostname=self._hostname(match, record),
            protocol="esp",
            reason_code="ipsec_replay_check_failed",
            severity=Severity.WARNING,
        )

    def _build_crypto_invalid_spi(self, record: RawSyslogRecord, match: re.Match[str]):
        return self.make_event(
            record,
            event_type=EventType.PACKET_DROP,
            hostname=self._hostname(match, record),
            interface_name=match.group("interface_name"),
            src_ip=match.group("src_ip"),
            dst_ip=match.group("dst_ip"),
            protocol=self._protocol_from_number(match.group("protocol_num")),
            reason_code="ipsec_invalid_spi",
            severity=Severity.WARNING,
        )

    def _build_crypto_mac_error(self, record: RawSyslogRecord, match: re.Match[str]):
        return self.make_event(
            record,
            event_type=EventType.PACKET_DROP,
            hostname=self._hostname(match, record),
            src_ip=match.group("remote_ip"),
            dst_ip=match.group("local_ip"),
            protocol="esp",
            reason_code="ipsec_mac_verify_failed",
            severity=Severity.WARNING,
        )

    def _build_high_cpu(self, record: RawSyslogRecord, match: re.Match[str]):
        return self.make_event(
            record,
            event_type=EventType.HIGH_CPU,
            hostname=self._hostname(match, record),
            reason_code=f"cpu_usage:{match.group('value')}",
            severity=Severity.ERROR,
        )

    def _build_high_memory(self, record: RawSyslogRecord, match: re.Match[str]):
        return self.make_event(
            record,
            event_type=EventType.HIGH_MEMORY,
            hostname=self._hostname(match, record),
            reason_code=f"memory_usage:{match.group('value')}",
            severity=Severity.ERROR,
        )

    def _build_device_boot(self, record: RawSyslogRecord, match: re.Match[str]):
        return self.make_event(
            record,
            event_type=EventType.DEVICE_BOOT,
            hostname=self._hostname(match, record),
            reason_code=slugify_reason(self._reason(match, record)) or "device_boot",
            severity=Severity.INFO,
        )

    def _build_device_down(self, record: RawSyslogRecord, match: re.Match[str]):
        return self.make_event(
            record,
            event_type=EventType.DEVICE_DOWN,
            hostname=self._hostname(match, record),
            reason_code=slugify_reason(self._reason(match, record)) or "device_down",
            severity=Severity.ERROR,
        )

    def _build_config_change(self, record: RawSyslogRecord, match: re.Match[str]):
        return self.make_event(
            record,
            event_type=EventType.CONFIG_CHANGE,
            hostname=self._hostname(match, record),
            reason_code=slugify_reason(self._reason(match, record)) or "config_change",
            severity=Severity.NOTICE,
        )

    def _build_logging_host_change(self, record: RawSyslogRecord, match: re.Match[str]):
        detail = (match.group("detail") or "").strip()
        detail_slug = slugify_reason(detail)
        lowered = detail.lower()

        if lowered.startswith("started"):
            reason_code = "logging_host_started"
        elif lowered.startswith("stopped"):
            reason_code = "logging_host_stopped"
        elif "request triggered" in lowered:
            reason_code = "logging_host_request_triggered"
        else:
            reason_code = "logging_host_change"

        if detail_slug and detail_slug not in reason_code:
            reason_code = f"{reason_code}:{detail_slug}"

        event = self.make_event(
            record,
            event_type=EventType.CONFIG_CHANGE,
            hostname=self._hostname(match, record),
            dst_ip=match.group("dst_ip"),
            reason_code=reason_code,
            severity=Severity.NOTICE,
        )
        event.src_ip = None
        return event

    def _build_privcfg_encrypt_success(self, record: RawSyslogRecord, match: re.Match[str]):
        reason = slugify_reason(self._reason(match, record))
        return self.make_event(
            record,
            event_type=EventType.CONFIG_CHANGE,
            hostname=self._hostname(match, record),
            reason_code=reason or "privcfg_encrypt_success",
            severity=Severity.NOTICE,
        )

    @staticmethod
    def _hostname(match: re.Match[str], record: RawSyslogRecord) -> str | None:
        extracted = CiscoParser.extract_hostname(record.raw_message)
        candidate = match.groupdict().get("hostname")
        if candidate and extracted and candidate.lower() != extracted.lower():
            return extracted
        return candidate or extracted

    @staticmethod
    def _reason(match: re.Match[str], record: RawSyslogRecord) -> str:
        reason = (match.groupdict().get("reason") or "").strip()
        hostname = CiscoParser.extract_hostname(record.raw_message)
        if hostname and reason.startswith(f"{hostname} "):
            return reason[len(hostname) + 1 :].strip()
        return reason

    @staticmethod
    def _protocol_from_number(value: str) -> str:
        mapping = {
            "50": "esp",
            "51": "ah",
            "47": "gre",
        }
        return mapping.get(value, value)

    @staticmethod
    def _normalize_routing_protocol(value: str) -> str:
        return value.strip().lower().replace("-ipv4", "")
