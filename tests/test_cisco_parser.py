from __future__ import annotations

import sys
import unittest
from datetime import UTC, datetime
from pathlib import Path
from zoneinfo import ZoneInfo

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from router_diagnostics_mcp.models import EventType, RawSyslogRecord, utc_now
from router_diagnostics_mcp.parsers.cisco import CiscoParser


class CiscoParserTests(unittest.TestCase):
    def setUp(self) -> None:
        self.parser = CiscoParser()
        self.fixture_lines = (
            ROOT / "tests" / "fixtures" / "cisco" / "sample.log"
        ).read_text(encoding="utf-8").splitlines()

    def test_marked_timestamp_does_not_turn_timezone_into_hostname(self) -> None:
        for marker in (".", "*"):
            for hostname in ("c891fj-b", None):
                with self.subTest(marker=marker, hostname=hostname):
                    prefix = f"{hostname}: " if hostname else ""
                    record = RawSyslogRecord(
                        id=1892,
                        received_at=datetime(2026, 12, 10, 2, 39, 10, tzinfo=UTC),
                        sender_ip="192.0.2.10",
                        raw_message=(
                            f"<142>290413: {prefix}{marker}Dec 10 11:39:09.005 JST: "
                            f"{self.fixture_lines[15]}"
                        ),
                        vendor_guess="cisco",
                        parse_status="received",
                    )
                    event = self.parser.parse(record).event
                    assert event is not None
                    self.assertEqual(event.hostname, hostname)
                    self.assertEqual(event.device_id, hostname or record.sender_ip)
                    self.assertEqual(event.ts, datetime(2026, 12, 10, 2, 39, 9, 5000, tzinfo=UTC))

    def test_forwarded_sequence_without_inner_hostname_uses_outer_hostname(self) -> None:
        record = RawSyslogRecord(
            id=14,
            received_at=utc_now(),
            sender_ip="192.0.2.10",
            raw_message=(
                "<141>Jul 17 15:42:47 edge-router 105297: Jul 17 2026 15:42:47.392 JST: "
                "%SYS-5-CONFIG_I: Configured from console"
            ),
            vendor_guess="cisco",
            parse_status="received",
        )
        event = self.parser.parse(record).event
        assert event is not None
        self.assertEqual(event.hostname, "edge-router")
        self.assertEqual(event.device_id, "edge-router")

    def test_wan_down_is_normalized_from_dialer_interface(self) -> None:
        record = RawSyslogRecord(
            id=1,
            received_at=utc_now(),
            sender_ip="198.51.100.10",
            raw_message=self.fixture_lines[0],
            vendor_guess="cisco",
            parse_status="received",
        )
        outcome = self.parser.parse(record)
        self.assertEqual(outcome.status.value, "parsed")
        assert outcome.event is not None
        self.assertEqual(outcome.event.event_type, EventType.WAN_DOWN.value)
        self.assertEqual(outcome.event.hostname, "edge-rtr1")
        self.assertEqual(outcome.event.interface_name, "Dialer1")
        self.assertEqual(outcome.event.interface_alias, "wan")

    def test_firewall_deny_contains_ips_and_protocol(self) -> None:
        record = RawSyslogRecord(
            id=2,
            received_at=utc_now(),
            sender_ip="198.51.100.10",
            raw_message=self.fixture_lines[8],
            vendor_guess="cisco",
            parse_status="received",
        )
        outcome = self.parser.parse(record)
        assert outcome.event is not None
        self.assertEqual(outcome.event.event_type, EventType.FIREWALL_DENY.value)
        self.assertEqual(outcome.event.src_ip, "198.51.100.20")
        self.assertEqual(outcome.event.dst_ip, "203.0.113.10")
        self.assertEqual(outcome.event.protocol, "tcp")
        self.assertEqual(outcome.event.reason_code, "acl:outside-in")

    def test_nat_exhaustion_is_normalized(self) -> None:
        record = RawSyslogRecord(
            id=3,
            received_at=utc_now(),
            sender_ip="198.51.100.10",
            raw_message=self.fixture_lines[7],
            vendor_guess="cisco",
            parse_status="received",
        )
        outcome = self.parser.parse(record)
        assert outcome.event is not None
        self.assertEqual(outcome.event.event_type, EventType.NAT_EXHAUSTION.value)
        self.assertEqual(outcome.event.severity, "error")
        self.assertIn("exhausted", outcome.event.reason_code or "")

    def test_logging_host_change_is_normalized_as_config_change(self) -> None:
        record = RawSyslogRecord(
            id=4,
            received_at=utc_now(),
            sender_ip="198.51.100.10",
            raw_message=self.fixture_lines[14],
            vendor_guess="cisco",
            parse_status="received",
        )
        outcome = self.parser.parse(record)
        self.assertEqual(outcome.status.value, "parsed")
        assert outcome.event is not None
        self.assertEqual(outcome.event.event_type, EventType.CONFIG_CHANGE.value)
        self.assertEqual(outcome.event.severity, "notice")
        self.assertEqual(outcome.event.src_ip, None)
        self.assertEqual(outcome.event.dst_ip, "192.0.2.60")
        self.assertEqual(outcome.event.reason_code, "logging_host_started")

    def test_timestamp_uses_nearest_year(self) -> None:
        parser = CiscoParser()
        record = RawSyslogRecord(
            id=5,
            received_at=datetime(2026, 1, 1, 0, 1, 0, tzinfo=UTC),
            sender_ip="198.51.100.10",
            raw_message=(
                "Dec 31 23:59:59 edge-rtr1 "
                "%SYS-6-LOGGINGHOST_STARTSTOP: edge-rtr1 Logging to host 192.0.2.60 started"
            ),
            vendor_guess="cisco",
            parse_status="received",
        )
        outcome = parser.parse(record)
        assert outcome.event is not None
        self.assertEqual(outcome.event.ts, datetime(2025, 12, 31, 23, 59, 59, tzinfo=UTC))

    def test_timestamp_zone_precedence_and_fraction_across_new_year(self) -> None:
        for fallback, suffix, hour, minute in (
            ("UTC", " JST", 15, 12),
            ("Asia/Tokyo", " UTC", 0, 12),
            ("Asia/Tokyo", "Z", 0, 12),
            ("UTC", " +09:00", 15, 12),
            ("Asia/Tokyo", "-0330", 3, 42),
            ("Asia/Tokyo", "", 15, 12),
            ("Asia/Tokyo", " XYZ", 15, 12),
        ):
            with self.subTest(suffix=suffix):
                record = RawSyslogRecord(
                    id=15,
                    received_at=datetime(2026, 12, 31, 15, 12, 49, tzinfo=UTC),
                    sender_ip="192.0.2.10",
                    raw_message=(
                        f"<142>309251: edge: Jan 1 00:12:48.302{suffix}: "
                        "%SYS-5-CONFIG_I: Configured from console"
                    ),
                    vendor_guess="cisco",
                    parse_status="received",
                )
                event = CiscoParser(ZoneInfo(fallback)).parse(record).event
                assert event is not None
                date = (2026, 12, 31) if hour == 15 else (2027, 1, 1)
                self.assertEqual(event.ts, datetime(*date, hour, minute, 48, 302000, tzinfo=UTC))

    def test_fw_drop_pkt_is_normalized_as_packet_drop(self) -> None:
        record = RawSyslogRecord(
            id=6,
            received_at=utc_now(),
            sender_ip="198.51.100.10",
            raw_message=self.fixture_lines[15],
            vendor_guess="cisco",
            parse_status="received",
        )
        outcome = self.parser.parse(record)
        self.assertEqual(outcome.status.value, "parsed")
        assert outcome.event is not None
        self.assertEqual(outcome.event.event_type, EventType.PACKET_DROP.value)
        self.assertEqual(outcome.event.protocol, "tcp")
        self.assertEqual(outcome.event.src_ip, "198.51.100.81")
        self.assertEqual(outcome.event.dst_ip, "192.0.2.4")
        self.assertEqual(outcome.event.reason_code, "fw_drop:stray_segment")
        self.assertEqual(outcome.event.severity, "warning")

    def test_dual_nbrchange_down_is_normalized_as_route_flap(self) -> None:
        record = RawSyslogRecord(
            id=7,
            received_at=utc_now(),
            sender_ip="198.51.100.10",
            raw_message=self.fixture_lines[16],
            vendor_guess="cisco",
            parse_status="received",
        )
        outcome = self.parser.parse(record)
        self.assertEqual(outcome.status.value, "parsed")
        assert outcome.event is not None
        self.assertEqual(outcome.event.hostname, "branch-rtr2")
        self.assertEqual(outcome.event.event_type, EventType.ROUTE_FLAP.value)
        self.assertEqual(outcome.event.interface_name, "Tunnel0")
        self.assertEqual(outcome.event.next_hop, "192.0.2.201")
        self.assertEqual(outcome.event.protocol, "eigrp")
        self.assertEqual(
            outcome.event.reason_code,
            "eigrp20_neighbor_down:interface_peer_termination_received",
        )

    def test_dual_nbrchange_up_is_normalized_as_route_change(self) -> None:
        record = RawSyslogRecord(
            id=8,
            received_at=utc_now(),
            sender_ip="198.51.100.10",
            raw_message=self.fixture_lines[17],
            vendor_guess="cisco",
            parse_status="received",
        )
        outcome = self.parser.parse(record)
        self.assertEqual(outcome.status.value, "parsed")
        assert outcome.event is not None
        self.assertEqual(outcome.event.hostname, "branch-rtr2")
        self.assertEqual(outcome.event.event_type, EventType.ROUTE_CHANGE.value)
        self.assertEqual(outcome.event.interface_name, "Tunnel0")
        self.assertEqual(outcome.event.next_hop, "192.0.2.201")
        self.assertEqual(outcome.event.protocol, "eigrp")
        self.assertEqual(outcome.event.reason_code, "eigrp20_neighbor_up:new_adjacency")

    def test_crypto_invalid_spi_is_normalized_as_packet_drop(self) -> None:
        record = RawSyslogRecord(
            id=9,
            received_at=utc_now(),
            sender_ip="198.51.100.10",
            raw_message=self.fixture_lines[18],
            vendor_guess="cisco",
            parse_status="received",
        )
        outcome = self.parser.parse(record)
        self.assertEqual(outcome.status.value, "parsed")
        assert outcome.event is not None
        self.assertEqual(outcome.event.hostname, "branch-rtr2")
        self.assertEqual(outcome.event.event_type, EventType.PACKET_DROP.value)
        self.assertEqual(outcome.event.interface_name, "GigabitEthernet8")
        self.assertEqual(outcome.event.src_ip, "198.51.100.166")
        self.assertEqual(outcome.event.dst_ip, "203.0.113.166")
        self.assertEqual(outcome.event.protocol, "esp")
        self.assertEqual(outcome.event.reason_code, "ipsec_invalid_spi")

    def test_privcfg_encrypt_success_is_normalized_as_config_change(self) -> None:
        record = RawSyslogRecord(
            id=10,
            received_at=utc_now(),
            sender_ip="198.51.100.10",
            raw_message=self.fixture_lines[19],
            vendor_guess="cisco",
            parse_status="received",
        )
        outcome = self.parser.parse(record)
        self.assertEqual(outcome.status.value, "parsed")
        assert outcome.event is not None
        self.assertEqual(outcome.event.event_type, EventType.CONFIG_CHANGE.value)
        self.assertEqual(outcome.event.hostname, "edge-rtr1")
        self.assertEqual(outcome.event.reason_code, "successfully_encrypted_private_config_file")
        self.assertEqual(outcome.event.severity, "notice")

    def test_config_change_prefers_prefixed_hostname_for_cisco_sequence_format(self) -> None:
        record = RawSyslogRecord(
            id=11,
            received_at=utc_now(),
            sender_ip="192.0.2.10",
            raw_message=(
                "<141>352756: branch-rtr2: Apr 21 10:47:56.082 JST: "
                "%SYS-5-CONFIG_I: Configured from console by admin on vty0 (192.0.2.91)"
            ),
            vendor_guess="cisco",
            parse_status="received",
        )
        outcome = self.parser.parse(record)
        self.assertEqual(outcome.status.value, "parsed")
        assert outcome.event is not None
        self.assertEqual(outcome.event.hostname, "branch-rtr2")
        self.assertEqual(
            outcome.event.reason_code,
            "configured_from_console_by_admin_on_vty0_192_0_2_91",
        )

    def test_year_bearing_sequence_extracts_hostname_and_router_timestamp(self) -> None:
        parser = CiscoParser(ZoneInfo("Asia/Tokyo"))
        record = RawSyslogRecord(
            id=12,
            received_at=datetime(2026, 7, 17, 6, 49, 25, tzinfo=UTC),
            sender_ip="192.0.2.10",
            raw_message=self.fixture_lines[24],
            vendor_guess="cisco",
            parse_status="received",
        )
        outcome = parser.parse(record)
        self.assertEqual(outcome.status.value, "parsed")
        assert outcome.event is not None
        self.assertEqual(outcome.event.hostname, "c891fj-a")
        self.assertEqual(outcome.event.device_id, "c891fj-a")
        self.assertEqual(outcome.event.ts, datetime(2026, 7, 17, 6, 49, 9, 305000, tzinfo=UTC))
        self.assertEqual(outcome.event.event_type, EventType.CONFIG_CHANGE.value)
        self.assertEqual(outcome.event.parser_version, "cisco-regex-1.7")

    def test_year_bearing_sequence_without_hostname_does_not_use_message_word(self) -> None:
        parser = CiscoParser(ZoneInfo("Asia/Tokyo"))
        record = RawSyslogRecord(
            id=13,
            received_at=datetime(2026, 7, 17, 6, 42, 48, tzinfo=UTC),
            sender_ip="192.0.2.10",
            raw_message=(
                "<141>105297: Jul 17 2026 15:42:47.392 JST: "
                "%SYS-5-CONFIG_I: Configured from console by admin on vty0 (192.0.2.91)"
            ),
            vendor_guess="cisco",
            parse_status="received",
        )
        outcome = parser.parse(record)
        self.assertEqual(outcome.status.value, "parsed")
        assert outcome.event is not None
        self.assertIsNone(outcome.event.hostname)
        self.assertEqual(outcome.event.device_id, "192.0.2.10")
        self.assertEqual(outcome.event.ts, datetime(2026, 7, 17, 6, 42, 47, 392000, tzinfo=UTC))

    def test_privcfg_prefers_prefixed_hostname_for_cisco_sequence_format(self) -> None:
        record = RawSyslogRecord(
            id=12,
            received_at=utc_now(),
            sender_ip="192.0.2.10",
            raw_message=(
                "<142>352758: branch-rtr2: Apr 21 10:48:11.658 JST: "
                "%SYS-6-PRIVCFG_ENCRYPT_SUCCESS: Successfully encrypted private config file"
            ),
            vendor_guess="cisco",
            parse_status="received",
        )
        outcome = self.parser.parse(record)
        self.assertEqual(outcome.status.value, "parsed")
        assert outcome.event is not None
        self.assertEqual(outcome.event.hostname, "branch-rtr2")
        self.assertEqual(outcome.event.reason_code, "successfully_encrypted_private_config_file")

    def test_line_protocol_prefix_is_normalized_as_interface_up(self) -> None:
        record = RawSyslogRecord(
            id=13,
            received_at=utc_now(),
            sender_ip="192.0.2.10",
            raw_message=self.fixture_lines[20],
            vendor_guess="cisco",
            parse_status="received",
        )
        outcome = self.parser.parse(record)
        self.assertEqual(outcome.status.value, "parsed")
        assert outcome.event is not None
        self.assertEqual(outcome.event.event_type, EventType.INTERFACE_UP.value)
        self.assertEqual(outcome.event.hostname, "branch-rtr2")
        self.assertEqual(outcome.event.interface_name, "GigabitEthernet4")
        self.assertEqual(outcome.event.reason_code, "link_up")

    def test_looping_packet_is_normalized_as_packet_drop(self) -> None:
        record = RawSyslogRecord(
            id=14,
            received_at=utc_now(),
            sender_ip="192.0.2.10",
            raw_message=self.fixture_lines[21],
            vendor_guess="cisco",
            parse_status="received",
        )
        outcome = self.parser.parse(record)
        self.assertEqual(outcome.status.value, "parsed")
        assert outcome.event is not None
        self.assertEqual(outcome.event.event_type, EventType.PACKET_DROP.value)
        self.assertEqual(outcome.event.hostname, "branch-rtr2")
        self.assertEqual(outcome.event.reason_code, "ip_looping_packet")
        self.assertEqual(outcome.event.severity, "error")

    def test_crypto_replay_error_is_normalized_as_packet_drop(self) -> None:
        record = RawSyslogRecord(
            id=15,
            received_at=utc_now(),
            sender_ip="192.0.2.10",
            raw_message=self.fixture_lines[22],
            vendor_guess="cisco",
            parse_status="received",
        )
        outcome = self.parser.parse(record)
        self.assertEqual(outcome.status.value, "parsed")
        assert outcome.event is not None
        self.assertEqual(outcome.event.event_type, EventType.PACKET_DROP.value)
        self.assertEqual(outcome.event.protocol, "esp")
        self.assertEqual(outcome.event.reason_code, "ipsec_replay_check_failed")
        self.assertEqual(outcome.event.severity, "warning")

    def test_crypto_mac_error_is_normalized_as_packet_drop(self) -> None:
        record = RawSyslogRecord(
            id=16,
            received_at=utc_now(),
            sender_ip="192.0.2.10",
            raw_message=self.fixture_lines[23],
            vendor_guess="cisco",
            parse_status="received",
        )
        outcome = self.parser.parse(record)
        self.assertEqual(outcome.status.value, "parsed")
        assert outcome.event is not None
        self.assertEqual(outcome.event.event_type, EventType.PACKET_DROP.value)
        self.assertEqual(outcome.event.protocol, "esp")
        self.assertEqual(outcome.event.reason_code, "ipsec_mac_verify_failed")
        self.assertEqual(outcome.event.severity, "warning")


if __name__ == "__main__":
    unittest.main()
