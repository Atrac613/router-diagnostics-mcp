from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from router_diagnostics_mcp.models import EventType, RawSyslogRecord, utc_now
from router_diagnostics_mcp.parsers.yamaha import YamahaParser


class YamahaParserTests(unittest.TestCase):
    def setUp(self) -> None:
        self.parser = YamahaParser()
        self.fixture_lines = (
            ROOT / "tests" / "fixtures" / "yamaha" / "sample.log"
        ).read_text(encoding="utf-8").splitlines()

    def test_pppoe_connect_is_normalized(self) -> None:
        record = RawSyslogRecord(
            id=1,
            received_at=utc_now(),
            sender_ip="198.51.100.20",
            raw_message=self.fixture_lines[2],
            vendor_guess="yamaha",
            parse_status="received",
        )
        outcome = self.parser.parse(record)
        self.assertEqual(outcome.status.value, "parsed")
        assert outcome.event is not None
        self.assertEqual(outcome.event.event_type, EventType.PPPOE_UP.value)
        self.assertEqual(outcome.event.interface_name, "PP[01]")
        self.assertEqual(outcome.event.interface_alias, "wan")

    def test_dns_issue_contains_server_ip(self) -> None:
        record = RawSyslogRecord(
            id=2,
            received_at=utc_now(),
            sender_ip="198.51.100.20",
            raw_message=self.fixture_lines[5],
            vendor_guess="yamaha",
            parse_status="received",
        )
        outcome = self.parser.parse(record)
        assert outcome.event is not None
        self.assertEqual(outcome.event.event_type, EventType.DNS_ISSUE.value)
        self.assertEqual(outcome.event.dst_ip, "192.0.2.53")
        self.assertEqual(outcome.event.interface_name, "WAN1")

    def test_route_flap_is_normalized(self) -> None:
        record = RawSyslogRecord(
            id=3,
            received_at=utc_now(),
            sender_ip="198.51.100.20",
            raw_message=self.fixture_lines[6],
            vendor_guess="yamaha",
            parse_status="received",
        )
        outcome = self.parser.parse(record)
        assert outcome.event is not None
        self.assertEqual(outcome.event.event_type, EventType.ROUTE_FLAP.value)
        self.assertEqual(outcome.event.route_prefix, "203.0.113.0/24")
        self.assertEqual(outcome.event.next_hop, "192.0.2.1")

    def test_nat_exhaustion_is_normalized(self) -> None:
        record = RawSyslogRecord(
            id=4,
            received_at=utc_now(),
            sender_ip="198.51.100.20",
            raw_message=self.fixture_lines[8],
            vendor_guess="yamaha",
            parse_status="received",
        )
        outcome = self.parser.parse(record)
        assert outcome.event is not None
        self.assertEqual(outcome.event.event_type, EventType.NAT_EXHAUSTION.value)
        self.assertEqual(outcome.event.reason_code, "nat_descriptor:100")

    def test_firewall_deny_contains_ips_and_protocol(self) -> None:
        record = RawSyslogRecord(
            id=5,
            received_at=utc_now(),
            sender_ip="198.51.100.20",
            raw_message=self.fixture_lines[9],
            vendor_guess="yamaha",
            parse_status="received",
        )
        outcome = self.parser.parse(record)
        assert outcome.event is not None
        self.assertEqual(outcome.event.event_type, EventType.FIREWALL_DENY.value)
        self.assertEqual(outcome.event.protocol, "udp")
        self.assertEqual(outcome.event.src_ip, "198.51.100.45")
        self.assertEqual(outcome.event.dst_ip, "203.0.113.53")


if __name__ == "__main__":
    unittest.main()
