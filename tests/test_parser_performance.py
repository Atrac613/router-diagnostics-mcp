from __future__ import annotations

import sys
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from router_diagnostics_mcp.models import (
    EventType,
    ParseOutcome,
    RawSyslogRecord,
    utc_now,
)
from router_diagnostics_mcp.parsers import GenericParser, YamahaParser
from router_diagnostics_mcp.parsers.base import BaseParser

# Long enough for a backtracking pattern to take several seconds, short enough that
# a regression fails the test instead of hanging the suite. The generic parser once
# slowed down cubically with length, the Yamaha parser quadratically.
HOSTILE_CASES = ((GenericParser, 2000), (YamahaParser, 8192))
HOSTILE_FRAGMENTS = ("a-", "a.", "a ", "link ", "a-link ", "link up a-", "interface ")
MAX_PARSE_SECONDS = 1.0


def _parse(parser: BaseParser, message: str) -> ParseOutcome:
    return parser.parse(
        RawSyslogRecord(
            id=1,
            received_at=utc_now(),
            sender_ip="198.51.100.20",
            raw_message=message,
            vendor_guess=parser.vendor_name,
            parse_status="received",
        )
    )


class ParserPerformanceTests(unittest.TestCase):
    def test_hostile_messages_parse_quickly(self) -> None:
        for parser_class, message_chars in HOSTILE_CASES:
            parser = parser_class()
            for fragment in HOSTILE_FRAGMENTS:
                repeats = message_chars // len(fragment)
                with self.subTest(parser=parser.vendor_name, fragment=fragment):
                    started = time.perf_counter()
                    _parse(parser, fragment * repeats)
                    self.assertLess(time.perf_counter() - started, MAX_PARSE_SECONDS)


class GenericInterfaceStateTests(unittest.TestCase):
    def setUp(self) -> None:
        self.parser = GenericParser()

    def test_interface_state_messages_are_normalized(self) -> None:
        cases = (
            ("eth0 link state up", EventType.INTERFACE_UP, "eth0"),
            ("interface eth1 link down", EventType.INTERFACE_DOWN, "eth1"),
            (
                "Interface GigabitEthernet0/1, changed state to down",
                EventType.INTERFACE_DOWN,
                "GigabitEthernet0/1",
            ),
            ("interface WAN0 link up", EventType.WAN_UP, "WAN0"),
            ("first line\ninterface eth2 link down", EventType.INTERFACE_DOWN, "eth2"),
        )
        for message, event_type, interface_name in cases:
            with self.subTest(message=message):
                event = _parse(self.parser, message).event
                assert event is not None
                self.assertEqual(event.event_type, event_type.value)
                self.assertEqual(event.interface_name, interface_name)

    def test_link_word_without_interface_falls_through(self) -> None:
        cases = (
            ("link up, cpu usage 97%", EventType.HIGH_CPU),
            ("link state update: backup path", EventType.UNKNOWN_ROUTER_EVENT),
        )
        for message, event_type in cases:
            with self.subTest(message=message):
                event = _parse(self.parser, message).event
                assert event is not None
                self.assertEqual(event.event_type, event_type.value)


if __name__ == "__main__":
    unittest.main()
