from __future__ import annotations

import json
import tempfile
import unittest
from datetime import timedelta
from pathlib import Path

from router_diagnostics_mcp.config import AppConfig
from router_diagnostics_mcp.mcp.tools import build_tool_definitions
from router_diagnostics_mcp.models import utc_now
from router_diagnostics_mcp.service import RouterDiagnosticsService
from router_diagnostics_mcp.storage import SQLiteRepository

LINES = (
    "<139>101: edge: %IP-3-LOOPPAK: Looping packet detected and dropped -",
    "<139>102: edge: src=192.0.2.7, dst=192.0.2.1, hl=20, tl=96, prot=17, sport=137, dport=137",
    "<139>103: edge: in=Vlan1, nexthop=192.0.2.1, out=Vlan1",
    '<139>104: edge: options=none -Process= "IP Input", ipl= 0, pid= 1',
    "<139>105: edge: -Traceback= ABCD",
)


class LoopPacketTests(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        path = Path(temp.name) / "test.db"
        self.repo = SQLiteRepository(path)
        self.addCleanup(self.repo.close)
        self.repo.initialize()
        self.service = RouterDiagnosticsService(self.repo, AppConfig(db_path=path))
        self.now = utc_now()
        self.tool = next(t for t in build_tool_definitions(self.service) if t.name == "get_looping_packets")

    def test_window_ranking_and_preservation(self) -> None:
        for age in (61, 30, 1):
            for line in LINES:
                self.service.ingest_syslog(line, received_at=self.now - timedelta(minutes=age))
        result = self.tool.handler({"minutes": 60})
        self.assertEqual(result["count_delta"], 1)
        self.assertEqual(result["previous"]["matched"], 1)
        current = result["current"]
        self.assertEqual(current["top_sources"], [{"src_ip": "192.0.2.7", "count": 2}])
        self.assertEqual(current["top_paths"][0]["dst_port"], 137)
        self.assertEqual(current["top_paths"][0]["next_hop"], "192.0.2.1")
        self.assertNotIn("Traceback", json.dumps(result))
        raw = self.repo.get_raw_records([2])
        self.assertEqual(raw[2].raw_message, LINES[1])
        self.assertEqual(raw[2].parse_status, "unknown_event")
        self.assertEqual(self.tool.handler({"device_id": "absent"})["current"]["total"], 0)

    def test_ambiguous_or_incomplete_records(self) -> None:
        for case in ("sender", "time", "host", "sequence", "address", "port", "missing"):
            for index, line in enumerate(LINES):
                sender = "192.0.2.1"
                time = self.now - timedelta(minutes=1)
                if index == 1:
                    if case == "sender":
                        sender = "192.0.2.2"
                    if case == "time":
                        time += timedelta(seconds=3)
                    if case == "missing":
                        continue
                    for key, old, new in (
                        ("host", "edge", "other"), ("sequence", "102", "109"),
                        ("address", "192.", "999."), ("port", "dport=137", "dport=99999"),
                    ):
                        if case == key:
                            line = line.replace(old, new)
                self.service.ingest_syslog(line, received_at=time, sender_ip=sender)
        current = self.tool.handler({})["current"]
        self.assertEqual(current["unmatched"], 7)
        self.assertEqual(current["top_sources"], [])

    def test_invalid_window(self) -> None:
        for minutes in (0, 10081, True, "60"):
            with self.assertRaises(ValueError):
                self.tool.handler({"minutes": minutes})
