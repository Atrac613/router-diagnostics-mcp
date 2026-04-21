from __future__ import annotations

import json
import socket
import sys
import tempfile
import urllib.error
import urllib.request
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from router_diagnostics_mcp.config import AppConfig
from router_diagnostics_mcp.mcp.prompts import build_prompt_definitions
from router_diagnostics_mcp.mcp.resources import build_resource_definitions
from router_diagnostics_mcp.mcp.tools import build_tool_definitions
from router_diagnostics_mcp.server import HTTPMCPServer, MCPServerCore, SUPPORTED_PROTOCOL_VERSION
from router_diagnostics_mcp.service import RouterDiagnosticsService
from router_diagnostics_mcp.storage import SQLiteRepository


class MCPDefinitionsTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db_path = Path(self.temp_dir.name) / "router.db"
        self.config = AppConfig(db_path=self.db_path, default_lookback_minutes=60, enable_dev_tools=True)
        self.repository = SQLiteRepository(self.db_path)
        self.repository.initialize()
        self.service = RouterDiagnosticsService(self.repository, self.config)
        self.service.ingest_sample_logs(str(ROOT / "tests" / "fixtures" / "cisco" / "sample.log"))

    def tearDown(self) -> None:
        self.repository.close()
        self.temp_dir.cleanup()

    def test_tool_registry_contains_required_tools(self) -> None:
        tools = {tool.name: tool for tool in build_tool_definitions(self.service)}
        for required_name in (
            "get_router_health",
            "compare_router_windows",
            "get_wan_status",
            "get_interface_status",
            "get_route_flaps",
            "get_firewall_denies",
            "get_dns_dhcp_issues",
            "search_router_events",
            "explain_network_slowdown_context",
        ):
            self.assertIn(required_name, tools)
        self.assertIn("ingest_sample_logs", tools)
        self.assertIn("explicit entity roles", tools["get_router_health"].description)
        self.assertIn("entity-role metadata", tools["explain_network_slowdown_context"].description)
        payload = tools["get_router_health"].handler({"minutes": 60})
        self.assertIn("router_health_score", payload)
        self.assertIn("top_affected_entities", payload)
        self.assertIn("router_identity", payload)

    def test_dev_tools_are_hidden_by_default(self) -> None:
        default_config = AppConfig(db_path=Path(self.temp_dir.name) / "default.db")
        default_repository = SQLiteRepository(default_config.db_path)
        default_repository.initialize()
        default_service = RouterDiagnosticsService(default_repository, default_config)
        try:
            tools = {tool.name: tool for tool in build_tool_definitions(default_service)}
            self.assertNotIn("ingest_sample_logs", tools)
        finally:
            default_repository.close()

    def test_resource_registry_contains_required_resources(self) -> None:
        resources = {resource.uri: resource for resource in build_resource_definitions(self.service)}
        self.assertIn("router://health/latest", resources)
        self.assertIn("router://config", resources)
        self.assertIn("router://devices", resources)
        self.assertIn("router://interfaces", resources)
        self.assertIn("router://parsers", resources)
        self.assertIn("syslog_udp_host", resources["router://config"].reader())
        self.assertIn("syslog_udp_port", resources["router://config"].reader())

    def test_raw_syslog_archive_path_can_be_configured(self) -> None:
        archive_path = Path(self.temp_dir.name) / "logs" / "raw-syslog.jsonl"
        archive_config = AppConfig(
            db_path=Path(self.temp_dir.name) / "archive.db",
            raw_syslog_archive_path=archive_path,
        )
        archive_repository = SQLiteRepository(archive_config.db_path)
        archive_repository.initialize()
        archive_service = RouterDiagnosticsService(archive_repository, archive_config)
        try:
            archive_service.ingest_syslog(
                "%SYS-5-CONFIG_I: edge-rtr1 Configured from console by admin on vty0",
                sender_ip="198.51.100.1",
                vendor_override="cisco",
            )
            self.assertTrue(archive_path.exists())
            lines = archive_path.read_text(encoding="utf-8").splitlines()
            self.assertEqual(len(lines), 1)
            payload = json.loads(lines[0])
            self.assertEqual(payload["sender_ip"], "198.51.100.1")
            self.assertEqual(payload["parse_status"], "parsed")
        finally:
            archive_repository.close()

    def test_search_router_events_only_returns_raw_excerpt_when_requested(self) -> None:
        default_payload = self.service.search_router_events(limit=1)
        self.assertTrue(default_payload["matched_events"])
        self.assertNotIn("raw_message_excerpt", default_payload["matched_events"][0])

        with_raw = self.service.search_router_events(limit=1, include_raw=True)
        self.assertIn("raw_message_excerpt", with_raw["matched_events"][0])

    def test_ingest_sample_logs_is_restricted_to_configured_roots(self) -> None:
        outside_path = Path(self.temp_dir.name) / "outside.log"
        outside_path.write_text("test line\n", encoding="utf-8")
        with self.assertRaises(PermissionError):
            self.service.ingest_sample_logs(str(outside_path))

    def test_prompt_templates_reference_tool_flow(self) -> None:
        prompts = {prompt.name: prompt for prompt in build_prompt_definitions()}
        self.assertIn("diagnose_router_issue", prompts)
        response = prompts["diagnose_router_issue"].renderer(
            {"question": "今ネット重いのはルーター側？", "lookback_minutes": 30}
        )
        text = response["messages"][0]["content"]["text"]
        self.assertIn("get_router_health", text)
        self.assertIn("compare_router_windows", text)

    def test_http_transport_serves_mcp_requests(self) -> None:
        self._require_local_tcp_bind()
        http_server = HTTPMCPServer(MCPServerCore(self.service), host="127.0.0.1", port=0)
        http_server.start()
        try:
            initialize_status, initialize_headers, initialize_body = self._http_request(
                http_server.bind_port,
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "initialize",
                    "params": {"protocolVersion": "2024-11-05"},
                },
            )
            self.assertEqual(initialize_status, 200)
            self.assertEqual(initialize_headers["Content-Type"], "application/json")
            initialize_payload = json.loads(initialize_body.decode("utf-8"))
            self.assertEqual(initialize_payload["result"]["serverInfo"]["name"], "router-diagnostics-mcp")
            self.assertEqual(initialize_payload["result"]["protocolVersion"], SUPPORTED_PROTOCOL_VERSION)

            tool_status, tool_headers, tool_body = self._http_request(
                http_server.bind_port,
                {
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/list",
                    "params": {},
                },
            )
            self.assertEqual(tool_status, 200)
            self.assertEqual(tool_headers["Content-Type"], "application/json")
            tool_payload = json.loads(tool_body.decode("utf-8"))
            self.assertTrue(any(tool["name"] == "get_router_health" for tool in tool_payload["result"]["tools"]))
        finally:
            http_server.stop()

    def test_http_streamable_transport_emits_sse_events(self) -> None:
        self._require_local_tcp_bind()
        http_server = HTTPMCPServer(MCPServerCore(self.service), host="127.0.0.1", port=0)
        http_server.start()
        try:
            stream_body = self._http_sse(
                http_server.bind_port,
                [
                    {"jsonrpc": "2.0", "id": 1, "method": "ping"},
                    {
                        "jsonrpc": "2.0",
                        "id": 2,
                        "method": "tools/call",
                        "params": {"name": "get_router_health", "arguments": {"minutes": 60}},
                    },
                ],
            )
            events = self._parse_sse(stream_body)
            self.assertEqual(len(events), 2)
            self.assertEqual(events[0]["data"]["id"], 1)
            self.assertIn("router_health_score", events[1]["data"]["result"]["structuredContent"])
        finally:
            http_server.stop()

    def test_http_get_mcp_returns_405_for_non_stream_get(self) -> None:
        self._require_local_tcp_bind()
        http_server = HTTPMCPServer(MCPServerCore(self.service), host="127.0.0.1", port=0)
        http_server.start()
        try:
            with self.assertRaises(urllib.error.HTTPError) as exc_info:
                urllib.request.urlopen(f"http://127.0.0.1:{http_server.bind_port}/mcp", timeout=5)
            self.assertEqual(exc_info.exception.code, 405)
        finally:
            http_server.stop()

    @staticmethod
    def _http_request(port: int, payload: dict[str, object]) -> tuple[int, dict[str, str], bytes]:
        body = json.dumps(payload).encode("utf-8")
        request = urllib.request.Request(
            f"http://127.0.0.1:{port}/mcp",
            data=body,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(request, timeout=5) as response:
            return response.status, dict(response.headers.items()), response.read()

    @staticmethod
    def _http_sse(port: int, payload: list[dict[str, object]]) -> str:
        body = json.dumps(payload).encode("utf-8")
        request = urllib.request.Request(
            f"http://127.0.0.1:{port}/mcp?stream=1",
            data=body,
            headers={
                "Accept": "text/event-stream",
                "Content-Type": "application/json",
            },
            method="POST",
        )
        with urllib.request.urlopen(request, timeout=5) as response:
            return response.read().decode("utf-8")

    @staticmethod
    def _parse_sse(body: str) -> list[dict[str, object]]:
        events: list[dict[str, object]] = []
        for chunk in body.strip().split("\n\n"):
            lines = chunk.splitlines()
            event_name = ""
            data = ""
            for line in lines:
                if line.startswith("event:"):
                    event_name = line.split(":", 1)[1].strip()
                if line.startswith("data:"):
                    data = line.split(":", 1)[1].strip()
            if data:
                events.append({"event": event_name, "data": json.loads(data)})
        return events

    def _require_local_tcp_bind(self) -> None:
        probe = socket.socket()
        try:
            probe.bind(("127.0.0.1", 0))
        except PermissionError:
            self.skipTest("local TCP bind is not permitted in this environment")
        finally:
            probe.close()


if __name__ == "__main__":
    unittest.main()
