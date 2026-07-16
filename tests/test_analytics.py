from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from router_diagnostics_mcp.config import AppConfig
from router_diagnostics_mcp.models import EventType, NormalizedEvent, Severity, utc_now
from router_diagnostics_mcp.service import RouterDiagnosticsService
from router_diagnostics_mcp.storage import SQLiteRepository


class AnalyticsTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db_path = Path(self.temp_dir.name) / "router.db"
        self.config = AppConfig(db_path=self.db_path, default_lookback_minutes=60)
        self.repository = SQLiteRepository(self.db_path)
        self.repository.initialize()
        self.service = RouterDiagnosticsService(self.repository, self.config)

        self.service.ingest_sample_logs(str(ROOT / "tests" / "fixtures" / "cisco" / "sample.log"))
        self.service.ingest_sample_logs(str(ROOT / "tests" / "fixtures" / "yamaha" / "sample.log"))
        self.service.ingest_sample_logs(str(ROOT / "tests" / "fixtures" / "generic" / "sample.log"))

    def tearDown(self) -> None:
        self.repository.close()
        self.temp_dir.cleanup()

    def test_router_health_counts_problem_categories(self) -> None:
        result = self.service.get_router_health(60)
        self.assertGreaterEqual(result["total_events"], 30)
        self.assertGreaterEqual(result["wan_down_count"], 2)
        self.assertGreaterEqual(result["route_flap_count"], 3)
        self.assertGreaterEqual(result["dhcp_dns_issue_count"], 4)
        self.assertGreaterEqual(result["nat_exhaustion_count"], 3)
        self.assertTrue(result["top_affected_devices"])
        self.assertTrue(result["top_affected_entities"])
        self.assertIn("router_health_score", result)
        self.assertIn("packet_drop_attribution", result)
        self.assertIn("summary_for_llm", result)

    def test_compare_windows_returns_delta(self) -> None:
        result = self.service.compare_router_windows(60)
        self.assertIn("current", result)
        self.assertIn("previous", result)
        self.assertIn("delta", result)
        self.assertIn("router_health_score_change", result["delta"])

    def test_network_slowdown_context_is_fact_centered(self) -> None:
        result = self.service.explain_network_slowdown_context(60)
        self.assertIn("router_health", result)
        self.assertIn("compare_windows", result)
        self.assertIn("wan_status", result)
        self.assertIn("fact_summary", result)
        self.assertIn("top_affected_entities", result)
        self.assertIn("interpretation_hint", result)
        self.assertTrue(result["possible_causes"])

    def test_low_observation_volume_is_not_perfect(self) -> None:
        config = AppConfig(db_path=Path(self.temp_dir.name) / "sparse.db")
        repository = SQLiteRepository(config.db_path)
        repository.initialize()
        service = RouterDiagnosticsService(repository, config)
        try:
            service.ingest_syslog(
                "%SYS-5-CONFIG_I: edge-rtr2 Configured from console by admin on vty0",
                sender_ip="198.51.100.99",
                vendor_override="cisco",
            )
            result = service.get_router_health(60)
            self.assertTrue(result["insufficient_data"])
            self.assertLess(result["router_health_score"], 100)
        finally:
            repository.close()

    def test_noise_events_do_not_reduce_health_score(self) -> None:
        config = AppConfig(db_path=Path(self.temp_dir.name) / "noise.db")
        repository = SQLiteRepository(config.db_path)
        repository.initialize()
        service = RouterDiagnosticsService(repository, config)
        try:
            line = "%SYS-6-LOGGINGHOST_STARTSTOP: edge-rtr1 Logging to host 192.0.2.60 started"
            for _ in range(20):
                service.ingest_syslog(line, sender_ip="198.51.100.10", vendor_override="cisco")
            result = service.get_router_health(60)
            self.assertEqual(result["total_events"], 20)
            self.assertEqual(result["router_health_score"], 100)
            self.assertEqual(result["top_affected_devices"], [])
            self.assertEqual(result["top_affected_entities"], [])
        finally:
            repository.close()

    def test_routine_tcp_state_drops_are_visible_but_low_impact(self) -> None:
        repository, service = self._new_service("routine-drops.db")
        try:
            reason_codes = (
                "fw_drop:stray_segment",
                "fw_drop:retransmitted_segment_with_invalid_flags",
                "fw_drop:rst_inside_current_window",
                "fw_drop:syn_inside_current_window",
            )
            for reason_code in reason_codes:
                for _ in range(25):
                    self._store_event(
                        repository,
                        service,
                        self._build_event(
                            device_id="edge-rtr1",
                            hostname="edge-rtr1",
                            mgmt_ip="198.51.100.10",
                            event_type=EventType.PACKET_DROP,
                            severity=Severity.WARNING,
                            reason_code=reason_code,
                        ),
                    )
            result = service.get_router_health(60)
            self.assertEqual(result["packet_drop_count"], 100)
            self.assertEqual(result["packet_drop_attribution"]["total_packet_drops"], 100)
            self.assertEqual(result["low_impact_event_count"], 100)
            self.assertEqual(
                result["low_impact_event_counts_by_reason"],
                {reason_code: 25 for reason_code in reason_codes},
            )
            self.assertEqual(result["health_score_penalty"], 20.0)
            self.assertEqual(result["router_health_score"], 80)
            self.assertIn("low-impact reason-code scoring", result["interpretation_hint"])
        finally:
            repository.close()

    def test_security_relevant_packet_drops_keep_full_weight(self) -> None:
        repository, service = self._new_service("security-drops.db")
        try:
            for _ in range(10):
                self._store_event(
                    repository,
                    service,
                    self._build_event(
                        device_id="edge-rtr1",
                        hostname="edge-rtr1",
                        mgmt_ip="198.51.100.10",
                        event_type=EventType.PACKET_DROP,
                        severity=Severity.ERROR,
                        reason_code="ipsec_mac_verify_failed",
                    ),
                )
            result = service.get_router_health(60)
            self.assertEqual(result["low_impact_event_count"], 0)
            self.assertEqual(result["health_score_penalty"], 40.0)
            self.assertEqual(result["router_health_score"], 60)
        finally:
            repository.close()

    def test_router_self_case_marks_router_role_and_router_self(self) -> None:
        repository, service = self._new_service("router-self.db")
        try:
            for _ in range(3):
                self._store_event(
                    repository,
                    service,
                    self._build_event(
                        device_id="branch-rtr2",
                        hostname="branch-rtr2",
                        mgmt_ip="198.51.100.10",
                        event_type=EventType.HIGH_CPU,
                        severity=Severity.ERROR,
                        reason_code="cpu_usage:98",
                    ),
                )
            result = service.get_router_health(60)
            self.assertEqual(result["router_identity"]["id"], "branch-rtr2")
            dominant = result["top_affected_entities"][0]
            self.assertEqual(dominant["entity_role"], "router")
            self.assertTrue(dominant["is_router_self"])
            self.assertFalse(dominant["is_ambiguous"])
            self.assertIn("router itself", result["interpretation_hint"])
        finally:
            repository.close()

    def test_client_device_case_marks_client_device_explicitly(self) -> None:
        repository, service = self._new_service("client-device.db")
        try:
            for _ in range(3):
                self._store_event(
                    repository,
                    service,
                    self._build_event(
                        device_id="edge-rtr1",
                        hostname="edge-rtr1",
                        mgmt_ip="198.51.100.20",
                        interface_name="LAN1",
                        src_ip="192.168.1.50",
                        dst_ip="203.0.113.40",
                        event_type=EventType.PACKET_DROP,
                        severity=Severity.WARNING,
                        reason_code="packet_drop",
                    ),
                )
            result = service.get_router_health(60)
            dominant = result["top_affected_entities"][0]
            self.assertEqual(dominant["entity_role"], "client_device")
            self.assertEqual(dominant["entity_id"], "192.168.1.50")
            self.assertFalse(dominant["is_router_self"])
            self.assertFalse(dominant["is_ambiguous"])
            self.assertEqual(
                result["packet_drop_attribution"]["dominant_entity_role"],
                "client_device",
            )
            self.assertIn("client device", result["interpretation_hint"])
        finally:
            repository.close()

    def test_infrastructure_but_not_router_case_is_not_labeled_as_client(self) -> None:
        repository, service = self._new_service("infrastructure.db")
        try:
            for _ in range(2):
                self._store_event(
                    repository,
                    service,
                    self._build_event(
                        device_id="branch-rtr2",
                        hostname="branch-rtr2",
                        mgmt_ip="198.51.100.30",
                        route_prefix="203.0.113.0/24",
                        next_hop="198.51.100.1",
                        event_type=EventType.ROUTE_FLAP,
                        severity=Severity.ERROR,
                        reason_code="route_flap",
                    ),
                )
            result = service.get_route_flaps(60)
            dominant = result["top_affected_entities"][0]
            self.assertEqual(dominant["entity_role"], "gateway_path")
            self.assertFalse(dominant["is_router_self"])
            self.assertNotEqual(dominant["entity_role"], "client_device")
            self.assertIn("infrastructure-side", result["interpretation_hint"])
        finally:
            repository.close()

    def test_ambiguous_case_marks_unknown_and_ambiguity(self) -> None:
        repository, service = self._new_service("ambiguous.db")
        try:
            repository.insert_normalized_event(
                self._build_event(
                    device_id="opaque-entity",
                    hostname=None,
                    mgmt_ip=None,
                    event_type=EventType.UNKNOWN_ROUTER_EVENT,
                    severity=Severity.WARNING,
                    message="opaque telemetry record",
                )
            )
            result = service.get_router_health(60)
            dominant = result["top_affected_entities"][0]
            self.assertIsNone(result["router_identity"])
            self.assertEqual(dominant["entity_role"], "unknown")
            self.assertTrue(dominant["is_ambiguous"])
            self.assertLess(dominant["role_confidence"], 0.8)
            self.assertIn("ambiguous", result["interpretation_hint"])
        finally:
            repository.close()

    def test_llm_summary_matches_structured_fields(self) -> None:
        repository, service = self._new_service("llm-summary.db")
        try:
            for _ in range(2):
                self._store_event(
                    repository,
                    service,
                    self._build_event(
                        device_id="branch-rtr2",
                        hostname="branch-rtr2",
                        mgmt_ip="198.51.100.44",
                        event_type=EventType.HIGH_MEMORY,
                        severity=Severity.ERROR,
                        reason_code="memory_usage:95",
                    ),
                )
            result = service.explain_network_slowdown_context(60)
            dominant = result["top_affected_entities"][0]
            self.assertEqual(dominant["entity_role"], "router")
            self.assertTrue(dominant["is_router_self"])
            self.assertEqual(result["summary_for_llm"], result["interpretation_hint"])
            self.assertIn("router itself", result["summary_for_llm"])
        finally:
            repository.close()

    def _new_service(self, db_name: str) -> tuple[SQLiteRepository, RouterDiagnosticsService]:
        config = AppConfig(db_path=Path(self.temp_dir.name) / db_name, default_lookback_minutes=60)
        repository = SQLiteRepository(config.db_path)
        repository.initialize()
        return repository, RouterDiagnosticsService(repository, config)

    def _store_event(
        self,
        repository: SQLiteRepository,
        service: RouterDiagnosticsService,
        event: NormalizedEvent,
        *,
        update_metadata: bool = True,
    ) -> None:
        repository.insert_normalized_event(event)
        if update_metadata:
            service._upsert_metadata_from_event(event)

    def _build_event(
        self,
        *,
        device_id: str | None,
        hostname: str | None,
        mgmt_ip: str | None,
        event_type: EventType,
        severity: Severity,
        interface_name: str | None = None,
        src_ip: str | None = None,
        dst_ip: str | None = None,
        route_prefix: str | None = None,
        next_hop: str | None = None,
        reason_code: str | None = None,
        message: str | None = None,
    ) -> NormalizedEvent:
        return NormalizedEvent(
            ts=utc_now(),
            vendor="cisco",
            device_id=device_id,
            hostname=hostname,
            mgmt_ip=mgmt_ip,
            interface_name=interface_name,
            interface_alias=None,
            src_ip=src_ip,
            dst_ip=dst_ip,
            protocol=None,
            route_prefix=route_prefix,
            next_hop=next_hop,
            event_type=event_type.value,
            severity=severity.value,
            reason_code=reason_code,
            message=message or event_type.value,
            raw_event_id=None,
            parser_version="test-fixture",
        )


if __name__ == "__main__":
    unittest.main()
