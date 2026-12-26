from __future__ import annotations

import ipaddress
from collections import Counter, defaultdict
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any, Callable, Iterable

from .config import AppConfig
from .models import DeviceMetadata, EventType, InterfaceMetadata, NormalizedEvent, SearchFilters, utc_now
from .parsers.looppak import correlate_looppak
from .storage import Repository


LEGACY_DEVICE_FIELD_NOTE = (
    "Legacy device-only ranking. Prefer top_affected_entities for explicit entity roles."
)
ENTITY_ROLE_ORDER = {
    "router": 0,
    "gateway_path": 1,
    "interface": 2,
    "access_point": 3,
    "client_device": 4,
    "unknown": 5,
}
PACKET_DROP_ROLES = (
    "router",
    "gateway_path",
    "interface",
    "access_point",
    "client_device",
    "unknown",
)
ROUTER_SELF_EVENT_TYPES = {
    EventType.HIGH_CPU.value,
    EventType.HIGH_MEMORY.value,
    EventType.DEVICE_BOOT.value,
    EventType.DEVICE_DOWN.value,
    EventType.CONFIG_CHANGE.value,
    EventType.NAT_EXHAUSTION.value,
}
GATEWAY_EVENT_TYPES = {
    EventType.WAN_UP.value,
    EventType.WAN_DOWN.value,
    EventType.PPPOE_UP.value,
    EventType.PPPOE_DOWN.value,
    EventType.ROUTE_FLAP.value,
    EventType.ROUTE_CHANGE.value,
}


@dataclass(slots=True, frozen=True)
class EntityContext:
    router_identity_id: str | None
    device_metadata: dict[str, DeviceMetadata]
    interface_metadata: dict[tuple[str, str], InterfaceMetadata]


@dataclass(slots=True, frozen=True)
class EntityObservation:
    entity_id: str
    entity_role: str
    label: str
    is_router_self: bool
    role_confidence: float
    is_ambiguous: bool
    evidence: tuple[str, ...]


class RouterAnalytics:
    def __init__(self, repository: Repository, config: AppConfig) -> None:
        self.repository = repository
        self.config = config

    def get_looping_packets(
        self, minutes: int = 60, device_id: str | None = None, now: datetime | None = None
    ) -> dict[str, Any]:
        if type(minutes) is not int or not 1 <= minutes <= 10080:
            raise ValueError("minutes must be an integer between 1 and 10080")
        end = now or utc_now()
        span = timedelta(minutes=minutes)
        current = self._loop_window(end - span, end, device_id)
        previous = self._loop_window(end - 2 * span, end - span, device_id)
        return {
            "window_minutes": minutes,
            "current": current,
            "previous": previous,
            "count_delta": None if current["truncated"] or previous["truncated"]
            else current["total"] - previous["total"],
        }

    def _loop_window(self, since: datetime, until: datetime, device_id: str | None) -> dict[str, Any]:
        limit = 5000
        events = self.repository.search_events(SearchFilters(
            since=since, until=until, device_id=device_id, vendor="cisco",
            event_type=EventType.PACKET_DROP.value, reason_code="ip_looping_packet", limit=limit + 1,
        ))
        ids = [e.raw_event_id for e in events[:limit] if e.raw_event_id is not None]
        sources: Counter[str] = Counter()
        source_ports: Counter[int] = Counter()
        paths: Counter[tuple[str, str, int, int, str, str, str]] = Counter()
        for offset in range(0, len(ids), 100):
            batch = ids[offset:offset + 100]
            raw = self.repository.get_raw_records([i for start in batch for i in range(start, start + 5)])
            for start in batch:
                packet = correlate_looppak([raw[i] for i in range(start, start + 5) if i in raw])
                if packet is None:
                    continue
                sources[packet.src_ip] += 1
                source_ports[packet.src_port] += 1
                paths[(packet.src_ip, packet.dst_ip, packet.protocol_number, packet.dst_port,
                       packet.input_interface, packet.next_hop, packet.output_interface)] += 1
        total = min(len(events), limit)
        fields = ("src_ip", "dst_ip", "protocol_number", "dst_port", "input_interface",
                  "next_hop", "output_interface")
        return {
            "since": since.isoformat(),
            "until": until.isoformat(),
            "total": total,
            "truncated": len(events) > limit,
            "matched": sources.total(),
            "unmatched": total - sources.total(),
            "top_sources": [{"src_ip": ip, "count": n} for ip, n in sources.most_common(10)],
            "top_source_ports": [{"src_port": port, "count": n} for port, n in source_ports.most_common(10)],
            "top_paths": [dict(zip(fields, path), count=n) for path, n in paths.most_common(10)],
        }

    def get_router_health(self, minutes: int = 5, now: datetime | None = None) -> dict[str, Any]:
        end = now or utc_now()
        start = end - timedelta(minutes=minutes)
        return self._build_router_health(start, end, minutes)

    def compare_router_windows(
        self, window_minutes: int = 5, now: datetime | None = None
    ) -> dict[str, Any]:
        end = now or utc_now()
        current_start = end - timedelta(minutes=window_minutes)
        previous_end = current_start
        previous_start = previous_end - timedelta(minutes=window_minutes)

        current = self._build_router_health(current_start, end, window_minutes)
        previous = self._build_router_health(previous_start, previous_end, window_minutes)
        delta = {
            "router_health_score_change": current["router_health_score"] - previous["router_health_score"],
            "wan_down_change": current["wan_down_count"] - previous["wan_down_count"],
            "route_flap_change": current["route_flap_count"] - previous["route_flap_count"],
            "dhcp_dns_issue_change": current["dhcp_dns_issue_count"] - previous["dhcp_dns_issue_count"],
            "firewall_deny_change": current["firewall_deny_count"] - previous["firewall_deny_count"],
            "nat_exhaustion_change": current["nat_exhaustion_count"] - previous["nat_exhaustion_count"],
            "high_cpu_change": current["high_cpu_count"] - previous["high_cpu_count"],
        }
        return {"current": current, "previous": previous, "delta": delta}

    def get_wan_status(self, device_id: str | None = None, minutes: int = 60) -> dict[str, Any]:
        end = utc_now()
        start = end - timedelta(minutes=minutes)
        events = self._fetch_events(start, end=end, device_id=device_id, limit=2000)
        wan_events = [
            event
            for event in events
            if event.event_type
            in {
                EventType.WAN_UP.value,
                EventType.WAN_DOWN.value,
                EventType.PPPOE_UP.value,
                EventType.PPPOE_DOWN.value,
                EventType.DHCP_ISSUE.value,
                EventType.DNS_ISSUE.value,
            }
        ]
        router_identity, context = self._build_entity_context(wan_events, router_id_hint=device_id)
        counts = Counter(event.event_type for event in wan_events)
        latest_state = next(
            (
                event
                for event in wan_events
                if event.event_type
                in {
                    EventType.WAN_UP.value,
                    EventType.WAN_DOWN.value,
                    EventType.PPPOE_UP.value,
                    EventType.PPPOE_DOWN.value,
                }
            ),
            None,
        )
        status = "unknown"
        if latest_state is not None:
            if latest_state.event_type in {EventType.WAN_DOWN.value, EventType.PPPOE_DOWN.value}:
                status = "down"
            elif counts.get(EventType.WAN_DOWN.value, 0) or counts.get(EventType.PPPOE_DOWN.value, 0):
                status = "unstable"
            else:
                status = "up"

        result = {
            "window": self._window(minutes, start, end),
            "device_scope": device_id or "all",
            "router_identity": router_identity,
            "status": status,
            "wan_up_count": counts.get(EventType.WAN_UP.value, 0),
            "wan_down_count": counts.get(EventType.WAN_DOWN.value, 0),
            "pppoe_up_count": counts.get(EventType.PPPOE_UP.value, 0),
            "pppoe_down_count": counts.get(EventType.PPPOE_DOWN.value, 0),
            "dhcp_issue_count": counts.get(EventType.DHCP_ISSUE.value, 0),
            "dns_issue_count": counts.get(EventType.DNS_ISSUE.value, 0),
            "top_affected_entities": self._summarize_entities(wan_events, context),
            "affected_devices": self._rank_entities(wan_events, "device_id")[:10],
            "affected_devices_is_legacy": True,
            "affected_devices_legacy_note": LEGACY_DEVICE_FIELD_NOTE,
            "latest_events": [self._event_brief(event, context) for event in wan_events[:10]],
        }
        return self._finalize_result(result)

    def get_interface_status(
        self,
        interface_name: str,
        device_id: str | None = None,
        minutes: int = 60,
    ) -> dict[str, Any]:
        end = utc_now()
        start = end - timedelta(minutes=minutes)
        events = self._fetch_events(
            start,
            end=end,
            device_id=device_id,
            interface_name=interface_name,
            limit=2000,
        )
        router_identity, context = self._build_entity_context(events, router_id_hint=device_id)
        counts = Counter(event.event_type for event in events)
        current_state = next(
            (
                "up" if event.event_type == EventType.INTERFACE_UP.value else "down"
                for event in events
                if event.event_type in {EventType.INTERFACE_UP.value, EventType.INTERFACE_DOWN.value}
            ),
            "unknown",
        )
        result = {
            "window": self._window(minutes, start, end),
            "router_identity": router_identity,
            "interface_name": interface_name,
            "device_scope": device_id or "all",
            "current_state": current_state,
            "interface_up_count": counts.get(EventType.INTERFACE_UP.value, 0),
            "interface_down_count": counts.get(EventType.INTERFACE_DOWN.value, 0),
            "packet_drop_count": counts.get(EventType.PACKET_DROP.value, 0),
            "firewall_deny_count": counts.get(EventType.FIREWALL_DENY.value, 0),
            "flap_count": self._count_state_flaps(events, EventType.INTERFACE_UP.value, EventType.INTERFACE_DOWN.value),
            "top_affected_entities": self._summarize_entities(events, context),
            "affected_devices": self._rank_entities(events, "device_id")[:10],
            "affected_devices_is_legacy": True,
            "affected_devices_legacy_note": LEGACY_DEVICE_FIELD_NOTE,
            "packet_drop_attribution": self._build_packet_drop_attribution(events, context),
            "latest_events": [self._event_brief(event, context) for event in events[:10]],
        }
        return self._finalize_result(result)

    def get_route_flaps(
        self, minutes: int = 60, device_id: str | None = None, top_n: int = 10
    ) -> dict[str, Any]:
        end = utc_now()
        start = end - timedelta(minutes=minutes)
        events = [
            event
            for event in self._fetch_events(start, end=end, device_id=device_id, limit=3000)
            if event.event_type == EventType.ROUTE_FLAP.value
        ]
        router_identity, context = self._build_entity_context(events, router_id_hint=device_id)
        result = {
            "window": self._window(minutes, start, end),
            "router_identity": router_identity,
            "device_scope": device_id or "all",
            "total_flaps": len(events),
            "by_prefix": self._counter_to_ranked(
                Counter(event.route_prefix for event in events if event.route_prefix),
                "route_prefix",
                top_n,
            ),
            "by_device": self._rank_entities(events, "device_id", top_n),
            "by_device_is_legacy": True,
            "by_device_legacy_note": LEGACY_DEVICE_FIELD_NOTE,
            "top_affected_entities": self._summarize_entities(events, context, top_n=top_n),
            "latest_events": [self._event_brief(event, context) for event in events[:top_n]],
        }
        return self._finalize_result(result)

    def get_firewall_denies(
        self, minutes: int = 60, device_id: str | None = None, top_n: int = 10
    ) -> dict[str, Any]:
        end = utc_now()
        start = end - timedelta(minutes=minutes)
        events = [
            event
            for event in self._fetch_events(start, end=end, device_id=device_id, limit=3000)
            if event.event_type == EventType.FIREWALL_DENY.value
        ]
        router_identity, context = self._build_entity_context(events, router_id_hint=device_id)
        result = {
            "window": self._window(minutes, start, end),
            "router_identity": router_identity,
            "device_scope": device_id or "all",
            "total_denies": len(events),
            "by_interface": self._counter_to_ranked(
                Counter(event.interface_name for event in events if event.interface_name),
                "interface_name",
                top_n,
            ),
            "top_source_ips": self._counter_to_ranked(
                Counter(event.src_ip for event in events if event.src_ip),
                "src_ip",
                top_n,
            ),
            "top_destination_ips": self._counter_to_ranked(
                Counter(event.dst_ip for event in events if event.dst_ip),
                "dst_ip",
                top_n,
            ),
            "top_affected_entities": self._summarize_entities(events, context, top_n=top_n),
            "trend": self._trend_for_event_type(EventType.FIREWALL_DENY.value, minutes, device_id=device_id),
            "latest_events": [self._event_brief(event, context) for event in events[:top_n]],
        }
        return self._finalize_result(result)

    def get_dns_dhcp_issues(
        self, minutes: int = 60, device_id: str | None = None, top_n: int = 10
    ) -> dict[str, Any]:
        end = utc_now()
        start = end - timedelta(minutes=minutes)
        events = [
            event
            for event in self._fetch_events(start, end=end, device_id=device_id, limit=3000)
            if event.event_type in {EventType.DNS_ISSUE.value, EventType.DHCP_ISSUE.value}
        ]
        router_identity, context = self._build_entity_context(events, router_id_hint=device_id)
        result = {
            "window": self._window(minutes, start, end),
            "router_identity": router_identity,
            "device_scope": device_id or "all",
            "total_issues": len(events),
            "by_event_type": dict(Counter(event.event_type for event in events)),
            "by_device": self._rank_entities(events, "device_id", top_n),
            "by_device_is_legacy": True,
            "by_device_legacy_note": LEGACY_DEVICE_FIELD_NOTE,
            "by_interface": self._counter_to_ranked(
                Counter(event.interface_name for event in events if event.interface_name),
                "interface_name",
                top_n,
            ),
            "top_affected_entities": self._summarize_entities(events, context, top_n=top_n),
            "latest_events": [self._event_brief(event, context) for event in events[:top_n]],
        }
        return self._finalize_result(result)

    def search_router_events(
        self,
        *,
        query: str = "",
        vendor: str | None = None,
        device_id: str | None = None,
        hostname: str | None = None,
        interface_name: str | None = None,
        event_type: str | None = None,
        minutes: int = 60,
        limit: int = 50,
        include_raw: bool = False,
    ) -> list[dict[str, Any]]:
        end = utc_now()
        start = end - timedelta(minutes=minutes)
        events = self._fetch_events(
            start,
            end=end,
            vendor=vendor,
            device_id=device_id,
            hostname=hostname,
            interface_name=interface_name,
            event_type=event_type,
            query=query,
            limit=limit,
        )
        _, context = self._build_entity_context(events, router_id_hint=device_id)
        raw_records = (
            self.repository.get_raw_records([event.raw_event_id for event in events if event.raw_event_id is not None])
            if include_raw
            else {}
        )
        payloads: list[dict[str, Any]] = []
        for event in events[:limit]:
            payload = event.as_dict()
            payload["message"] = self._excerpt(event.message)
            affected = self._primary_entity_for_event(event, context)
            if affected is not None:
                payload["affected_entity"] = self._event_observation_payload(affected, event)
            origin = self._router_origin_observation(event, context)
            if origin is not None:
                payload["origin_entity"] = self._event_observation_payload(origin, event)
            if include_raw and event.raw_event_id is not None and event.raw_event_id in raw_records:
                payload["raw_message_excerpt"] = self._excerpt(raw_records[event.raw_event_id].raw_message)
            payloads.append(payload)
        return payloads

    def explain_network_slowdown_context(self, lookback_minutes: int = 30) -> dict[str, Any]:
        now = utc_now()
        health = self.get_router_health(lookback_minutes, now=now)
        compare = self.compare_router_windows(lookback_minutes, now=now)
        wan = self.get_wan_status(minutes=lookback_minutes)
        dns_dhcp = self.get_dns_dhcp_issues(minutes=lookback_minutes)
        firewall = self.get_firewall_denies(minutes=lookback_minutes)

        possible_causes: list[str] = []
        if health["wan_down_count"] or health["pppoe_down_count"]:
            possible_causes.append("WAN or PPPoE instability was observed in the lookback window.")
        if health["dhcp_dns_issue_count"]:
            possible_causes.append("DHCP or DNS failures were observed, which can look like slowness from clients.")
        if health["nat_exhaustion_count"]:
            possible_causes.append("NAT exhaustion signals were observed, which can degrade new outbound flows.")
        if health["route_flap_count"]:
            possible_causes.append("Route flap activity was observed, which can cause intermittent reachability.")
        if health["high_cpu_count"] or health["high_memory_count"]:
            possible_causes.append("High CPU or memory events were observed on at least one router.")
        if firewall["trend"]["delta"] > 0:
            possible_causes.append("Firewall deny volume increased versus the previous matching window.")
        if not possible_causes:
            possible_causes.append("No dominant router-side symptom was observed in the normalized syslog window.")

        facts = [
            f"router_health_score={health['router_health_score']}",
            f"total_events={health['total_events']}",
            f"wan_down={health['wan_down_count']}",
            f"pppoe_down={health['pppoe_down_count']}",
            f"dhcp_dns_issue={health['dhcp_dns_issue_count']}",
            f"nat_exhaustion={health['nat_exhaustion_count']}",
            f"route_flap={health['route_flap_count']}",
            f"firewall_deny={health['firewall_deny_count']}",
            f"low_impact_event={health['low_impact_event_count']}",
        ]
        result = {
            "router_identity": health.get("router_identity") or wan.get("router_identity") or dns_dhcp.get("router_identity"),
            "router_health": health,
            "compare_windows": compare,
            "wan_status": wan,
            "dns_dhcp_issues": dns_dhcp,
            "firewall_denies": firewall,
            "top_affected_entities": health.get("top_affected_entities", []),
            "packet_drop_attribution": health.get("packet_drop_attribution"),
            "possible_causes": possible_causes,
            "fact_summary": facts,
        }
        return self._finalize_result(result)

    def _build_router_health(self, start: datetime, end: datetime, minutes: int) -> dict[str, Any]:
        events = self._fetch_events(start, end=end, limit=3000)
        issue_events = self._issue_analysis_events(events)
        router_identity, context = self._build_entity_context(issue_events)
        counts = Counter(event.event_type for event in issue_events)
        thresholds = self.config.health_score_thresholds
        weighted_penalty = sum(self._weighted_penalty(event) for event in issue_events)
        low_impact_events = [
            event for event in issue_events if self._is_low_impact_event(event)
        ]
        score = max(0, 100 - min(100, int(round(weighted_penalty))))
        low_observation = len(events) < int(thresholds.get("observation_floor", 8))
        if low_observation:
            score = min(score, int(thresholds.get("insufficient_data_ceiling", 70)))

        interface_flap_count = self._count_state_flaps(
            [
                event
                for event in issue_events
                if event.event_type in {EventType.INTERFACE_UP.value, EventType.INTERFACE_DOWN.value}
            ],
            EventType.INTERFACE_UP.value,
            EventType.INTERFACE_DOWN.value,
        )
        wan_flap_count = self._count_state_flaps(
            [
                event
                for event in issue_events
                if event.event_type in {EventType.WAN_UP.value, EventType.WAN_DOWN.value}
            ],
            EventType.WAN_UP.value,
            EventType.WAN_DOWN.value,
        )

        result = {
            "window": self._window(minutes, start, end),
            "router_identity": router_identity,
            "total_events": len(events),
            "insufficient_data": low_observation,
            "router_health_score": score,
            "health_score_penalty": round(weighted_penalty, 2),
            "low_impact_event_count": len(low_impact_events),
            "low_impact_event_counts_by_reason": dict(
                Counter(event.reason_code or "unspecified" for event in low_impact_events)
            ),
            "event_counts_by_type": dict(counts),
            "wan_up_count": counts.get(EventType.WAN_UP.value, 0),
            "wan_down_count": counts.get(EventType.WAN_DOWN.value, 0),
            "pppoe_up_count": counts.get(EventType.PPPOE_UP.value, 0),
            "pppoe_down_count": counts.get(EventType.PPPOE_DOWN.value, 0),
            "interface_flap_count": interface_flap_count,
            "wan_flap_count": wan_flap_count,
            "route_flap_count": counts.get(EventType.ROUTE_FLAP.value, 0),
            "dhcp_dns_issue_count": counts.get(EventType.DHCP_ISSUE.value, 0)
            + counts.get(EventType.DNS_ISSUE.value, 0),
            "nat_exhaustion_count": counts.get(EventType.NAT_EXHAUSTION.value, 0),
            "firewall_deny_count": counts.get(EventType.FIREWALL_DENY.value, 0),
            "packet_drop_count": counts.get(EventType.PACKET_DROP.value, 0),
            "high_cpu_count": counts.get(EventType.HIGH_CPU.value, 0),
            "high_memory_count": counts.get(EventType.HIGH_MEMORY.value, 0),
            "top_affected_entities": self._summarize_entities(issue_events, context),
            "top_affected_devices": self._rank_entities(issue_events, "device_id")[:10],
            "top_affected_devices_is_legacy": True,
            "top_affected_devices_legacy_note": LEGACY_DEVICE_FIELD_NOTE,
            "top_affected_interfaces": self._rank_entities(issue_events, "interface_name")[:10],
            "top_route_prefixes": self._counter_to_ranked(
                Counter(event.route_prefix for event in issue_events if event.route_prefix),
                "route_prefix",
                10,
            ),
            "packet_drop_attribution": self._build_packet_drop_attribution(issue_events, context),
            "firewall_deny_trend": self._trend_for_event_type(EventType.FIREWALL_DENY.value, minutes),
        }
        return self._finalize_result(result)

    def _fetch_events(
        self,
        start: datetime,
        *,
        end: datetime | None = None,
        vendor: str | None = None,
        device_id: str | None = None,
        hostname: str | None = None,
        interface_name: str | None = None,
        event_type: str | None = None,
        query: str = "",
        limit: int = 3000,
        severity: str | None = None,
    ) -> list[NormalizedEvent]:
        return self.repository.search_events(
            SearchFilters(
                since=start,
                until=end,
                vendor=vendor,
                device_id=device_id,
                hostname=hostname,
                interface_name=interface_name,
                event_type=event_type,
                severity=severity,
                query=query,
                limit=limit,
            )
        )

    def _issue_analysis_events(self, events: Iterable[NormalizedEvent]) -> list[NormalizedEvent]:
        return list(events)

    def _weighted_penalty(self, event: NormalizedEvent) -> float:
        if self._is_noise_event(event):
            return 0.0
        weights = self.config.health_score_thresholds.get("weights", {})
        weight = float(weights.get(event.event_type, 1))
        return weight * self._reason_code_multiplier(event)

    def _reason_code_multiplier(self, event: NormalizedEvent) -> float:
        multipliers = self.config.health_score_thresholds.get("reason_code_multipliers", {})
        multiplier = float(multipliers.get(event.reason_code, 1.0))
        return max(0.0, multiplier)

    def _is_low_impact_event(self, event: NormalizedEvent) -> bool:
        return not self._is_noise_event(event) and self._reason_code_multiplier(event) < 1.0

    @staticmethod
    def _is_noise_event(event: NormalizedEvent) -> bool:
        if event.event_type == EventType.UNKNOWN_ROUTER_EVENT.value and bool(
            event.reason_code and event.reason_code.startswith("noise:")
        ):
            return True
        return event.event_type == EventType.CONFIG_CHANGE.value and bool(
            event.reason_code and event.reason_code.startswith("logging_host_")
        )

    def _rank_entities(
        self,
        events: Iterable[NormalizedEvent],
        attribute: str,
        top_n: int = 10,
    ) -> list[dict[str, Any]]:
        scores: dict[str, float] = defaultdict(float)
        counts: Counter[str] = Counter()
        for event in events:
            key = getattr(event, attribute, None)
            if not key or self._is_noise_event(event):
                continue
            scores[key] += self._weighted_penalty(event)
            counts[key] += 1
        ranked = sorted(scores.items(), key=lambda item: (-item[1], -counts[item[0]], item[0]))
        return [
            {
                attribute: key,
                "events": counts[key],
                "score": int(round(score)),
            }
            for key, score in ranked[:top_n]
        ]

    @staticmethod
    def _counter_to_ranked(counter: Counter[str | None], key_name: str, top_n: int = 10) -> list[dict[str, Any]]:
        return [
            {key_name: key, "count": count}
            for key, count in counter.most_common(top_n)
            if key is not None
        ]

    @staticmethod
    def _count_state_flaps(
        events: list[NormalizedEvent],
        up_event_type: str,
        down_event_type: str,
    ) -> int:
        grouped: dict[tuple[str, str], list[str]] = defaultdict(list)
        for event in sorted(events, key=lambda item: item.ts):
            device_id = event.device_id or event.hostname or event.mgmt_ip or "unknown"
            interface_name = event.interface_name or "unknown"
            grouped[(device_id, interface_name)].append(event.event_type)
        flap_count = 0
        for states in grouped.values():
            previous: str | None = None
            changes = 0
            for state in states:
                if state not in {up_event_type, down_event_type}:
                    continue
                if previous is None:
                    previous = state
                    continue
                if state != previous:
                    changes += 1
                    previous = state
            if changes:
                flap_count += changes
        return flap_count

    def _trend_for_event_type(
        self,
        event_type: str,
        minutes: int,
        *,
        device_id: str | None = None,
    ) -> dict[str, int]:
        end = utc_now()
        current_start = end - timedelta(minutes=minutes)
        previous_end = current_start
        previous_start = previous_end - timedelta(minutes=minutes)
        current_count = len(
            self._fetch_events(current_start, end=end, device_id=device_id, event_type=event_type, limit=3000)
        )
        previous_count = len(
            self._fetch_events(
                previous_start,
                end=previous_end,
                device_id=device_id,
                event_type=event_type,
                limit=3000,
            )
        )
        return {
            "current": current_count,
            "previous": previous_count,
            "delta": current_count - previous_count,
        }

    def _build_entity_context(
        self,
        events: list[NormalizedEvent],
        *,
        router_id_hint: str | None = None,
    ) -> tuple[dict[str, Any] | None, EntityContext]:
        device_metadata = {item.device_id: item for item in self.repository.list_device_metadata()}
        interface_metadata = {
            (item.device_id, item.interface_name): item for item in self.repository.list_interface_metadata()
        }
        router_identity = self._resolve_router_identity(events, device_metadata, router_id_hint=router_id_hint)
        context = EntityContext(
            router_identity_id=router_identity["id"] if router_identity is not None else None,
            device_metadata=device_metadata,
            interface_metadata=interface_metadata,
        )
        return router_identity, context

    def _resolve_router_identity(
        self,
        events: list[NormalizedEvent],
        device_metadata: dict[str, DeviceMetadata],
        *,
        router_id_hint: str | None = None,
    ) -> dict[str, Any] | None:
        if router_id_hint:
            return {
                "id": router_id_hint,
                "role": "router",
                "label": self._router_label(router_id_hint, None, device_metadata),
            }

        candidates: list[str] = []
        for event in events:
            entity_id = event.device_id or event.hostname or event.mgmt_ip
            if not entity_id:
                continue
            if entity_id in device_metadata or event.hostname or event.mgmt_ip:
                candidates.append(entity_id)
                continue
            if event.event_type != EventType.UNKNOWN_ROUTER_EVENT.value:
                candidates.append(entity_id)

        unique_candidates = {candidate for candidate in candidates if candidate}
        if len(unique_candidates) != 1:
            return None
        entity_id = next(iter(unique_candidates))
        return {
            "id": entity_id,
            "role": "router",
            "label": self._router_label(entity_id, None, device_metadata),
        }

    def _summarize_entities(
        self,
        events: Iterable[NormalizedEvent],
        context: EntityContext,
        *,
        top_n: int = 10,
        selector: Callable[[NormalizedEvent, EntityContext], EntityObservation | None] | None = None,
    ) -> list[dict[str, Any]]:
        observe = selector or self._primary_entity_for_event
        scores: dict[tuple[str, str], float] = defaultdict(float)
        counts: Counter[tuple[str, str]] = Counter()
        confidence_sums: defaultdict[tuple[str, str], float] = defaultdict(float)
        labels: dict[tuple[str, str], str] = {}
        router_self: dict[tuple[str, str], bool] = {}
        ambiguous: dict[tuple[str, str], bool] = {}
        evidence_map: dict[tuple[str, str], list[str]] = defaultdict(list)

        for event in events:
            if self._is_noise_event(event):
                continue
            observation = observe(event, context)
            if observation is None:
                continue
            key = (observation.entity_role, observation.entity_id)
            counts[key] += 1
            scores[key] += self._weighted_penalty(event)
            confidence_sums[key] += observation.role_confidence
            labels[key] = observation.label
            router_self[key] = observation.is_router_self
            ambiguous[key] = ambiguous.get(key, False) or observation.is_ambiguous
            for item in observation.evidence:
                if item not in evidence_map[key]:
                    evidence_map[key].append(item)

        ranked = sorted(
            scores.items(),
            key=lambda item: (
                -item[1],
                -counts[item[0]],
                ENTITY_ROLE_ORDER.get(item[0][0], 99),
                item[0][1],
            ),
        )
        payloads: list[dict[str, Any]] = []
        for (role, entity_id), score in ranked[:top_n]:
            average_confidence = confidence_sums[(role, entity_id)] / counts[(role, entity_id)]
            payloads.append(
                {
                    "entity_id": entity_id,
                    "entity_role": role,
                    "label": labels[(role, entity_id)],
                    "is_router_self": router_self[(role, entity_id)],
                    "event_count": counts[(role, entity_id)],
                    "score": int(round(score)),
                    "role_confidence": round(min(average_confidence, 0.99), 2),
                    "is_ambiguous": ambiguous[(role, entity_id)] or role == "unknown" or average_confidence < 0.8,
                    "evidence": evidence_map[(role, entity_id)][:3],
                }
            )
        return payloads

    def _build_packet_drop_attribution(
        self,
        events: Iterable[NormalizedEvent],
        context: EntityContext,
    ) -> dict[str, Any]:
        packet_events = [
            event
            for event in events
            if event.event_type == EventType.PACKET_DROP.value and not self._is_noise_event(event)
        ]
        by_entity_role = {role: 0 for role in PACKET_DROP_ROLES}
        for event in packet_events:
            observation = self._packet_drop_observation(event, context)
            role = observation.entity_role if observation is not None else "unknown"
            by_entity_role[role] += 1
        top_entities = self._summarize_entities(
            packet_events,
            context,
            top_n=5,
            selector=self._packet_drop_observation,
        )
        dominant_role = top_entities[0]["entity_role"] if top_entities else None
        return {
            "total_packet_drops": len(packet_events),
            "by_entity_role": by_entity_role,
            "dominant_entity_role": dominant_role,
            "top_affected_entities": top_entities,
            "interpretation_hint": self._packet_drop_interpretation_hint(len(packet_events), dominant_role),
        }

    def _primary_entity_for_event(
        self,
        event: NormalizedEvent,
        context: EntityContext,
    ) -> EntityObservation | None:
        if event.event_type in ROUTER_SELF_EVENT_TYPES:
            observation = self._router_origin_observation(
                event,
                context,
                confidence=0.98,
                evidence=(
                    "events originated from router-side telemetry",
                    "event type directly describes router state or resources",
                ),
            )
            return observation or self._unknown_observation(
                event,
                evidence=("router-side event lacked a reliable router identifier",),
            )

        if event.event_type in GATEWAY_EVENT_TYPES:
            observation = self._gateway_path_observation(event, context)
            return observation or self._router_origin_observation(
                event,
                context,
                confidence=0.84,
                evidence=("gateway-path event fell back to the router-origin identifier",),
            )

        if event.event_type in {EventType.INTERFACE_UP.value, EventType.INTERFACE_DOWN.value}:
            observation = self._interface_like_observation(
                event,
                context,
                default_role="interface",
                evidence=("interface state change was observed in router telemetry",),
            )
            return observation or self._unknown_observation(
                event,
                evidence=("interface state event lacked a stable interface identifier",),
            )

        if event.event_type in {EventType.DHCP_ISSUE.value, EventType.DNS_ISSUE.value}:
            if event.interface_name and self._is_gateway_interface(event.interface_name):
                observation = self._gateway_path_observation(event, context)
                if observation is not None:
                    return observation
            observation = self._interface_like_observation(
                event,
                context,
                default_role="interface",
                evidence=("DHCP/DNS issue was scoped to a specific router interface",),
            )
            return observation or self._unknown_observation(
                event,
                evidence=("DHCP/DNS issue lacked enough context to classify the affected entity",),
            )

        if event.event_type == EventType.PACKET_DROP.value:
            observation = self._packet_drop_observation(event, context)
            return observation or self._unknown_observation(
                event,
                evidence=("packet-drop telemetry did not identify router, path, interface, or client unambiguously",),
            )

        if event.event_type == EventType.FIREWALL_DENY.value:
            observation = self._firewall_deny_observation(event, context)
            return observation or self._unknown_observation(
                event,
                evidence=("firewall deny telemetry lacked enough context to classify the affected entity",),
            )

        if event.event_type == EventType.UNKNOWN_ROUTER_EVENT.value:
            return self._unknown_observation(
                event,
                evidence=("only an opaque identifier was available for this event",),
            )

        observation = self._router_origin_observation(
            event,
            context,
            confidence=0.86,
            evidence=("router-origin telemetry provided the only stable identifier",),
        )
        return observation or self._unknown_observation(
            event,
            evidence=("the event lacked enough context to classify the affected entity",),
        )

    def _client_device_observation(
        self,
        event: NormalizedEvent,
    ) -> EntityObservation | None:
        client_candidate = self._client_device_candidate(event)
        if client_candidate is None:
            return None
        client_ip, confidence, evidence = client_candidate
        return EntityObservation(
            entity_id=client_ip,
            entity_role="client_device",
            label=client_ip,
            is_router_self=False,
            role_confidence=confidence,
            is_ambiguous=confidence < 0.8,
            evidence=(evidence,),
        )

    def _packet_drop_observation(
        self,
        event: NormalizedEvent,
        context: EntityContext,
    ) -> EntityObservation | None:
        if event.interface_name and self._is_access_point_interface(event.interface_name):
            return self._interface_like_observation(
                event,
                context,
                default_role="access_point",
                evidence=("packet drops were observed on a Wi-Fi/AP/radio-style interface",),
                confidence=0.95,
            )
        if event.interface_name and self._is_gateway_interface(event.interface_name):
            return self._gateway_path_observation(
                event,
                context,
                confidence=0.93,
                evidence=("packet drops were observed on a WAN, PPP, dialer, or tunnel path",),
            )

        client_observation = self._client_device_observation(event)
        if client_observation is not None:
            return client_observation

        if event.interface_name:
            return self._interface_like_observation(
                event,
                context,
                default_role="interface",
                evidence=("packet drops were observed on a router-side interface",),
                confidence=0.88,
            )

        return self._router_origin_observation(
            event,
            context,
            confidence=0.62,
            evidence=("packet-drop telemetry exposed only the router-origin identifier",),
        )

    def _firewall_deny_observation(
        self,
        event: NormalizedEvent,
        context: EntityContext,
    ) -> EntityObservation | None:
        if event.interface_name and self._is_access_point_interface(event.interface_name):
            return self._interface_like_observation(
                event,
                context,
                default_role="access_point",
                evidence=("firewall denies were observed on a Wi-Fi/AP/radio-style interface",),
                confidence=0.94,
            )
        if event.interface_name and self._is_gateway_interface(event.interface_name):
            return self._gateway_path_observation(
                event,
                context,
                confidence=0.9,
                evidence=("firewall denies were observed on a WAN or tunnel-facing path",),
            )

        client_observation = self._client_device_observation(event)
        if client_observation is not None:
            return client_observation

        if event.interface_name:
            return self._interface_like_observation(
                event,
                context,
                default_role="interface",
                evidence=("firewall denies were scoped to a router-side interface",),
                confidence=0.85,
            )

        return None

    def _gateway_path_observation(
        self,
        event: NormalizedEvent,
        context: EntityContext,
        *,
        confidence: float = 0.96,
        evidence: tuple[str, ...] | None = None,
    ) -> EntityObservation | None:
        if event.route_prefix or event.next_hop:
            entity_id = event.route_prefix or event.next_hop
            if event.route_prefix and event.next_hop:
                entity_id = f"{event.route_prefix}@{event.next_hop}"
            label = self._gateway_label(event)
            evidence_items = list(evidence or ())
            if event.route_prefix:
                evidence_items.append("route prefix came from routing telemetry")
            if event.next_hop:
                evidence_items.append("next hop came from routing telemetry")
            return EntityObservation(
                entity_id=entity_id,
                entity_role="gateway_path",
                label=label,
                is_router_self=False,
                role_confidence=confidence,
                is_ambiguous=False,
                evidence=tuple(evidence_items[:3]),
            )

        if not event.interface_name:
            return None
        if not self._is_gateway_interface(event.interface_name):
            return None

        entity_id = self._scoped_entity_id(event, event.interface_name, "gateway_path")
        label = self._gateway_label(event)
        evidence_items = list(evidence or ())
        evidence_items.append("WAN, PPP, dialer, or tunnel interface indicated infrastructure-side impact")
        return EntityObservation(
            entity_id=entity_id,
            entity_role="gateway_path",
            label=label,
            is_router_self=False,
            role_confidence=confidence,
            is_ambiguous=False,
            evidence=tuple(evidence_items[:3]),
        )

    def _interface_like_observation(
        self,
        event: NormalizedEvent,
        context: EntityContext,
        *,
        default_role: str,
        evidence: tuple[str, ...],
        confidence: float = 0.94,
    ) -> EntityObservation | None:
        if not event.interface_name:
            return None
        role = default_role
        if self._is_access_point_interface(event.interface_name):
            role = "access_point"
        entity_id = self._scoped_entity_id(event, event.interface_name)
        label = self._interface_label(event, context, role=role)
        return EntityObservation(
            entity_id=entity_id,
            entity_role=role,
            label=label,
            is_router_self=False,
            role_confidence=confidence,
            is_ambiguous=False,
            evidence=evidence,
        )

    def _router_origin_observation(
        self,
        event: NormalizedEvent,
        context: EntityContext,
        *,
        confidence: float = 0.96,
        evidence: tuple[str, ...] | None = None,
    ) -> EntityObservation | None:
        entity_id = event.device_id or event.hostname or event.mgmt_ip
        if not entity_id:
            return None
        if (
            entity_id not in context.device_metadata
            and event.hostname is None
            and event.mgmt_ip is None
            and event.event_type == EventType.UNKNOWN_ROUTER_EVENT.value
        ):
            return None
        evidence_items = list(evidence or ())
        if entity_id in context.device_metadata:
            evidence_items.append("identifier matched router inventory")
            confidence = max(confidence, 0.98)
        if event.hostname:
            evidence_items.append("events originated from router-side telemetry")
        elif event.mgmt_ip:
            evidence_items.append("management IP came from router-origin telemetry")
        return EntityObservation(
            entity_id=entity_id,
            entity_role="router",
            label=self._router_label(entity_id, event, context.device_metadata),
            is_router_self=context.router_identity_id is not None and entity_id == context.router_identity_id,
            role_confidence=confidence,
            is_ambiguous=confidence < 0.8,
            evidence=tuple(evidence_items[:3]),
        )

    def _unknown_observation(
        self,
        event: NormalizedEvent,
        *,
        evidence: tuple[str, ...],
    ) -> EntityObservation | None:
        entity_id = (
            event.device_id
            or event.interface_name
            or event.route_prefix
            or event.next_hop
            or event.src_ip
            or event.dst_ip
        )
        if not entity_id:
            return None
        return EntityObservation(
            entity_id=entity_id,
            entity_role="unknown",
            label=entity_id,
            is_router_self=False,
            role_confidence=0.35,
            is_ambiguous=True,
            evidence=evidence,
        )

    def _client_device_candidate(self, event: NormalizedEvent) -> tuple[str, float, str] | None:
        if event.src_ip and event.src_ip != event.mgmt_ip and self._is_private_or_shared_ip(event.src_ip):
            if event.interface_name and not self._is_gateway_interface(event.interface_name):
                return (
                    event.src_ip,
                    0.91,
                    "a LAN-side private IP repeated in packet or deny telemetry",
                )
            if event.dst_ip and not self._is_private_or_shared_ip(event.dst_ip):
                return (
                    event.src_ip,
                    0.83,
                    "one local private IP stood out against non-local traffic",
                )
        if event.dst_ip and event.dst_ip != event.mgmt_ip and self._is_private_or_shared_ip(event.dst_ip):
            if event.interface_name and not self._is_gateway_interface(event.interface_name):
                return (
                    event.dst_ip,
                    0.86,
                    "a LAN-side private destination IP repeated in packet or deny telemetry",
                )
        return None

    def _finalize_result(self, result: dict[str, Any]) -> dict[str, Any]:
        hint = self._interpretation_hint(result)
        result["interpretation_hint"] = hint
        result["summary_for_llm"] = hint
        return result

    def _interpretation_hint(self, payload: dict[str, Any]) -> str:
        lead = self._entity_interpretation_lead(
            payload.get("top_affected_entities", []),
            payload.get("router_identity"),
        )
        if payload.get("insufficient_data"):
            return self._join_sentences(
                lead,
                "Observation volume is low, so the score is capped below perfect even if issue counts are light.",
            )

        observations: list[str] = []
        if payload.get("status") == "down":
            observations.append("WAN status is down in the current window")
        elif payload.get("status") == "unstable":
            observations.append("WAN status is unstable in the current window")
        if payload.get("current_state") == "down":
            observations.append("the interface is currently down")
        if payload.get("wan_down_count") or payload.get("pppoe_down_count"):
            observations.append("WAN instability was observed")
        if payload.get("route_flap_count") or payload.get("total_flaps"):
            observations.append("gateway-path route flaps were observed")
        if payload.get("dhcp_dns_issue_count") or payload.get("total_issues"):
            observations.append("DHCP or DNS issues were observed")
        if payload.get("nat_exhaustion_count"):
            observations.append("NAT exhaustion was observed")
        if payload.get("high_cpu_count") or payload.get("high_memory_count"):
            observations.append("router resource pressure was observed")
        if payload.get("firewall_deny_count") and payload.get("firewall_deny_trend", {}).get("delta", 0) > 0:
            observations.append("firewall deny volume increased versus the previous window")
        if payload.get("low_impact_event_count"):
            observations.append(
                f"{payload['low_impact_event_count']} events use low-impact reason-code scoring"
            )
        packet_drop = payload.get("packet_drop_attribution")
        if packet_drop and packet_drop.get("total_packet_drops", 0):
            dominant_role = packet_drop.get("dominant_entity_role")
            if dominant_role:
                observations.append(
                    f"packet drops are mainly attributed to {self._role_display_phrase(dominant_role)}"
                )

        if not observations:
            return lead or "No dominant router-side symptom is visible in the current normalized syslog window."
        return self._join_sentences(lead, "Observed signals: " + ", ".join(observations[:3]) + ".")

    def _entity_interpretation_lead(
        self,
        top_affected_entities: list[dict[str, Any]],
        router_identity: dict[str, Any] | None,
    ) -> str:
        if not top_affected_entities:
            if router_identity is not None:
                return "The payload includes an explicit router identity for router-self comparisons."
            return ""
        dominant = top_affected_entities[0]
        role = dominant["entity_role"]
        if dominant["is_ambiguous"] or role == "unknown":
            return "The role of the dominant affected identifier is ambiguous."
        if role == "router" and dominant["is_router_self"]:
            return "The dominant affected entity is the router itself, not a client device."
        if role == "client_device":
            return "The dominant affected entity is a client device."
        if role in {"gateway_path", "interface", "access_point"}:
            return "The dominant affected entity is infrastructure-side but not confirmed as router-self."
        if role == "router":
            return "The dominant affected entity is a router or monitored infrastructure node, not a client device."
        return "The dominant affected entity is explicitly typed in top_affected_entities."

    def _packet_drop_interpretation_hint(
        self,
        total_packet_drops: int,
        dominant_role: str | None,
    ) -> str:
        if total_packet_drops == 0:
            return "No packet-drop events were observed in the current window."
        if dominant_role == "router":
            return "Most packet drops are attributed to the router itself."
        if dominant_role == "gateway_path":
            return "Most packet drops are attributed to the WAN or gateway path."
        if dominant_role == "interface":
            return "Most packet drops are attributed to a LAN or router interface."
        if dominant_role == "access_point":
            return "Most packet drops are attributed to a Wi-Fi, AP, or radio segment."
        if dominant_role == "client_device":
            return "Most packet drops are attributed to a client device."
        return "Packet drops were observed, but the affected role remains ambiguous."

    def _event_brief(
        self,
        event: NormalizedEvent,
        context: EntityContext | None = None,
    ) -> dict[str, Any]:
        payload = {
            "ts": event.ts.isoformat(),
            "vendor": event.vendor,
            "device_id": event.device_id,
            "hostname": event.hostname,
            "interface_name": event.interface_name,
            "src_ip": event.src_ip,
            "dst_ip": event.dst_ip,
            "route_prefix": event.route_prefix,
            "event_type": event.event_type,
            "severity": event.severity,
            "reason_code": event.reason_code,
            "message": self._excerpt(event.message),
        }
        if context is not None:
            observation = self._primary_entity_for_event(event, context)
            if observation is not None:
                payload["affected_entity"] = self._event_observation_payload(
                    observation,
                    event,
                )
            origin = self._router_origin_observation(event, context)
            if origin is not None:
                payload["origin_entity"] = self._event_observation_payload(
                    origin,
                    event,
                )
        return payload

    def _event_observation_payload(
        self,
        observation: EntityObservation,
        event: NormalizedEvent,
    ) -> dict[str, Any]:
        return self._observation_payload(
            observation,
            event_count=1,
            score=int(round(self._weighted_penalty(event))),
        )

    def _observation_payload(
        self,
        observation: EntityObservation,
        *,
        event_count: int,
        score: int,
    ) -> dict[str, Any]:
        return {
            "entity_id": observation.entity_id,
            "entity_role": observation.entity_role,
            "label": observation.label,
            "is_router_self": observation.is_router_self,
            "event_count": event_count,
            "score": score,
            "role_confidence": round(observation.role_confidence, 2),
            "is_ambiguous": observation.is_ambiguous,
            "evidence": list(observation.evidence),
        }

    def _router_label(
        self,
        entity_id: str,
        event: NormalizedEvent | None,
        device_metadata: dict[str, DeviceMetadata],
    ) -> str:
        metadata = device_metadata.get(entity_id)
        if metadata is not None:
            return metadata.notes or metadata.hostname or metadata.device_id
        if event is not None and event.hostname:
            return event.hostname
        return entity_id

    def _interface_label(
        self,
        event: NormalizedEvent,
        context: EntityContext,
        *,
        role: str,
    ) -> str:
        router_label = None
        router_id = event.device_id or event.hostname
        if router_id:
            router_label = self._router_label(router_id, event, context.device_metadata)
        if role == "access_point":
            prefix = f"AP/radio {event.interface_name}"
        else:
            prefix = f"Interface {event.interface_name}"
        return f"{prefix} on {router_label}" if router_label else prefix

    def _gateway_label(self, event: NormalizedEvent) -> str:
        if event.route_prefix and event.next_hop:
            return f"Route {event.route_prefix} via {event.next_hop}"
        if event.route_prefix:
            return f"Route {event.route_prefix}"
        if event.next_hop:
            return f"Gateway path via {event.next_hop}"
        if event.interface_name:
            return f"Gateway path via {event.interface_name}"
        return "Gateway path"

    def _scoped_entity_id(
        self,
        event: NormalizedEvent,
        leaf_identifier: str,
        suffix: str | None = None,
    ) -> str:
        router_id = event.device_id or event.hostname
        if router_id and suffix:
            return f"{router_id}:{leaf_identifier}:{suffix}"
        if router_id:
            return f"{router_id}:{leaf_identifier}"
        if suffix:
            return f"{leaf_identifier}:{suffix}"
        return leaf_identifier

    @staticmethod
    def _is_gateway_interface(interface_name: str) -> bool:
        lowered = interface_name.lower()
        return lowered.startswith(("wan", "pp", "dialer", "tunnel", "atm")) or "wan" in lowered

    @staticmethod
    def _is_access_point_interface(interface_name: str) -> bool:
        lowered = interface_name.lower()
        return any(token in lowered for token in ("wifi", "wlan", "radio", "ssid", "vap", "ath", "ap"))

    @staticmethod
    def _is_private_or_shared_ip(value: str) -> bool:
        try:
            parsed = ipaddress.ip_address(value)
        except ValueError:
            return False
        if parsed.is_private or parsed.is_loopback or parsed.is_link_local:
            return True
        if parsed.version == 4 and parsed in ipaddress.ip_network("100.64.0.0/10"):
            return True
        return False

    @staticmethod
    def _role_display_phrase(role: str) -> str:
        return {
            "router": "the router itself",
            "gateway_path": "the WAN or gateway path",
            "interface": "a LAN or router interface",
            "access_point": "a Wi-Fi, AP, or radio segment",
            "client_device": "a client device",
            "unknown": "an unknown role",
        }.get(role, role)

    @staticmethod
    def _join_sentences(*parts: str) -> str:
        return " ".join(part.strip() for part in parts if part and part.strip())

    def _excerpt(self, value: str, limit: int | None = None) -> str:
        max_length = limit or self.config.raw_excerpt_chars
        if len(value) <= max_length:
            return value
        return value[: max_length - 3] + "..."

    @staticmethod
    def _window(minutes: int, start: datetime, end: datetime) -> dict[str, Any]:
        return {
            "lookback_minutes": minutes,
            "start": start.isoformat(),
            "end": end.isoformat(),
        }
