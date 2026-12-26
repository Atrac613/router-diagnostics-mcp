from __future__ import annotations

from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from enum import Enum
from typing import Any


class Vendor(str, Enum):
    CISCO = "cisco"
    YAMAHA = "yamaha"
    UNKNOWN = "unknown"


class EventType(str, Enum):
    INTERFACE_UP = "interface_up"
    INTERFACE_DOWN = "interface_down"
    WAN_UP = "wan_up"
    WAN_DOWN = "wan_down"
    PPPOE_UP = "pppoe_up"
    PPPOE_DOWN = "pppoe_down"
    DHCP_ISSUE = "dhcp_issue"
    DNS_ISSUE = "dns_issue"
    ROUTE_CHANGE = "route_change"
    ROUTE_FLAP = "route_flap"
    NAT_EXHAUSTION = "nat_exhaustion"
    PACKET_DROP = "packet_drop"
    FIREWALL_DENY = "firewall_deny"
    HIGH_CPU = "high_cpu"
    HIGH_MEMORY = "high_memory"
    DEVICE_BOOT = "device_boot"
    DEVICE_DOWN = "device_down"
    CONFIG_CHANGE = "config_change"
    UNKNOWN_ROUTER_EVENT = "unknown_router_event"


class ParseStatus(str, Enum):
    RECEIVED = "received"
    PARSED = "parsed"
    UNKNOWN_EVENT = "unknown_event"
    FAILED = "failed"


class Severity(str, Enum):
    DEBUG = "debug"
    INFO = "info"
    NOTICE = "notice"
    WARNING = "warning"
    ERROR = "error"
    CRITICAL = "critical"


@dataclass(slots=True)
class RawSyslogRecord:
    id: int | None
    received_at: datetime
    sender_ip: str
    raw_message: str
    vendor_guess: str
    parse_status: str
    parse_error: str | None = None

    def as_dict(self) -> dict[str, Any]:
        payload = asdict(self)
        payload["received_at"] = self.received_at.isoformat()
        return payload


@dataclass(slots=True)
class NormalizedEvent:
    ts: datetime
    vendor: str
    device_id: str | None
    hostname: str | None
    mgmt_ip: str | None
    interface_name: str | None
    interface_alias: str | None
    src_ip: str | None
    dst_ip: str | None
    protocol: str | None
    route_prefix: str | None
    next_hop: str | None
    event_type: str
    severity: str
    reason_code: str | None
    message: str
    raw_event_id: int | None
    parser_version: str
    id: int | None = None

    def as_dict(self) -> dict[str, Any]:
        payload = asdict(self)
        payload["ts"] = self.ts.isoformat()
        return payload


@dataclass(slots=True)
class ParseOutcome:
    status: ParseStatus
    event: NormalizedEvent | None
    error: str | None = None


@dataclass(slots=True)
class DeviceMetadata:
    device_id: str
    vendor: str
    hostname: str | None = None
    mgmt_ip: str | None = None
    model: str | None = None
    notes: str | None = None
    last_seen: str | None = None

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class InterfaceMetadata:
    device_id: str
    interface_name: str
    interface_alias: str | None = None
    description: str | None = None
    admin_state: str | None = None
    oper_state: str | None = None
    last_seen: str | None = None

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class SearchFilters:
    since: datetime
    until: datetime | None = None
    vendor: str | None = None
    device_id: str | None = None
    hostname: str | None = None
    mgmt_ip: str | None = None
    interface_name: str | None = None
    event_type: str | None = None
    severity: str | None = None
    query: str = ""
    limit: int = 50
    reason_code: str | None = None


def utc_now() -> datetime:
    return datetime.now(tz=UTC)
