from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable

from ..service import RouterDiagnosticsService


ToolHandler = Callable[[dict[str, Any]], dict[str, Any]]


@dataclass(slots=True)
class ToolDefinition:
    name: str
    description: str
    input_schema: dict[str, Any]
    handler: ToolHandler

    def as_mcp_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "description": self.description,
            "inputSchema": self.input_schema,
        }


def build_tool_definitions(service: RouterDiagnosticsService) -> list[ToolDefinition]:
    tools = [
        ToolDefinition(
            name="get_router_health",
            description="Return router health facts for the most recent N minutes, including explicit entity roles, router_identity when known, and role-aware packet-drop attribution.",
            input_schema=_schema({"minutes": {"type": "integer", "default": 5, "minimum": 1}}),
            handler=lambda args: service.get_router_health(args.get("minutes", 5)),
        ),
        ToolDefinition(
            name="compare_router_windows",
            description="Compare the current and previous router health windows.",
            input_schema=_schema(
                {"window_minutes": {"type": "integer", "default": 5, "minimum": 1}}
            ),
            handler=lambda args: service.compare_router_windows(args.get("window_minutes", 5)),
        ),
        ToolDefinition(
            name="get_wan_status",
            description="Inspect WAN and PPPoE stability for one router or the whole fleet with explicit gateway-path and entity-role metadata.",
            input_schema=_schema(
                {
                    "device_id": {"type": "string"},
                    "minutes": {"type": "integer", "default": 60, "minimum": 1},
                }
            ),
            handler=lambda args: service.get_wan_status(args.get("device_id"), args.get("minutes", 60)),
        ),
        ToolDefinition(
            name="get_interface_status",
            description="Inspect state transitions and drops around a specific interface with explicit entity roles and packet-drop attribution.",
            input_schema=_schema(
                {
                    "interface_name": {"type": "string"},
                    "device_id": {"type": "string"},
                    "minutes": {"type": "integer", "default": 60, "minimum": 1},
                },
                required=["interface_name"],
            ),
            handler=lambda args: service.get_interface_status(
                args["interface_name"],
                args.get("device_id"),
                args.get("minutes", 60),
            ),
        ),
        ToolDefinition(
            name="get_looping_packets",
            description="Compare consecutive Cisco LOOPPAK windows with top sources and forwarding paths.",
            input_schema=_schema({
                "device_id": {"type": "string"},
                "minutes": {"type": "integer", "default": 60, "minimum": 1, "maximum": 10080},
            }),
            handler=lambda args: service.get_looping_packets(args.get("minutes", 60), args.get("device_id")),
        ),
        ToolDefinition(
            name="get_route_flaps",
            description="Summarize recent route flap activity with explicit gateway-path entities and router identity when known.",
            input_schema=_schema(
                {
                    "device_id": {"type": "string"},
                    "minutes": {"type": "integer", "default": 60, "minimum": 1},
                    "top_n": {"type": "integer", "default": 10, "minimum": 1, "maximum": 100},
                }
            ),
            handler=lambda args: service.get_route_flaps(
                args.get("minutes", 60),
                args.get("device_id"),
                args.get("top_n", 10),
            ),
        ),
        ToolDefinition(
            name="get_firewall_denies",
            description="Summarize recent firewall deny activity and trend.",
            input_schema=_schema(
                {
                    "device_id": {"type": "string"},
                    "minutes": {"type": "integer", "default": 60, "minimum": 1},
                    "top_n": {"type": "integer", "default": 10, "minimum": 1, "maximum": 100},
                }
            ),
            handler=lambda args: service.get_firewall_denies(
                args.get("minutes", 60),
                args.get("device_id"),
                args.get("top_n", 10),
            ),
        ),
        ToolDefinition(
            name="get_dns_dhcp_issues",
            description="Summarize recent DHCP and DNS issues with explicit entity roles instead of device-only attribution.",
            input_schema=_schema(
                {
                    "device_id": {"type": "string"},
                    "minutes": {"type": "integer", "default": 60, "minimum": 1},
                    "top_n": {"type": "integer", "default": 10, "minimum": 1, "maximum": 100},
                }
            ),
            handler=lambda args: service.get_dns_dhcp_issues(
                args.get("minutes", 60),
                args.get("device_id"),
                args.get("top_n", 10),
            ),
        ),
        ToolDefinition(
            name="search_router_events",
            description="Search normalized router events. Raw content, when requested, is returned only as short excerpts.",
            input_schema=_schema(
                {
                    "query": {"type": "string", "default": ""},
                    "vendor": {"type": "string"},
                    "device_id": {"type": "string"},
                    "hostname": {"type": "string"},
                    "interface_name": {"type": "string"},
                    "event_type": {"type": "string"},
                    "minutes": {"type": "integer", "default": 60, "minimum": 1},
                    "limit": {"type": "integer", "default": 50, "minimum": 1, "maximum": 200},
                    "include_raw": {"type": "boolean", "default": False},
                }
            ),
            handler=lambda args: service.search_router_events(
                query=args.get("query", ""),
                vendor=args.get("vendor"),
                device_id=args.get("device_id"),
                hostname=args.get("hostname"),
                interface_name=args.get("interface_name"),
                event_type=args.get("event_type"),
                minutes=args.get("minutes", 60),
                limit=args.get("limit", 50),
                include_raw=args.get("include_raw", False),
            ),
        ),
        ToolDefinition(
            name="explain_network_slowdown_context",
            description="Bundle router-side facts for answering whether slowness points at the router, a gateway path, an interface, or a client device using explicit entity-role metadata.",
            input_schema=_schema(
                {"lookback_minutes": {"type": "integer", "default": 30, "minimum": 1}}
            ),
            handler=lambda args: service.explain_network_slowdown_context(
                args.get("lookback_minutes", 30)
            ),
        ),
    ]
    if service.config.enable_dev_tools:
        tools.append(
            ToolDefinition(
                name="ingest_sample_logs",
                description="Developer-focused tool to ingest Cisco, Yamaha, or generic sample logs from configured sample roots.",
                input_schema=_schema(
                    {
                        "file_path": {"type": "string"},
                        "vendor": {"type": "string"},
                    },
                    required=["file_path"],
                ),
                handler=lambda args: service.ingest_sample_logs(args["file_path"], args.get("vendor")),
            )
        )
    return tools


def _schema(properties: dict[str, Any], required: list[str] | None = None) -> dict[str, Any]:
    return {
        "type": "object",
        "properties": properties,
        "required": required or [],
        "additionalProperties": False,
    }
