from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable

from ..service import RouterDiagnosticsService


ResourceReader = Callable[[], Any]


@dataclass(slots=True)
class ResourceDefinition:
    uri: str
    name: str
    description: str
    mime_type: str
    reader: ResourceReader

    def as_mcp_dict(self) -> dict[str, Any]:
        return {
            "uri": self.uri,
            "name": self.name,
            "description": self.description,
            "mimeType": self.mime_type,
        }


def build_resource_definitions(service: RouterDiagnosticsService) -> list[ResourceDefinition]:
    return [
        ResourceDefinition(
            uri="router://health/latest",
            name="Latest Router Health",
            description="Latest router health summary using the default lookback window.",
            mime_type="application/json",
            reader=lambda: service.get_router_health(),
        ),
        ResourceDefinition(
            uri="router://config",
            name="Router MCP Config",
            description="Runtime configuration such as ports, DB path, score thresholds, and supported vendors.",
            mime_type="application/json",
            reader=lambda: service.config.as_dict(),
        ),
        ResourceDefinition(
            uri="router://devices",
            name="Router Device Metadata",
            description="Known router or gateway metadata gathered from normalized syslog.",
            mime_type="application/json",
            reader=service.list_device_metadata,
        ),
        ResourceDefinition(
            uri="router://interfaces",
            name="Router Interface Metadata",
            description="Known interface metadata gathered from normalized syslog.",
            mime_type="application/json",
            reader=service.list_interface_metadata,
        ),
        ResourceDefinition(
            uri="router://parsers",
            name="Router Parser Inventory",
            description="Active parser plugins and their supported vendor identity.",
            mime_type="application/json",
            reader=service.parser_inventory,
        ),
    ]
