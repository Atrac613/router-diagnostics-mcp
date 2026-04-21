from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable


PromptRenderer = Callable[[dict[str, Any]], dict[str, Any]]


@dataclass(slots=True)
class PromptDefinition:
    name: str
    description: str
    arguments: list[dict[str, Any]]
    renderer: PromptRenderer

    def as_mcp_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "description": self.description,
            "arguments": self.arguments,
        }


def build_prompt_definitions() -> list[PromptDefinition]:
    return [
        PromptDefinition(
            name="diagnose_router_issue",
            description="Guide an LLM through the best tool order for a general router or gateway issue.",
            arguments=[
                {"name": "question", "required": True},
                {"name": "lookback_minutes", "required": False},
            ],
            renderer=_diagnose_router_issue_prompt,
        ),
        PromptDefinition(
            name="investigate_wan_instability",
            description="Guide an LLM through a WAN or PPPoE instability investigation.",
            arguments=[
                {"name": "device_id", "required": False},
                {"name": "lookback_minutes", "required": False},
            ],
            renderer=_investigate_wan_instability_prompt,
        ),
        PromptDefinition(
            name="investigate_interface_problem",
            description="Guide an LLM through an interface-focused router investigation.",
            arguments=[
                {"name": "interface_name", "required": True},
                {"name": "device_id", "required": False},
                {"name": "lookback_minutes", "required": False},
            ],
            renderer=_investigate_interface_problem_prompt,
        ),
    ]


def _diagnose_router_issue_prompt(arguments: dict[str, Any]) -> dict[str, Any]:
    question = arguments["question"]
    lookback = int(arguments.get("lookback_minutes", 30))
    text = f"""
You are diagnosing a router or gateway issue.
User question: {question}
Lookback window: {lookback} minutes.

Recommended tool order:
1. Call `get_router_health` with `minutes={lookback}` to establish the broad symptom shape.
2. Call `compare_router_windows` with `window_minutes={max(5, lookback // 2)}` to see whether the problem is rising or falling.
3. Call `explain_network_slowdown_context` if the question is about "the network feels slow" or a broad degradation.
4. If WAN or PPPoE issues are suspected, call `get_wan_status`.
5. If one interface stands out, call `get_interface_status`.
6. Use `get_route_flaps`, `get_firewall_denies`, or `get_dns_dhcp_issues` to deepen the dominant symptom.
7. Use `search_router_events` only to pull a short list of confirming examples, not to dump large raw syslog bodies.

Keep conclusions fact-centered and separate router symptoms from possible upstream ISP issues.
""".strip()
    return _prompt_response(text)


def _investigate_wan_instability_prompt(arguments: dict[str, Any]) -> dict[str, Any]:
    device_id = arguments.get("device_id", "all devices")
    lookback = int(arguments.get("lookback_minutes", 60))
    text = f"""
Investigate WAN instability for `{device_id}` over the last {lookback} minutes.

Suggested sequence:
1. Call `get_wan_status` with the provided `device_id` and `minutes={lookback}`.
2. Review WAN up/down, PPPoE up/down, DHCP issue, and DNS issue counts.
3. Call `compare_router_windows` if you need to see whether the WAN symptom is accelerating.
4. Call `get_dns_dhcp_issues` if DHCP or DNS failures dominate.
5. Call `search_router_events` for a short list of recent WAN-related normalized examples.

Favor statements like "PPPoE down events were observed" or "DNS forwarder timeouts increased" over speculative root-cause claims.
""".strip()
    return _prompt_response(text)


def _investigate_interface_problem_prompt(arguments: dict[str, Any]) -> dict[str, Any]:
    interface_name = arguments["interface_name"]
    device_id = arguments.get("device_id", "all devices")
    lookback = int(arguments.get("lookback_minutes", 60))
    text = f"""
Investigate router interface `{interface_name}` on `{device_id}` over the last {lookback} minutes.

Suggested sequence:
1. Call `get_interface_status` with `interface_name="{interface_name}"`, the optional `device_id`, and `minutes={lookback}`.
2. Review flap count, packet drops, firewall denies, and current inferred state.
3. If the interface is WAN-facing, also call `get_wan_status`.
4. If route churn might be related, call `get_route_flaps`.
5. Use `search_router_events` with the same interface to confirm a few recent normalized examples.

Note whether the issue is isolated to one interface or part of a wider device-level pattern.
""".strip()
    return _prompt_response(text)


def _prompt_response(text: str) -> dict[str, Any]:
    return {
        "description": "Router diagnostics workflow prompt",
        "messages": [
            {
                "role": "user",
                "content": {
                    "type": "text",
                    "text": text,
                },
            }
        ],
    }
