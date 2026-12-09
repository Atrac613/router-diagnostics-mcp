from __future__ import annotations

import json
import os
from dataclasses import asdict, dataclass, field
from datetime import tzinfo
from pathlib import Path
from typing import Any
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError


DEFAULT_HEALTH_SCORE_THRESHOLDS: dict[str, Any] = {
    "observation_floor": 8,
    "insufficient_data_ceiling": 70,
    "issue_trigger_count": 2,
    "weights": {
        "interface_down": 6,
        "wan_down": 18,
        "pppoe_down": 14,
        "dhcp_issue": 8,
        "dns_issue": 7,
        "route_change": 2,
        "route_flap": 10,
        "nat_exhaustion": 16,
        "packet_drop": 4,
        "firewall_deny": 2,
        "high_cpu": 12,
        "high_memory": 10,
        "device_boot": 1,
        "device_down": 18,
        "config_change": 1,
        "unknown_router_event": 1,
    },
    "reason_code_multipliers": {
        "fw_drop:stray_segment": 0.05,
        "fw_drop:retransmitted_segment_with_invalid_flags": 0.05,
        "fw_drop:rst_inside_current_window": 0.05,
        "fw_drop:syn_inside_current_window": 0.05,
    },
}

PROJECT_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_SAMPLE_LOG_ROOTS: tuple[Path, ...] = (PROJECT_ROOT / "tests" / "fixtures",)


@dataclass(slots=True)
class AppConfig:
    syslog_udp_host: str = "0.0.0.0"
    syslog_udp_port: int = 5514
    syslog_timestamp_timezone: str = "UTC"
    db_path: Path = Path("router_diagnostics.db")
    raw_syslog_archive_path: Path | None = None
    syslog_retention_days: int = 180
    raw_syslog_archive_max_bytes: int = 50 * 1024 * 1024
    raw_syslog_archive_backup_count: int = 12
    sample_log_roots: tuple[Path, ...] = field(default_factory=lambda: DEFAULT_SAMPLE_LOG_ROOTS)
    enable_dev_tools: bool = False
    enable_http_mcp: bool = False
    mcp_http_host: str = "127.0.0.1"
    mcp_http_port: int = 8765
    mcp_http_auth_token: str | None = None
    mcp_http_allowed_origins: tuple[str, ...] = ()
    default_lookback_minutes: int = 30
    health_score_thresholds: dict[str, Any] = field(
        default_factory=lambda: dict(DEFAULT_HEALTH_SCORE_THRESHOLDS)
    )
    enable_vendor_auto_detect: bool = True
    supported_vendors: tuple[str, ...] = ("cisco", "yamaha", "generic")
    raw_excerpt_chars: int = 240

    def __post_init__(self) -> None:
        if self.syslog_retention_days < 0:
            raise ValueError("SYSLOG_RETENTION_DAYS must be zero or greater")
        if self.raw_syslog_archive_max_bytes <= 0:
            raise ValueError("RAW_SYSLOG_ARCHIVE_MAX_BYTES must be greater than zero")
        if self.raw_syslog_archive_backup_count < 0:
            raise ValueError("RAW_SYSLOG_ARCHIVE_BACKUP_COUNT must be zero or greater")

    @classmethod
    def from_env(cls) -> "AppConfig":
        raw_thresholds = os.getenv("HEALTH_SCORE_THRESHOLDS", "").strip()
        thresholds = dict(DEFAULT_HEALTH_SCORE_THRESHOLDS)
        if raw_thresholds:
            loaded = json.loads(raw_thresholds)
            thresholds = _deep_merge_dicts(thresholds, loaded)
        return cls(
            syslog_udp_host=os.getenv("SYSLOG_UDP_HOST", "0.0.0.0"),
            syslog_udp_port=int(os.getenv("SYSLOG_UDP_PORT", "5514")),
            syslog_timestamp_timezone=os.getenv("SYSLOG_TIMESTAMP_TIMEZONE", "UTC"),
            db_path=Path(os.getenv("DB_PATH", "router_diagnostics.db")),
            raw_syslog_archive_path=_optional_path_env("RAW_SYSLOG_ARCHIVE_PATH"),
            syslog_retention_days=int(os.getenv("SYSLOG_RETENTION_DAYS", "180")),
            raw_syslog_archive_max_bytes=int(
                os.getenv("RAW_SYSLOG_ARCHIVE_MAX_BYTES", str(50 * 1024 * 1024))
            ),
            raw_syslog_archive_backup_count=int(
                os.getenv("RAW_SYSLOG_ARCHIVE_BACKUP_COUNT", "12")
            ),
            sample_log_roots=_path_list_env("SAMPLE_LOG_ROOTS", DEFAULT_SAMPLE_LOG_ROOTS),
            enable_dev_tools=_env_bool("ENABLE_DEV_TOOLS", False),
            enable_http_mcp=_env_bool("ENABLE_HTTP_MCP", False),
            mcp_http_host=os.getenv("MCP_HTTP_HOST", "127.0.0.1"),
            mcp_http_port=int(os.getenv("MCP_HTTP_PORT", "8765")),
            mcp_http_auth_token=_optional_str_env("MCP_HTTP_AUTH_TOKEN"),
            mcp_http_allowed_origins=_csv_env("MCP_HTTP_ALLOWED_ORIGINS"),
            default_lookback_minutes=int(os.getenv("DEFAULT_LOOKBACK_MINUTES", "30")),
            health_score_thresholds=thresholds,
            enable_vendor_auto_detect=_env_bool("ENABLE_VENDOR_AUTO_DETECT", True),
            raw_excerpt_chars=int(os.getenv("RAW_EXCERPT_CHARS", "240")),
        )

    def as_dict(self) -> dict[str, Any]:
        payload = asdict(self)
        payload["db_path"] = str(self.db_path)
        payload["raw_syslog_archive_path"] = (
            str(self.raw_syslog_archive_path) if self.raw_syslog_archive_path else None
        )
        payload["sample_log_roots"] = [str(path) for path in self.sample_log_roots]
        payload["mcp_http_auth_token_configured"] = self.mcp_http_auth_token is not None
        payload["mcp_http_allowed_origins"] = list(self.mcp_http_allowed_origins)
        payload.pop("mcp_http_auth_token", None)
        return payload

    @property
    def syslog_timestamp_tzinfo(self) -> tzinfo:
        try:
            return ZoneInfo(self.syslog_timestamp_timezone)
        except ZoneInfoNotFoundError as exc:
            raise ValueError(
                f"invalid SYSLOG_TIMESTAMP_TIMEZONE: {self.syslog_timestamp_timezone}"
            ) from exc


def _env_bool(name: str, default: bool) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _optional_path_env(name: str) -> Path | None:
    raw = os.getenv(name)
    if raw is None:
        return None
    value = raw.strip()
    return Path(value) if value else None


def _optional_str_env(name: str) -> str | None:
    raw = os.getenv(name)
    if raw is None:
        return None
    value = raw.strip()
    return value or None


def _path_list_env(name: str, default: tuple[Path, ...]) -> tuple[Path, ...]:
    raw = os.getenv(name)
    if raw is None:
        return default
    values = tuple(
        Path(part.strip()).expanduser()
        for part in raw.split(os.pathsep)
        if part.strip()
    )
    return values or default


def _csv_env(name: str) -> tuple[str, ...]:
    raw = os.getenv(name)
    if raw is None:
        return ()
    return tuple(part.strip() for part in raw.split(",") if part.strip())


def _deep_merge_dicts(base: dict[str, Any], override: dict[str, Any]) -> dict[str, Any]:
    merged: dict[str, Any] = dict(base)
    for key, value in override.items():
        if isinstance(value, dict) and isinstance(merged.get(key), dict):
            merged[key] = _deep_merge_dicts(merged[key], value)
        else:
            merged[key] = value
    return merged
