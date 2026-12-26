# router-diagnostics-mcp

[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

`router-diagnostics-mcp` is a Python MCP server for operational diagnostics
over router, gateway, and edge-device syslog.

It receives UDP syslog, preserves raw records, normalizes router-relevant
events, stores them in SQLite, and exposes LLM-friendly diagnostics over
`stdio` and HTTP MCP.

## Status

This repository is usable today as a practical router diagnostics MCP server.

What it is:

- An external MCP server for router and gateway operational data
- Focused on fact-centered diagnostics rather than Wi-Fi telemetry
- A parser-driven pipeline with Cisco-first and generic fallback coverage
- A raw-plus-normalized storage design that keeps parser failures observable
- Usable over `stdio` for local integrations and HTTP MCP for remote access
- Yamaha support is planned; in-repo Yamaha parser work should still be treated
  as in-progress rather than supported coverage

What it is not:

- A router configuration manager or controller
- A full SIEM, packet capture platform, or analytics warehouse
- A raw syslog export API for dumping large message bodies
- A complete parser for every vendor and firmware variant

## Background and Goals

The goal is to help an LLM answer questions such as:

- Is the current slowness likely router-side?
- Did the WAN actually flap?
- Are PPPoE, DHCP, or DNS failures showing up?
- Is NAT exhaustion happening?
- Which interface is flapping the most?
- Are firewall denies or packet drops increasing?
- Is route churn rising?
- Does one router show unusually high CPU or memory pressure?

The project is intentionally router-focused. It does not try to reuse
Wi-Fi-specific event models.

## Highlights

- `get_router_health` for a compact health score plus issue counts, explicit
  `router_identity`, and role-aware `top_affected_entities`
- `compare_router_windows` for current-vs-previous deltas
- `get_wan_status` for WAN / PPPoE / DHCP / DNS symptom checks
- `get_interface_status` for flap, drop, and deny summaries around one interface
- `get_route_flaps`, `get_firewall_denies`, and `get_dns_dhcp_issues` for
  symptom-specific drilldown
- `explain_network_slowdown_context` for a higher-level router-side slowdown view
- Role-aware MCP payloads that make router, gateway-path, interface, AP, client,
  and unknown entities explicit for LLM consumers
- MCP resources for latest health, config, devices, interfaces, and parser inventory
- MCP prompts that guide an LLM toward a useful tool order
- A deploy path built around SSH, `rsync`, and systemd system services

## Vendor Coverage

Supported today:

- Cisco
- Generic fallback parser

Planned next:

- Yamaha

`vendor_detection.py` includes Yamaha-oriented detection and the repository
contains Yamaha parser work, but Yamaha is not yet described here as supported
public coverage. If vendor detection fails, the message is still stored and
passed through the generic parser path.

Cisco coverage currently includes common families such as:

- `%LINEPROTO-*` and `%LINK-*`, including `Line protocol on Interface` variants
- `%PPPOE-*` and `%DIALER-*`
- `%DHCP-*`
- `%DNS-*`
- `%ROUTING-*`
- `%DUAL-5-NBRCHANGE`
- `%NAT-*`
- `%SEC-*-IPACCESSLOGP`
- `%DROP-*`
- `%FW-6-DROP_PKT`
- `%IP-3-LOOPPAK`
- `%CRYPTO-4-RECVD_PKT_INV_SPI`, `%CRYPTO-4-PKT_REPLAY_ERR`, and
  `%CRYPTO-4-RECVD_PKT_MAC_ERR`
- `%SYS-*` including `CONFIG_I`, `LOGGINGHOST_STARTSTOP`, and
  `PRIVCFG_ENCRYPT_SUCCESS`
- Sequence-prefixed Cisco messages with a hostname and an optional four-digit
  year before the wall-clock time. A leading `.` or `*` on the month is
  accepted with or without a hostname. Forwarded messages retain the outer RFC 3164
  hostname when the Cisco sequence has no hostname of its own.

Yamaha support is planned. The repository already includes Yamaha parser and
fixture work to support that roadmap, but the public support target for now is
Cisco plus the generic fallback path.

## Unhandled and Ambiguous Events

- Raw syslog is preserved even when parsing fails
- Unknown or ambiguous events are stored as `unknown_router_event`
- Unknown events remain queryable for future parser work
- Operationally noisy logging-host changes are normalized as `config_change`
  and kept low-impact in health scoring
- MCP responses avoid returning large raw dumps; when requested, raw text is
  returned only as short excerpts

## Getting Started

Create a virtual environment and install the package locally:

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install --upgrade pip setuptools wheel
pip install -e .
```

Then run the installed entrypoint:

```bash
router-diagnostics-mcp --help
```

Or:

```bash
python -m router_diagnostics_mcp --help
```

## Configuration

The server is configured primarily through environment variables.

Ingest and storage:

- `SYSLOG_TIMESTAMP_TIMEZONE`
- `DB_PATH`
- `RAW_SYSLOG_ARCHIVE_PATH`
- `SYSLOG_RETENTION_DAYS`
- `RAW_SYSLOG_ARCHIVE_MAX_BYTES`
- `RAW_SYSLOG_ARCHIVE_BACKUP_COUNT`
- `SAMPLE_LOG_ROOTS`

Behavior defaults:

- `DEFAULT_LOOKBACK_MINUTES`
- `ENABLE_VENDOR_AUTO_DETECT`
- `ENABLE_DEV_TOOLS`
- `RAW_EXCERPT_CHARS`
- `HEALTH_SCORE_THRESHOLDS`

Syslog timestamps with JST, UTC, GMT, Z or a numeric offset (e.g. +0900 or
+09:00) take precedence over `SYSLOG_TIMESTAMP_TIMEZONE`. Set this fallback
to the router's IANA timezone (e.g. `Asia/Tokyo`) for missing or unrecognized
zones. It defaults to UTC. The parser uses the supplied four-digit year or
infers the nearest year to receipt in the source timezone. Normalized events
store UTC timestamps with up to six fractional digits.

### Syslog retention and archive rotation

The default `SYSLOG_RETENTION_DAYS=180` keeps six months of raw records and
their normalized events in SQLite. The repo-managed systemd installer enables a
persistent daily timer that deletes expired rows in small batches. Set the value
to `0` to disable database retention. Device and interface metadata is retained.

The raw JSONL archive rotates by size. Defaults are 50 MiB per file and 12
rotated files (`RAW_SYSLOG_ARCHIVE_MAX_BYTES` and
`RAW_SYSLOG_ARCHIVE_BACKUP_COUNT`), for a nominal upper bound of about 650 MiB
including the active file. A single oversized syslog record may exceed the
per-file limit. Rotated files are named `raw_syslog.jsonl.1`, `.2`, and so on;
they are not compressed. Rotation starts when the service starts and before an
append that would exceed the size limit. An oversized pre-existing active file
is preserved as one rotated generation, so it may temporarily exceed the nominal
bound until it ages out. If archival fails, ingestion continues and a warning
is written to the service journal.

Transport and network settings:

- `ROUTER_DIAGNOSTICS_MCP_TRANSPORT`
- `ENABLE_HTTP_MCP`
- `SYSLOG_UDP_HOST`
- `SYSLOG_UDP_PORT`
- `MCP_HTTP_HOST`
- `MCP_HTTP_PORT`
- `MCP_HTTP_AUTH_TOKEN`
- `MCP_HTTP_ALLOWED_ORIGINS`

`ROUTER_DIAGNOSTICS_MCP_TRANSPORT` is consumed by `scripts/run_server.sh` and
the repo-managed systemd flow. Direct CLI usage uses `--transport`.

Published examples in this repository use TEST-NET addresses such as
`192.0.2.10` and generic install roots such as `/opt/router-diagnostics-mcp`.
Replace them with the actual values used in your environment.

## Quick Start

### Local `stdio`

```bash
source .venv/bin/activate
python -m router_diagnostics_mcp --transport stdio --no-receiver
```

### Local HTTP MCP plus UDP syslog receiver

```bash
source .venv/bin/activate
ENABLE_HTTP_MCP=true \
SYSLOG_UDP_HOST=127.0.0.1 \
DB_PATH=$PWD/router_diagnostics.db \
python -m router_diagnostics_mcp \
  --transport both \
  --http-host 127.0.0.1 \
  --http-port 8765
```

### Fixture-oriented local reproduction

```bash
source .venv/bin/activate
ENABLE_HTTP_MCP=true \
ENABLE_DEV_TOOLS=true \
DB_PATH=$PWD/router_diagnostics.db \
python -m router_diagnostics_mcp \
  --transport http \
  --http-host 127.0.0.1 \
  --http-port 8765 \
  --no-receiver
```

With that server running, use `ingest_sample_logs` against files under
`tests/fixtures/`.

For local development, prefer `--no-receiver` or set `SYSLOG_UDP_HOST=127.0.0.1`.
Use `SYSLOG_UDP_HOST=0.0.0.0` only when network devices need to send syslog to
this host and the port exposure is intentional.

## Syslog Sender Examples

Cisco:

```text
logging host 192.0.2.10 transport udp port 5514
logging trap informational
service timestamps log datetime msec
```

Yamaha (planned):

```text
syslog host 192.0.2.10
syslog notice on
```

## Codex / MCP Client Examples

### `stdio` configuration

```json
{
  "mcpServers": {
    "router-diagnostics-mcp": {
      "command": "/absolute/path/to/.venv/bin/python",
      "args": ["-m", "router_diagnostics_mcp", "--transport", "stdio", "--no-receiver"]
    }
  }
}
```

### HTTP MCP endpoint

```text
http://127.0.0.1:8765/mcp
```

When exposing the HTTP endpoint beyond localhost, set `MCP_HTTP_HOST=0.0.0.0`
only behind a firewall or reverse proxy, and use `MCP_HTTP_AUTH_TOKEN` unless
you intentionally accept unauthenticated LAN access.

## Public Surface

The primary public surface is the MCP server itself.

### Tools

- `get_router_health`
- `compare_router_windows`
- `get_wan_status`
- `get_interface_status`
- `get_route_flaps`
- `get_looping_packets`
- `get_firewall_denies`
- `get_dns_dhcp_issues`
- `search_router_events`
- `ingest_sample_logs` when `ENABLE_DEV_TOOLS=true`
- `explain_network_slowdown_context`

`get_looping_packets` compares two consecutive windows of Cisco IOS
`%IP-3-LOOPPAK` headers. Pass `minutes` (1–10080, default 60) and optionally
`device_id`. Each window reports headers, matched and unmatched counts,
and the top ten sources, source ports and paths by packet count. Paths include
source, destination, IP protocol number, destination port, ingress, next hop
and egress. The newest 5,000 headers per window are considered. If either
window is truncated, `count_delta` is null. Differences reflect observed logs
and may include gaps in reception.

The tool checks the next four consecutive raw records at query time for
IPv4 packet details, path, options and traceback, with the same sender and
hostname, consecutive Cisco sequence numbers and nondecreasing receipt times
within two seconds. Missing, interleaved or unsupported groups remain unmatched.
This works on retained history without rewriting raw records or changing
unknown events, health scores or drop counts. No traceback text is returned.

Health, WAN, interface, route-flap, DNS/DHCP, and slowdown-context payloads
now include explicit entity-role metadata such as `router_identity`,
`top_affected_entities`, `role_confidence`, `is_ambiguous`, and packet-drop
attribution. Legacy device-only fields remain for compatibility but are marked
as legacy in the payload.

### Resources

- `router://health/latest`
- `router://config`
- `router://devices`
- `router://interfaces`
- `router://parsers`

### Prompts

- `diagnose_router_issue(question, lookback_minutes=30)`
- `investigate_wan_instability(device_id=None, lookback_minutes=60)`
- `investigate_interface_problem(interface_name, device_id=None, lookback_minutes=60)`

## Health Score

The health score is a 0-100 heuristic, not a promise of end-user experience.

- WAN down, PPPoE down, NAT exhaustion, route flap, and resource pressure are
  weighted more heavily than routine changes
- Config changes and noisy categories stay visible but intentionally lighter
- Low observation volume does not automatically score as perfect
- Firewall denies remain observable without dominating the score on their own
- Routine Cisco TCP state drops such as stray, retransmitted, RST, and SYN
  window mismatches remain counted and attributed but use a small reason-code
  multiplier; security-relevant and otherwise unclassified packet drops keep
  the full packet-drop weight
- `HEALTH_SCORE_THRESHOLDS.reason_code_multipliers` can tune exact normalized
  `reason_code` values without changing parser output

## Repository Layout

- `src/router_diagnostics_mcp/server.py`: CLI entrypoint, MCP transports, and
  JSON-RPC handling
- `src/router_diagnostics_mcp/service.py`: ingest, parse, store, and analytics
  orchestration
- `src/router_diagnostics_mcp/analytics.py`: health score and diagnostic summaries
- `src/router_diagnostics_mcp/storage.py`: SQLite repository and query layer
- `src/router_diagnostics_mcp/vendor_detection.py`: vendor classification
- `src/router_diagnostics_mcp/receiver.py`: UDP syslog listener
- `src/router_diagnostics_mcp/parsers/`: Cisco and generic parsers, plus
  Yamaha work-in-progress parser code
- `src/router_diagnostics_mcp/mcp/`: tool, resource, and prompt definitions
- `tests/`: parser, analytics, storage, and transport tests
- `tests/fixtures/`: Cisco and generic sample logs, plus Yamaha work-in-progress
  fixtures
- `scripts/deploy_remote.sh`: SSH / `rsync` deployment helper
- `scripts/install_systemd_service.sh`: install or update a systemd unit from
  the repository templates
- `scripts/run_server.sh`: wrapper used by systemd to launch the installed venv
- `deploy/systemd/`: systemd unit, daily retention timer, and environment file templates

## Development

Run the test suite:

```bash
source .venv/bin/activate
python -m unittest discover -s tests -v
```

Check import-time compilation:

```bash
source .venv/bin/activate
python -m compileall src/router_diagnostics_mcp tests
```

Check deployment script syntax:

```bash
bash -n scripts/deploy_remote.sh
bash -n scripts/install_systemd_service.sh
```

Check the CLI surface:

```bash
source .venv/bin/activate
python -m router_diagnostics_mcp --help
```

For documentation-only changes, use judgment about which commands are necessary.

## Remote Deployment

[`scripts/deploy_remote.sh`](scripts/deploy_remote.sh) syncs the repository to
a remote host with `rsync`, creates a virtualenv when needed, installs the
package, streams a rendered environment file over SSH, and can install or
update the systemd unit and daily retention timer from this repository before
enabling and restarting them.

Example:

```bash
scripts/deploy_remote.sh \
  --host ubuntu@example.com \
  --target-dir /opt/router-diagnostics-mcp \
  --service router-diagnostics-mcp
```

Dry-run example:

```bash
scripts/deploy_remote.sh \
  --host ubuntu@example.com \
  --target-dir /opt/router-diagnostics-mcp \
  --dry-run
```

Deploy without touching systemd:

```bash
scripts/deploy_remote.sh \
  --host ubuntu@example.com \
  --target-dir /opt/router-diagnostics-mcp \
  --no-service
```

The deployment installs these assets from the repo:

- `deploy/systemd/router-diagnostics-mcp.service.template`
- `deploy/systemd/router-diagnostics-mcp-retention.service.template`
- `deploy/systemd/router-diagnostics-mcp-retention.timer`
- `deploy/systemd/router-diagnostics-mcp.env.example`

By default the system service environment file path is:

- `/etc/router-diagnostics-mcp/router-diagnostics-mcp.env`

The example environment template keeps HTTP on loopback but leaves UDP syslog on
`0.0.0.0` so routers can send logs from the network. Change `SYSLOG_UDP_HOST`
to `127.0.0.1` when you only want local ingestion.

Deployment preserves `SYSLOG_TIMESTAMP_TIMEZONE` from `--env-file` and defaults
to `UTC` when the setting is absent. To override it, pass the router's IANA
timezone explicitly:

```bash
scripts/deploy_remote.sh \
  --host ubuntu@example.com \
  --target-dir /opt/router-diagnostics-mcp \
  --syslog-timestamp-timezone Asia/Tokyo
```

You can also register systemd directly on a host where the repo is already present:

```bash
scripts/install_systemd_service.sh \
  --service router-diagnostics-mcp \
  --target-dir /opt/router-diagnostics-mcp
```

The generated unit ultimately launches this repo-managed wrapper:

```bash
/opt/router-diagnostics-mcp/scripts/run_server.sh
```

That wrapper defaults to `http` transport unless the environment file overrides
it. The supported deployment target is a systemd system service, not a user
service.

Operational notes:

- System service installation requires root or passwordless `sudo` because the
  installer is designed for non-interactive execution
- Root is not allowed as the systemd `User=` account; run remote deploys with a
  non-root SSH user and let the scripts use `sudo` only for systemd writes
- The deploy helper syncs directly into `--target-dir`; it does not create
  `releases/` directories or a `current` symlink
- The deploy helper preserves SQLite files, raw JSONL archives and numbered
  rotated archive generations, the service environment file, and local build
  artifacts in the target directory

## Known Limitations

- Parser coverage is practical rather than exhaustive for every firmware variation
- Yamaha support is planned but not yet part of the supported public surface
- Syslog ingestion is currently UDP-only; TCP and TLS syslog are not yet implemented
- The generic parser is intentionally conservative
- Raw syslog is stored, but MCP responses do not expose large raw dumps
- Existing normalized rows are not automatically backfilled after parser changes

## Validation Notes

The repository includes:

- Unit tests for parsers, analytics, storage, and MCP behavior
- HTTP and `stdio` transport smoke coverage in the Python test suite
- Shell-parse validation for deployment and systemd scripts
- Fixture-based Cisco and generic verification paths, plus Yamaha work-in-progress
  verification assets

## License

This project is licensed under the MIT License. See [LICENSE](LICENSE).
