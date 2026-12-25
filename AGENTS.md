# AGENTS.md

## Project Summary

`router-diagnostics-mcp` is a Python MCP server for operational diagnostics
over router, gateway, and edge-device syslog.

Its job is to ingest syslog, preserve raw records, normalize router-relevant
events, and expose fact-centered MCP tools for LLM clients.

This repository intentionally does not include:

- Router-side plugins, agents, or config-management workflows
- Full raw syslog export endpoints
- A full SIEM, packet capture platform, or analytics warehouse
- Complete parser coverage for every firmware variant from every vendor

When making changes, prefer a practical operations-first mindset:

- Keep ingestion resilient even when parsing is incomplete
- Keep raw and normalized storage separate
- Preserve unknown events instead of dropping them
- Prefer small, readable interfaces over framework-heavy abstractions
- Keep MCP behavior standard-oriented and easy to integrate

## Repository Layout

- `src/router_diagnostics_mcp/server.py`: CLI entrypoint, JSON-RPC handling,
  and MCP transports
- `src/router_diagnostics_mcp/service.py`: ingest, parse, store, and analytics
  orchestration
- `src/router_diagnostics_mcp/analytics.py`: health score and diagnostic summaries
- `src/router_diagnostics_mcp/storage.py`: SQLite repository and query layer
- `src/router_diagnostics_mcp/retention.py`: daily job that deletes expired raw
  records and their normalized events
- `src/router_diagnostics_mcp/vendor_detection.py`: vendor classification
- `src/router_diagnostics_mcp/receiver.py`: UDP syslog listener
- `src/router_diagnostics_mcp/parsers/`: Cisco and generic parsers, plus Yamaha
  work-in-progress parser code
- `src/router_diagnostics_mcp/mcp/`: tools, resources, and prompts
- `tests/`: parser, analytics, storage, and MCP transport tests
- `tests/fixtures/`: sample Cisco and generic logs, plus Yamaha work-in-progress
  fixtures
- `scripts/deploy_remote.sh`: SSH / `rsync` deployment helper
- `scripts/install_systemd_service.sh`: install or update repo-managed systemd units
- `scripts/run_server.sh`: wrapper entrypoint used by systemd
- `deploy/systemd/`: systemd unit, daily retention timer, and environment templates

## Working Agreements

- Keep the project Python 3.11+ and standard-library-first
- Preserve the repository abstraction so storage can move beyond SQLite later
- Do not let parser failures block raw syslog ingestion
- Keep unknown events queryable and visible for future parser work
- Keep raw syslog storage and normalized event storage distinct
- When adding parser rules, prefer precise vendor-specific regexes over vague
  generic heuristics
- When parser or analytics behavior changes, update tests and `README.md`
- When deployment behavior changes, update the scripts and deployment
  documentation together
- Treat HTTP exposure beyond localhost as an operational decision that should
  remain explicit in configuration

## Coding Guidelines

- Follow modern Python with explicit type hints
- Prefer small helpers and clear dataclasses over deep abstraction
- Keep comments brief and high signal
- Avoid dependencies unless they materially simplify maintenance
- Keep MCP-facing code thin; put diagnostics behavior in testable service code
- Favor operational clarity over cleverness

## Parser Guidance

- Treat vendor syslog formats as unstable and firmware-specific
- Normalize only when the event meaning is sufficiently clear
- If meaning is ambiguous, keep the event as `unknown_router_event`
- Keep the original raw message available in storage, but do not expose large
  raw dumps through MCP
- Use `reason_code` for compact diagnostic context that survives aggregation
- If an event is operationally noisy but still worth preserving, keep it
  visible while minimizing its health-score impact

## Analytics Guidance

- Health score is a heuristic, not a promise of end-user experience
- Low observation volume should not automatically score as perfect
- WAN failures, NAT exhaustion, route flaps, and resource pressure should carry
  more weight than routine config changes
- Firewall denies and other noisy categories should remain observable without
  dominating the score
- Keep interpretation hints short and observational rather than speculative

## Validation

Run these commands before finishing a non-trivial change:

```bash
source .venv/bin/activate
python -m unittest discover -s tests -v
python -m compileall src/router_diagnostics_mcp tests
bash -n scripts/deploy_remote.sh
bash -n scripts/install_systemd_service.sh
python -m router_diagnostics_mcp --help
```

For transport or deployment changes, also use judgment about whether a manual
HTTP / `stdio` smoke check is warranted.

For documentation-only changes, use judgment about which commands are necessary.

## Automation and CI

There is no repository CI workflow committed at the moment.

If CI is added later, keep it aligned with the same local checks used here:

```bash
source .venv/bin/activate
python -m unittest discover -s tests -v
python -m compileall src/router_diagnostics_mcp tests
bash -n scripts/deploy_remote.sh
bash -n scripts/install_systemd_service.sh
python -m router_diagnostics_mcp --help
```

## Commit Messages

Write Git commit messages in English using a modern Conventional Commits style.

Preferred format:

```text
type(scope): short imperative summary
```

Examples:

```text
feat(parser): normalize Cisco route flap syslog families
fix(analytics): reduce scoring impact for noisy config changes
test(mcp): cover HTTP transport behavior
docs(readme): reorganize setup and deployment guidance
chore(repo): align repo documentation with zeek-mcp style
```

Guidelines:

- Use English only
- Keep the subject concise and specific
- Use the imperative mood
- Do not end the subject with a period
- Prefer lowercase type names such as `feat`, `fix`, `docs`, `refactor`,
  `test`, and `chore`
- Add a scope when it improves readability

## Change Checklist

Before wrapping up, quickly confirm:

- Raw syslog ingestion still works even when parsing changes
- Unknown events are preserved where normalization is uncertain
- Tests cover the affected parser, analytics, storage, or transport behavior
- `README.md` still matches the public surface and operational guidance
- MCP responses stay parseable by standard-oriented clients
- The commit message follows the English Conventional Commits format

## Release and Deployment Notes

- Keep `README.md` accurate for both `stdio` and HTTP MCP usage
- Keep `scripts/deploy_remote.sh` aligned with the expected remote bootstrap flow
- Keep `scripts/install_systemd_service.sh` and `deploy/systemd/` aligned with
  the documented systemd setup flow
- The supported deployment target is a systemd system service, not a user service
- Keep the default `EnvironmentFile` path at `/etc/<service>/<service>.env`
- Do not reintroduce a `current` symlink or `releases/` layout unless there is
  a strong operational reason
- Before shipping deployment-related changes, ensure the deploy script still
  supports dry-run inspection, repo-managed systemd installation, and clear
  failure modes for non-interactive sudo
