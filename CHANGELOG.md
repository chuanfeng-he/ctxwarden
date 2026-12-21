# Changelog

All notable changes to `ctxwarden` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.1] - 2026-12-21

### Added
- **GitHub Code Scanning & OpenAI Codex PR Triage**: Added native OASIS SARIF v2.1.0 upload workflow and automated Codex PR verification support.

### Fixed
- **Outbound Privacy (`PRV005` & `PRV006`)**: Allowlisted GitHub web-merge committer (`noreply@github.com`), skipped merged external PR author commits during repository self-audits, and excluded standard cloud CI runner accounts from workstation identity heuristics.
- **Type Checking (`py310`–`py313`)**: Hardened dynamic TOML parser loading under `mypy --strict --python-version 3.10`.

## [0.1.0] - 2026-12-17

### Added
- **Inbound Security Engine (`SEC001`–`SEC008`)**: Invisible Unicode Tag block decoding (`U+E0000..U+E007F`), BiDi Trojan Source detection, zero-width steganography checks, hidden HTML comment prompt-injection scanner, remote shell pipe detector, `.vscode/tasks.json` `folderOpen` trap scanner, Claude Code hook/permission auditing, and OpenAI Codex `.codex/config.toml` sandbox bypass checks.
- **Lethal Trifecta Capability Graph (`MCP001`–`MCP005`)**: Multi-server toxic dataflow detection (`untrusted_input -> sensitive_access -> external_exfil`), unpinned `npx`/`uvx` supply-chain checks, hardcoded MCP env secret detection, and cleartext HTTP transport auditing.
- **Outbound Privacy & Secret Firewall (`PRV001`–`PRV006`)**: Workstation home-directory leak detection, volatile in-memory local OS account/hostname leak check with automatic redaction, private LAN/Tailscale IP & internal FQDN checks, git commit email hygiene audit, ephemeral agent transcript leak checks, and 11 high-precision credential detectors.
- **Context Health & Token Tax Engine (`CTX001`–`CTX005`)**: Filesystem path grounding verification, `package.json` & `Makefile` script verification with fuzzy suggestions, startup context token waterfall & monthly cost estimator, and `AGENTS.md` ↔ `CLAUDE.md` drift detection.
- **Workflow Tooling & Exporters**: Zero-config `ctxwarden` CLI (`check`, `inbound`, `outbound`, `budget`, `init`, `sync`, `scrub`, `install-hook`, `badge`, `mcp`), OASIS SARIF v2.1.0 output, offline interactive HTML dashboard, SVG score badge generator, `.pre-commit-hooks.yaml`, `action.yml` GitHub Action, and built-in stdio MCP server.
