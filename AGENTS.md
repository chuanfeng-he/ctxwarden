# AGENTS.md — ctxwarden

Canonical engineering instructions for AI coding agents (OpenAI Codex, Claude Code, Cursor, GitHub Copilot, Gemini).

## Project Overview

`ctxwarden` is a zero-dependency Python (`>=3.10`) static analysis CLI, GitHub Action, pre-commit hook, and Model Context Protocol (MCP) server that protects developers and repositories across three boundaries:

1. **Inbound Security (`src/ctxwarden/analyzers/unicode_injection.py`, `src/ctxwarden/analyzers/hooks_and_tasks.py`, `src/ctxwarden/analyzers/capability_graph.py`)**: Detects invisible Unicode smuggling, covert prompt injections, auto-executing IDE/agent hooks, and MCP Lethal Trifecta capability paths.
2. **Outbound Privacy (`src/ctxwarden/analyzers/outbound_privacy.py`)**: Prevents AI coding agents from leaking workstation home paths, local OS usernames, private network IPs, non-noreply git emails, ephemeral transcripts, or credentials.
3. **Context Health (`src/ctxwarden/analyzers/context_rot.py`)**: Verifies referenced file paths and build scripts in `AGENTS.md` / `CLAUDE.md`, profiles startup token tax, and prevents cross-agent configuration drift.

## Verified Directory Layout

- `src/ctxwarden/` — Core library, analyzers, parsers, reporters, MCP server, and CLI.
- `tests/` — Deterministic `pytest` unit, integration, MCP, and self-dogfood test suite.
- `docs/` — Rule catalog and CI integration guides.
- `examples/` — Reusable GitHub Actions workflow templates.
- `assets/` — SVG score badge and terminal showcase vector graphics.

## Verification Commands

```bash
pytest
ruff check src tests
mypy
ctxwarden check . --fail-on low
```

## Mandatory Guardrails

- **Zero Runtime Dependencies on Python 3.11+**: Keep core runtime strictly on Python standard library (`tomli` backport allowed only for Python `<3.11`).
- **100% Offline & Deterministic**: Never add outbound telemetry, network calls, or LLM API calls inside `src/ctxwarden/`.
- **Strict Privacy Hygiene**: Never embed developer workstation paths, local OS account names, internal hostnames, or personal emails in code, tests, fixtures, or commit metadata. Always redact detected sensitive snippets in findings.
