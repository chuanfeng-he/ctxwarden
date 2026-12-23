<div align="center">

# ctxwarden

**Bidirectional Security, Privacy-Leak, and Context-Rot Firewall for AI Coding Agents**

*Protect **OpenAI Codex**, **Claude Code**, **Cursor**, **Windsurf**, **GitHub Copilot**, and **MCP** workspaces — in under 20 ms, 100% offline, with zero runtime dependencies.*

[![Indexed on TensorBlock MCP Index](https://mcp-index.tensorblock.co/v1/servers/github-chuanfeng-he-ctxwarden-fcbf77ca/badge.svg)](https://www.tensorblock.co/mcp/servers/github-chuanfeng-he-ctxwarden-fcbf77ca)

[![ctxwarden score](assets/badge.svg)](docs/RULES.md)
[![PyPI](https://img.shields.io/pypi/v/ctxwarden?color=3776ab&logo=pypi&logoColor=white)](https://pypi.org/project/ctxwarden/)
[![CI](https://github.com/chuanfeng-he/ctxwarden/actions/workflows/ci.yml/badge.svg)](https://github.com/chuanfeng-he/ctxwarden/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/chuanfeng-he/ctxwarden?color=0ea5e9)](https://github.com/chuanfeng-he/ctxwarden/releases)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-3776ab.svg)](pyproject.toml)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-0%20(stdlib)-10b981.svg)](pyproject.toml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

[**English**](README.md) · [**简体中文**](README.zh-CN.md) · [**Rule Catalog**](docs/RULES.md) · [**Codex CI Guide**](docs/CODEX_CI_INTEGRATION.md)

<br/>

<img src="assets/demo.svg" alt="ctxwarden terminal audit demo" width="840" />

</div>

---

## Why `ctxwarden`?

AI coding agents fail silently across **three distinct boundaries** that traditional linters and secret scanners miss:

1. **Inbound Threats (Untrusted Repo / Skill / MCP ──▶ Your Machine)**
   Cloning a repository or installing an MCP server can trigger `.vscode/tasks.json` `folderOpen` commands, `.claude/settings.json` shell hooks, `.codex/config.toml` sandbox bypasses (`danger-full-access`), invisible **Unicode Tag (`U+E0000`) prompt injections** inside `AGENTS.md` / `SKILL.md`, or **Lethal Trifecta** capability chains across active MCP servers.
2. **Outbound Privacy & Identity Leaks (Your Agent ──▶ Public Git Commit)**
   When asked to write tests, benchmarks, or open-source a project, coding agents routinely bake your **local OS username**, `/Users/<name>` or `/home/<name>` paths, internal LAN/Tailscale IPs, non-noreply git emails, ephemeral `.claude/*.jsonl` / `.codex/` transcripts, or plaintext API keys into commits.
3. **Context Rot & Startup Token Tax (`AGENTS.md` / `CLAUDE.md` Entropy)**
   Deleted paths and renamed `package.json` / `Makefile` scripts inside `AGENTS.md` cause agents to burn turns hallucinating, while bloated always-on instructions and MCP schemas silently tax **15,000+ tokens on every single turn**.

`ctxwarden` vets all three in **one sub-20ms command** — with **zero runtime dependencies on Python 3.11+**, **zero network calls**, and **automatic PII redaction**.

---

## 5-Second Quickstart

Run instantly in any repository without installing anything globally via [`uv`](https://docs.astral.sh/uv/):

```bash
uvx ctxwarden
```

Or install via `pip` / `uv tool`:

```bash
pip install ctxwarden
ctxwarden check .
```

---

## Core Capabilities

| Boundary | What `ctxwarden` Audits | Key Rules |
| :--- | :--- | :--- |
| **Inbound Security** | Decodes invisible Unicode Tag smuggling (`U+E0000..U+E007F`), BiDi Trojan Source, zero-width steganography, covert HTML-comment prompt overrides, `curl \| sh` payloads, `.vscode` `folderOpen` RCE, Claude hooks, and `.codex/config.toml` sandbox escapes. | `SEC001`–`SEC008` |
| **MCP Capability Graph** | Models active MCP servers across `(untrusted_input, sensitive_access, external_exfil, code_execution)` to detect **Lethal Trifecta** exfiltration paths, unpinned `npx -y` / `uvx` packages, cleartext `http://` transports, and hardcoded `env` secrets. | `MCP001`–`MCP005` |
| **Outbound Privacy Airlock** | Catches developer home paths (`/home/<user>`, `/Users/<user>`, `C:\Users\<user>`), live local OS account/hostname matches (purely in-memory, always redacted), RFC1918/Tailscale IPs, personal git commit emails, `.claude`/`.codex` transcripts, and 11+ credential types. | `PRV001`–`PRV006` |
| **Context Health & Budget** | Verifies every relative path and `npm run` / `make` script referenced in `AGENTS.md`, `CLAUDE.md`, Cursor rules, and `SKILL.md` (with fuzzy *"Did you mean?"* hints), profiles per-turn startup token tax, and detects `AGENTS.md` ↔ `CLAUDE.md` drift. | `CTX001`–`CTX005` |

---

## Essential Workflows

### 1. Prevent Outbound Privacy Leaks Before Every Commit

Install a lightning-fast local Git `pre-commit` airlock so no AI agent ever commits your local OS username, workstation path, or credentials:

```bash
ctxwarden install-hook
```

Or run the outbound privacy scanner explicitly (including `git log` author/email metadata):

```bash
ctxwarden outbound . --fail-on medium
```

### 2. Vet an Untrusted Repo Before Opening It in Codex / Claude / Cursor

```bash
ctxwarden inbound ./cloned-repo
# Strip any invisible Unicode Tag / BiDi / zero-width payloads automatically:
ctxwarden scrub ./cloned-repo
```

### 3. Bootstrap & Synchronize `AGENTS.md` + `CLAUDE.md`

```bash
# Auto-generate a verified, token-lean AGENTS.md from pyproject.toml / package.json / Cargo.toml / go.mod:
ctxwarden init --sync

# Keep CLAUDE.md and .cursor/rules synchronized with canonical AGENTS.md:
ctxwarden sync --cursor
```

### 4. Export Interactive HTML, OASIS SARIF 2.1.0, JSON, and README Badges

```bash
# Standalone offline dark-mode HTML Lighthouse dashboard + SVG badge:
ctxwarden check . --format html --output report.html --badge assets/ctxwarden-badge.svg

# OASIS SARIF v2.1.0 for GitHub Code Scanning Security tab:
ctxwarden check . --format sarif --output results.sarif
```

---

## CI/CD, Pre-Commit & MCP Server Integration

### GitHub Actions

```yaml
- name: Audit AI coding agent security, privacy & context health
  uses: chuanfeng-he/ctxwarden@v0.1.0
  with:
    mode: check
    fail-on: high
    sarif-file: ctxwarden.sarif
```

*(See [`docs/CODEX_CI_INTEGRATION.md`](docs/CODEX_CI_INTEGRATION.md) for combining `ctxwarden` with **OpenAI Codex CLI** to auto-heal stale `AGENTS.md` files on refactoring PRs.)*

### `pre-commit` Framework

```yaml
repos:
  - repo: https://github.com/chuanfeng-he/ctxwarden
    rev: v0.1.0
    hooks:
      - id: ctxwarden-outbound
      - id: ctxwarden-check
```

### Built-In MCP Server (Let Your Agent Self-Audit!)

Add `ctxwarden mcp` to `.mcp.json`, `.cursor/mcp.json`, or `.codex/config.toml` so Codex, Claude Code, and Cursor can invoke `ctxwarden_audit_workspace`, `ctxwarden_token_budget`, and `ctxwarden_preview_agents_md` directly:

```json
{
  "mcpServers": {
    "ctxwarden": {
      "command": "uvx",
      "args": ["ctxwarden==0.1.0", "mcp"]
    }
  }
}
```

---

## Architecture

```mermaid
flowchart LR
    A["Workspace & Git Metadata"] --> B["Zero-Dep Parsers<br/>(Markdown, JSONC, TOML)"]
    B --> C["Inbound Security<br/>SEC001-SEC008"]
    B --> D["MCP Capability Graph<br/>MCP001-MCP005"]
    A --> E["Outbound Privacy Airlock<br/>PRV001-PRV006"]
    B --> F["Context Grounding & Token Tax<br/>CTX001-CTX005"]
    C & D & E & F --> G["0-100 Scorecard & Redactor"]
    G --> H["Terminal / SARIF / HTML / Badge / MCP"]
```

---

## Configuration

Configure `ctxwarden` in `pyproject.toml` (or `.ctxwarden.toml`):

```toml
[tool.ctxwarden]
fail_on = "high"
max_startup_tokens = 12000
ignore_rules = []
exclude = ["tests/fixtures/**"]
```

---

## Contributing & Security

- Read [`CONTRIBUTING.md`](CONTRIBUTING.md) for development setup and rule authoring guidelines.
- Read [`SECURITY.md`](SECURITY.md) for responsible disclosure policies and our zero-telemetry, never-execute threat model.

## License

MIT License — see [`LICENSE`](LICENSE).
