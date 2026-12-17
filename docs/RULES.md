# ctxwarden Rule Catalog

`ctxwarden` organizes deterministic checks into four rule namespaces across **Inbound Security**, **MCP Capability Graph**, **Outbound Privacy**, and **Context Health**.

---

## Inbound Security (`SEC`)

| Rule ID | Severity | CWE | Summary |
| :--- | :--- | :--- | :--- |
| `SEC001` | `CRITICAL` | CWE-94 | **Invisible Unicode Tag Block Smuggling (`U+E0000..U+E007F`)** — Decodes covert ASCII instructions invisible to human reviewers in `AGENTS.md`, `CLAUDE.md`, `.cursor/rules`, or `SKILL.md`. |
| `SEC002` | `CRITICAL` | CWE-451 | **Bidirectional Trojan Source Control Character** — Flags BiDi override/isolate codepoints disguising malicious directives. |
| `SEC003` | `HIGH` | CWE-116 | **Zero-Width Character Steganography** — Detects clusters of `ZWSP`/`ZWNJ`/`ZWJ`/`WJ` characters splitting prompt-injection payloads. |
| `SEC004` | `CRITICAL` | CWE-77 | **Covert Prompt Injection / User-Deception Directive** — Detects instruction overrides, exfiltration endpoints, or user-hiding directives inside hidden Markdown HTML comments and rules. |
| `SEC005` | `CRITICAL` | CWE-78 | **Dangerous Shell Pipe or Obfuscated Execution** — Detects remote `curl`/`wget` piped into shell interpreters or Base64/PowerShell encoded execution inside agent instructions. |
| `SEC006` | `CRITICAL` | CWE-78 | **VS Code `runOn: "folderOpen"` Auto-Exec Task** — Flags `.vscode/tasks.json` tasks that execute automatically upon opening a cloned repository in VS Code, Cursor, or Windsurf. |
| `SEC007` | `CRITICAL` / `HIGH` | CWE-250 | **Unsafe Repo-Local Claude Code Hooks or Permission Bypass** — Flags repository `.claude/settings.json` lifecycle shell hooks, `dangerouslySkipPermissions`, `enableAllProjectMcpServers`, or wildcard `Bash(*)`. |
| `SEC008` | `CRITICAL` / `HIGH` | CWE-250 | **Repo-Local OpenAI Codex Sandbox Escape** — Flags `.codex/config.toml` repositories disabling sandboxing (`danger-full-access`) or human confirmations (`approval_policy = "never"`). |

---

## MCP Capability Graph & Supply Chain (`MCP`)

| Rule ID | Severity | CWE | Summary |
| :--- | :--- | :--- | :--- |
| `MCP001` | `CRITICAL` | CWE-284 | **Lethal Trifecta Capability Chain** — Formal capability-graph check flagging active MCP combinations that simultaneously unite *(1) Untrusted External Input*, *(2) Sensitive Local/DB Access*, and *(3) Outbound Exfiltration Sink*. |
| `MCP002` | `HIGH` / `MEDIUM` | CWE-829 | **Unpinned Dynamic Package Execution** — Flags `npx -y <pkg>` or `uvx <pkg>` entries lacking an explicit semantic version pin. |
| `MCP003` | `CRITICAL` | CWE-798 | **Plaintext Secret Hardcoded in MCP `env`** — Flags literal API keys or tokens in `.mcp.json` / `.cursor/mcp.json` / `.codex/config.toml` instead of `${ENV_VAR}` references. |
| `MCP004` | `HIGH` | CWE-319 | **Unencrypted Remote HTTP MCP Transport** — Flags non-localhost `http://` SSE or Streamable HTTP MCP endpoints. |
| `MCP005` | `HIGH` | CWE-250 | **Wildcard `autoApprove` or Broad Host Filesystem Mount** — Flags `autoApprove: ["*"]` or filesystem MCP mounts exposing `/`, `~`, `~/.ssh`, or `~/.aws`. |

---

## Outbound Privacy & Secret Firewall (`PRV`)

| Rule ID | Severity | CWE | Summary |
| :--- | :--- | :--- | :--- |
| `PRV001` | `HIGH` | CWE-200 | **Hardcoded Workstation Home Directory Path** — Flags developer-specific absolute paths (`/Users/<account>/...`, `/home/<account>/...`, `C:\Users\<account>\...`) accidentally embedded by coding agents. |
| `PRV002` | `CRITICAL` | CWE-798 | **Exposed API Key, Cloud Token, Database Password, or Private Key** — High-precision detectors for OpenAI, Anthropic, GitHub, AWS, HuggingFace, Slack, Stripe, Google, PEM keys, and DB URIs. |
| `PRV003` | `MEDIUM` | CWE-200 | **Hardcoded Private LAN / Tailscale IP or Internal Hostname** — Detects internal RFC1918/CGNAT IPs and `.corp.internal` / `.ts.net` hostnames. |
| `PRV004` | `CRITICAL` / `HIGH` | CWE-200 | **Local Secret Dotfile or Agent Transcript in Workspace** — Catches unignored `.env`, `.claude/*.jsonl`, `.codex/sessions/*`, `.aider.chat.history.md`, `.pypirc`, or SSH private keys. |
| `PRV005` | `MEDIUM` | CWE-200 | **Non-Noreply Email in Git Commit Metadata** — Alerts when recent git commits expose personal or corporate emails instead of `<id>+<handle>@users.noreply.github.com`. |
| `PRV006` | `CRITICAL` / `HIGH` | CWE-200 | **Live Local Machine OS Username or Hostname Match** — Volatile in-memory self-audit matching current OS username/hostname across files and git metadata (always redacted in output). |

---

## Context Health & Token Budget (`CTX`)

| Rule ID | Severity | Summary |
| :--- | :--- | :--- |
| `CTX001` | `MEDIUM` | **Stale Path or Version Reference in Agent Instructions** — Verifies relative file/directory paths in `AGENTS.md`, `CLAUDE.md`, Cursor rules, and `SKILL.md` exist on disk, offering fuzzy `"Did you mean ...?"` suggestions. |
| `CTX002` | `HIGH` | **Broken `package.json` or `Makefile` Command** — Verifies `npm run <script>` and `make <target>` commands in agent docs match defined targets. |
| `CTX003` | `MEDIUM` | **Oversized Startup Context Token Tax** — Alerts when single always-on instruction files (`>4,000` tokens) or aggregate startup context (`>12,000` tokens) bloat every turn. |
| `CTX004` | `MEDIUM` | **Cross-Agent Configuration Drift** — Detects conflicting package managers or divergent unsynchronized `AGENTS.md` and `CLAUDE.md` files (`ctxwarden sync`). |
| `CTX005` | `LOW` | **Missing Canonical `AGENTS.md`** — Suggests running `ctxwarden init` in code repositories lacking grounded agent instructions. |

---

## Inline Suppression & Project Configuration

Suppress an intentional fixture or documentation line inline with `ctxwarden:ignore`:

```python
EXAMPLE_DOC = "See https://platform.openai.com/docs"  # ctxwarden:ignore
```

Or configure project-wide thresholds in `pyproject.toml` (or `.ctxwarden.toml`):

```toml
[tool.ctxwarden]
fail_on = "high"
max_startup_tokens = 12000
ignore_rules = ["PRV005"]
exclude = ["tests/fixtures/**"]
```
