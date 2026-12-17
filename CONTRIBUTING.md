# Contributing to ctxwarden

Thank you for helping make the AI coding agent ecosystem safer, leaner, and leak-free!

## Development Setup

```bash
uv venv --python 3.12
uv pip install -e ".[dev]"
ctxwarden install-hook
```

## Quality & Privacy Gates

Every pull request must pass all four checks locally before submission:

```bash
pytest
ruff check src tests
mypy
ctxwarden check . --fail-on low
```

### Privacy Rules for Contributors and AI Agents

If you use OpenAI Codex, Claude Code, Cursor, or another coding agent to author contributions:

1. Configure a privacy-safe Git author email (`<id>+<handle>@users.noreply.github.com`).
2. Use synthetic safe usernames (`alice`, `bob`, `runner`) in unit tests — never paste real workstation paths or real API tokens.
3. Install the local pre-commit airlock (`ctxwarden install-hook`) so accidental outbound leaks are caught before `git commit`.

## Adding a New Rule

1. Choose the appropriate boundary prefix:
   - `SEC0xx` — Inbound prompt injection, Unicode steganography, or IDE/agent auto-exec hooks.
   - `MCP0xx` — MCP capability graph, transport security, or supply-chain pinning.
   - `PRV0xx` — Outbound workstation privacy, PII, git metadata, or credential leaks.
   - `CTX0xx` — Agent instruction grounding, startup token budget, or cross-agent drift.
2. Emit a `Finding` with an accurate `CWE` identifier (where applicable), redacted `snippet`, and concrete `remediation`.
3. Add positive and negative (false-positive prevention) unit tests under `tests/`.
4. Document the rule in `docs/RULES.md`.
