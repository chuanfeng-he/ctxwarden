# Integrating `ctxwarden` with OpenAI Codex in CI/CD

`ctxwarden` pairs deterministic, sub-50ms static verification with **OpenAI Codex** automated maintenance workflows so open-source repositories stay secure, leak-free, and free of `AGENTS.md` context rot.

## Recommended Two-Stage Maintainer Architecture

1. **Stage 1 — Deterministic Airlock (`ctxwarden`, 0 API tokens, <50 ms)**
   - Runs on every pull request and `pre-commit`.
   - Blocks inbound prompt-injection PRs (`SEC001`–`SEC008`), toxic MCP combinations (`MCP001`), and accidental contributor PII/credential leaks (`PRV001`–`PRV006`).
   - Uploads OASIS SARIF v2.1.0 findings directly to **GitHub Code Scanning**.
2. **Stage 2 — Automated Context-Rot Healing with Codex CLI**
   - When a refactoring PR renames modules or updates `package.json` / `Makefile` targets, `ctxwarden budget --format json` pinpoints stale references (`CTX001`, `CTX002`, `CTX004`) with exact file/line coordinates and fuzzy candidate replacements.
   - OpenAI Codex consumes the structured JSON report to propose a surgical minimal diff updating `AGENTS.md` and running `ctxwarden sync`.

## GitHub Code Scanning + SARIF Gate

```yaml
name: Agent Security & Privacy Gate
on: [pull_request]

permissions:
  contents: read
  security-events: write

jobs:
  ctxwarden:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: "3.12"
      - run: pip install ctxwarden
      - name: Generate SARIF & enforce gate
        run: |
          ctxwarden check . --format sarif --output ctxwarden.sarif --fail-on none
          ctxwarden check . --fail-on high
      - name: Upload SARIF to GitHub Security tab
        if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: ctxwarden.sarif
```

See [`examples/github-workflows/codex-context-autofix.yml`](../examples/github-workflows/codex-context-autofix.yml) for a complete workflow combining `ctxwarden` JSON diagnostics with OpenAI Codex CLI.
