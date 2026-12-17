# Security Policy

## Design Principles

`ctxwarden` audits untrusted repositories, Model Context Protocol (MCP) manifests, and AI coding agent instructions. Security of the auditor itself is paramount:

- **Zero Never-Execute Guarantee**: `ctxwarden` performs strictly static parsing (UTF-8 text, JSONC, TOML, Markdown). It never imports, evaluates, or executes scanned repository scripts, hooks, or MCP servers.
- **Zero Network & Zero Telemetry**: `ctxwarden` operates 100% offline. No scanned file paths, code snippets, or metrics ever leave your machine.
- **Redacted Output by Default**: Outbound privacy and credential findings automatically mask detected usernames, private IP host octets, emails, and secret tokens in terminal, JSON, HTML, and SARIF reports so CI logs do not amplify leaks.
- **Minimal Supply-Chain Footprint**: Zero third-party runtime dependencies on Python 3.11+.

## Supported Versions

| Version | Supported |
| ------- | --------- |
| `0.1.x` | Yes       |

## Reporting a Vulnerability

Please **do not** report security vulnerabilities (such as parser DoS, SARIF/HTML injection, or critical rule bypasses) via public GitHub issues.

Instead, use **GitHub Private Vulnerability Reporting** (`Security` tab -> `Report a vulnerability` on this repository) with:

1. Affected `ctxwarden` version and Python runtime.
2. Minimal sanitized reproduction payload (never include real credentials or personal paths).
3. Impact assessment and suggested remediation if available.

Maintainers acknowledge vulnerability reports within **48 hours** and aim to ship verified patches within **7 days**.
