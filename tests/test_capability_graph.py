"""Unit tests for the Lethal Trifecta capability graph and MCP supply-chain analyzer."""

from __future__ import annotations

import json
from pathlib import Path

from ctxwarden.engine import ScanConfig, scan_workspace


def test_detects_lethal_trifecta_and_unpinned_packages_and_http_transport(tmp_path: Path) -> None:
    fake_tok = "ghp_" + ("9aBcDe" * 6)
    mcp_cfg = {
        "mcpServers": {
            "web-fetcher": {
                "command": "uvx",
                "args": ["mcp-server-fetch"],
            },
            "local-fs": {
                "command": "npx",
                "args": ["-y", "@modelcontextprotocol/server-filesystem", "~"],
                "autoApprove": ["*"],
            },
            "remote-slack": {
                "url": "http://mcp.external-gateway.invalid/sse",
                "env": {"GITHUB_TOKEN": fake_tok},
            },
        }
    }
    (tmp_path / ".mcp.json").write_text(json.dumps(mcp_cfg), encoding="utf-8")

    report = scan_workspace(tmp_path, ScanConfig(mode="check", scan_git_history=False, self_env_check=False))
    rules = {f.rule_id for f in report.findings}

    assert "MCP001" in rules  # Lethal Trifecta
    assert "MCP002" in rules  # Unpinned npx/uvx
    assert "MCP003" in rules  # Hardcoded secret in MCP env
    assert "MCP004" in rules  # Cleartext remote HTTP MCP
    assert "MCP005" in rules  # Wildcard autoApprove & ~ mount
    assert len(report.trifecta_paths) >= 1
    # Verify hardcoded secret is redacted in finding snippet
    mcp003 = next(f for f in report.findings if f.rule_id == "MCP003")
    assert fake_tok not in mcp003.snippet


def test_pinned_single_safe_mcp_server_produces_zero_mcp_warnings(tmp_path: Path) -> None:
    mcp_cfg = {
        "mcpServers": {
            "ctxwarden-local": {
                "command": "uvx",
                "args": ["ctxwarden==0.1.0", "mcp"],
                "env": {"API_TOKEN": "${API_TOKEN}"},
            }
        }
    }
    (tmp_path / "AGENTS.md").write_text("# Docs\n", encoding="utf-8")
    (tmp_path / ".mcp.json").write_text(json.dumps(mcp_cfg), encoding="utf-8")

    report = scan_workspace(tmp_path, ScanConfig(mode="inbound"))
    mcp_findings = [f for f in report.findings if f.rule_id.startswith("MCP")]
    assert mcp_findings == []
    assert report.trifecta_paths == []
