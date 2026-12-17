"""Unit tests for CLI exit codes, SARIF/HTML/JSON/SVG exporters, and MCP stdio server."""

from __future__ import annotations

import io
import json
from pathlib import Path

from ctxwarden.cli import main
from ctxwarden.mcp_server import serve_mcp_stdio


def test_cli_exports_sarif_html_json_and_svg_badge(tmp_path: Path) -> None:
    (tmp_path / "AGENTS.md").write_text("# Clean Project\n", encoding="utf-8")

    sarif_out = tmp_path / "out.sarif"
    badge_out = tmp_path / "badge.svg"
    html_out = tmp_path / "report.html"
    json_out = tmp_path / "report.json"

    assert (
        main(
            [
                "check",
                str(tmp_path),
                "--format",
                "sarif",
                "--output",
                str(sarif_out),
                "--badge",
                str(badge_out),
                "--no-git-history",
                "--no-self-check",
            ]
        )
        == 0
    )
    sarif_data = json.loads(sarif_out.read_text(encoding="utf-8"))
    assert sarif_data["version"] == "2.1.0"
    assert sarif_data["runs"][0]["tool"]["driver"]["name"] == "ctxwarden"
    assert "<svg" in badge_out.read_text(encoding="utf-8")

    assert (
        main(
            [
                "check",
                str(tmp_path),
                "--format",
                "html",
                "--output",
                str(html_out),
                "--no-git-history",
                "--no-self-check",
            ]
        )
        == 0
    )
    assert "<!DOCTYPE html>" in html_out.read_text(encoding="utf-8")

    assert (
        main(
            [
                "check",
                str(tmp_path),
                "--format",
                "json",
                "--output",
                str(json_out),
                "--no-git-history",
                "--no-self-check",
            ]
        )
        == 0
    )
    parsed_json = json.loads(json_out.read_text(encoding="utf-8"))
    assert parsed_json["scorecard"]["overall"] == 100
    assert parsed_json["scorecard"]["grade"] == "A+"


def test_mcp_stdio_server_ndjson_and_content_length(tmp_path: Path) -> None:
    (tmp_path / "AGENTS.md").write_text("# Clean Workspace\n", encoding="utf-8")

    requests = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05"}},
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
        {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "ctxwarden_audit_workspace",
                "arguments": {"path": str(tmp_path), "mode": "inbound"},
            },
        },
    ]
    ndjson_input = "\n".join(json.dumps(r) for r in requests).encode("utf-8") + b"\n"
    in_buf = io.BytesIO(ndjson_input)
    out_buf = io.BytesIO()

    assert serve_mcp_stdio(stdin=in_buf, stdout=out_buf) == 0
    responses = [json.loads(line) for line in out_buf.getvalue().decode("utf-8").strip().splitlines()]
    assert len(responses) == 3
    assert responses[0]["result"]["serverInfo"]["name"] == "ctxwarden"
    tool_names = {t["name"] for t in responses[1]["result"]["tools"]}
    assert "ctxwarden_audit_workspace" in tool_names

    call_payload = json.loads(responses[2]["result"]["content"][0]["text"])
    assert call_payload["scorecard"]["overall"] == 100


def test_mcp_stdio_server_content_length_framing(tmp_path: Path) -> None:
    (tmp_path / "AGENTS.md").write_text("# Workspace\n", encoding="utf-8")
    body = json.dumps({"jsonrpc": "2.0", "id": 99, "method": "ping"}).encode("utf-8")
    framed = f"Content-Length: {len(body)}\r\n\r\n".encode("ascii") + body
    in_buf = io.BytesIO(framed)
    out_buf = io.BytesIO()

    assert serve_mcp_stdio(stdin=in_buf, stdout=out_buf) == 0
    raw_out = out_buf.getvalue().decode("utf-8")
    assert raw_out.startswith("Content-Length:")
    _, json_part = raw_out.split("\r\n\r\n", 1)
    parsed = json.loads(json_part)
    assert parsed["id"] == 99
    assert parsed["result"] == {}

