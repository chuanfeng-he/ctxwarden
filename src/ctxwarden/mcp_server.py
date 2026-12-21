"""Zero-dependency Model Context Protocol (MCP) JSON-RPC 2.0 stdio server for ctxwarden."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any, BinaryIO

from ctxwarden.autofix import generate_grounded_agents_md
from ctxwarden.engine import ScanConfig, scan_workspace

_PROTOCOL_VERSION = "2024-11-05"

_TOOLS_MANIFEST: list[dict[str, Any]] = [
    {
        "name": "ctxwarden_audit_workspace",
        "description": (
            "Audit a repository workspace for inbound AI coding agent threats (Unicode prompt injection, "
            "auto-exec hooks, MCP Lethal Trifecta chains), outbound privacy/secret leaks, and context rot."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {
                    "type": "string",
                    "description": "Relative or local directory path to scan (default: '.').",
                },
                "mode": {
                    "type": "string",
                    "enum": ["check", "inbound", "outbound", "budget"],
                    "description": "Audit scope (default: 'check').",
                },
            },
        },
    },
    {
        "name": "ctxwarden_token_budget",
        "description": "Measure startup and on-demand token consumption across AGENTS.md, CLAUDE.md, Skills, and MCP configs.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {
                    "type": "string",
                    "description": "Workspace directory path (default: '.').",
                }
            },
        },
    },
    {
        "name": "ctxwarden_preview_agents_md",
        "description": "Synthesize a grounded, token-lean AGENTS.md tailored to the workspace's build and test manifests.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {
                    "type": "string",
                    "description": "Workspace directory path (default: '.').",
                }
            },
        },
    },
]


def handle_rpc_message(msg: dict[str, Any]) -> dict[str, Any] | None:
    """Process a single JSON-RPC 2.0 request or notification and return an optional response."""
    method = str(msg.get("method") or "")
    msg_id = msg.get("id")
    raw_params = msg.get("params")
    params: dict[str, Any] = raw_params if isinstance(raw_params, dict) else {}

    # Notifications do not carry an id and expect no response
    if msg_id is None and method.startswith("notifications/"):
        return None

    if method == "initialize":
        client_ver = str(params.get("protocolVersion") or _PROTOCOL_VERSION)
        return {
            "jsonrpc": "2.0",
            "id": msg_id,
            "result": {
                "protocolVersion": client_ver,
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "ctxwarden", "version": "0.1.1"},
            },
        }

    if method == "ping":
        return {"jsonrpc": "2.0", "id": msg_id, "result": {}}

    if method == "tools/list":
        return {
            "jsonrpc": "2.0",
            "id": msg_id,
            "result": {"tools": _TOOLS_MANIFEST},
        }

    if method == "tools/call":
        tool_name = str(params.get("name") or "")
        raw_args = params.get("arguments")
        args: dict[str, Any] = raw_args if isinstance(raw_args, dict) else {}
        return _execute_tool(msg_id, tool_name, args)

    if msg_id is not None:
        return {
            "jsonrpc": "2.0",
            "id": msg_id,
            "error": {"code": -32601, "message": f"Method not found: {method}"},
        }
    return None


def _execute_tool(msg_id: Any, tool_name: str, args: dict[str, Any]) -> dict[str, Any]:
    target = Path(str(args.get("path") or "."))
    if not target.is_dir():
        return {
            "jsonrpc": "2.0",
            "id": msg_id,
            "result": {
                "isError": True,
                "content": [{"type": "text", "text": f"Directory not found: {target.name}"}],
            },
        }

    if tool_name == "ctxwarden_audit_workspace":
        mode = str(args.get("mode") or "check")
        if mode not in {"check", "inbound", "outbound", "budget"}:
            mode = "check"
        report = scan_workspace(target, ScanConfig(mode=mode))
        payload = json.dumps(report.to_dict(), indent=2, ensure_ascii=False)
        return {
            "jsonrpc": "2.0",
            "id": msg_id,
            "result": {"content": [{"type": "text", "text": payload}]},
        }

    if tool_name == "ctxwarden_token_budget":
        report = scan_workspace(target, ScanConfig(mode="budget"))
        summary = {
            "target_name": report.target_name,
            "startup_tokens_total": report.startup_tokens_total,
            "on_demand_tokens_total": report.on_demand_tokens_total,
            "estimated_monthly_cost_usd": round(report.estimated_monthly_cost_usd, 2),
            "artifacts": [b.to_dict() for b in report.token_breakdowns],
        }
        return {
            "jsonrpc": "2.0",
            "id": msg_id,
            "result": {"content": [{"type": "text", "text": json.dumps(summary, indent=2)}]},
        }

    if tool_name == "ctxwarden_preview_agents_md":
        generated = generate_grounded_agents_md(target)
        return {
            "jsonrpc": "2.0",
            "id": msg_id,
            "result": {"content": [{"type": "text", "text": generated}]},
        }

    return {
        "jsonrpc": "2.0",
        "id": msg_id,
        "error": {"code": -32602, "message": f"Unknown tool: {tool_name}"},
    }


def serve_mcp_stdio(stdin: BinaryIO | None = None, stdout: BinaryIO | None = None) -> int:
    """Run MCP JSON-RPC 2.0 server over stdio (supports both NDJSON and Content-Length framing)."""
    in_stream = stdin or sys.stdin.buffer
    out_stream = stdout or sys.stdout.buffer

    while True:
        first_line = in_stream.readline()
        if not first_line:
            break
        stripped = first_line.strip()
        if not stripped:
            continue

        use_framing = False
        if stripped.lower().startswith(b"content-length:"):
            use_framing = True
            length = int(stripped.split(b":", 1)[1].strip())
            # Consume remaining headers up to blank line
            while True:
                hdr = in_stream.readline()
                if not hdr or hdr in {b"\r\n", b"\n"}:
                    break
            raw_body = in_stream.read(length)
        else:
            raw_body = stripped

        try:
            msg = json.loads(raw_body.decode("utf-8"))
        except Exception:
            continue

        if not isinstance(msg, dict):
            continue

        resp = handle_rpc_message(msg)
        if resp is not None:
            encoded = json.dumps(resp, ensure_ascii=False).encode("utf-8")
            if use_framing:
                header = f"Content-Length: {len(encoded)}\r\n\r\n".encode("ascii")
                out_stream.write(header + encoded)
            else:
                out_stream.write(encoded + b"\n")
            out_stream.flush()

    return 0
