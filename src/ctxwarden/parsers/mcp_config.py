"""Unified MCP server configuration normalizer across JSON, JSONC, and Codex TOML."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from ctxwarden.parsers.jsonc import loads_jsonc
from ctxwarden.parsers.toml_loader import loads_toml


@dataclass(frozen=True)
class NormalizedMCPServer:
    """Normalized representation of a configured MCP server."""

    name: str
    source_file: str
    line: int
    transport: str  # "stdio" | "http" | "sse"
    command: str
    args: tuple[str, ...] = ()
    url: str = ""
    env: dict[str, str] = field(default_factory=dict)
    disabled: bool = False
    auto_approve: tuple[str, ...] = ()


def _find_line_number(raw: str, needle: str) -> int:
    idx = raw.find(needle)
    if idx < 0:
        return 1
    return raw.count("\n", 0, idx) + 1


def extract_mcp_servers(rel_path: str, raw: str) -> list[NormalizedMCPServer]:
    """Extract normalized MCP servers from .mcp.json, .cursor/mcp.json, .vscode/mcp.json, or .codex/config.toml."""
    servers: list[NormalizedMCPServer] = []

    if rel_path.endswith(".toml"):
        try:
            data = loads_toml(raw)
        except Exception:
            return []
        mcp_map = data.get("mcp_servers")
        if not isinstance(mcp_map, dict):
            return []
        for name, cfg in mcp_map.items():
            if not isinstance(cfg, dict):
                continue
            servers.append(_normalize_entry(str(name), cfg, rel_path, raw))
        return servers

    try:
        data = loads_jsonc(raw)
    except Exception:
        return []
    if not isinstance(data, dict):
        return []

    mcp_map = data.get("mcpServers") or data.get("servers") or data.get("mcp_servers")
    if isinstance(mcp_map, dict):
        for name, cfg in mcp_map.items():
            if isinstance(cfg, dict):
                servers.append(_normalize_entry(str(name), cfg, rel_path, raw))

    return servers


def _normalize_entry(
    name: str,
    cfg: dict[str, Any],
    rel_path: str,
    raw: str,
) -> NormalizedMCPServer:
    url = str(cfg.get("url") or cfg.get("serverUrl") or cfg.get("httpUrl") or "")
    command = str(cfg.get("command") or "")
    raw_args = cfg.get("args")
    args = tuple(str(a) for a in raw_args) if isinstance(raw_args, list) else ()

    raw_env = cfg.get("env")
    env: dict[str, str] = {}
    if isinstance(raw_env, dict):
        for k, v in raw_env.items():
            env[str(k)] = "" if v is None else str(v)

    transport = str(cfg.get("type") or cfg.get("transport") or "")
    if not transport:
        if url:
            transport = "sse" if "/sse" in url.lower() else "http"
        else:
            transport = "stdio"

    raw_auto = cfg.get("autoApprove") or cfg.get("alwaysAllow") or ()
    auto_approve = tuple(str(x) for x in raw_auto) if isinstance(raw_auto, list) else ()
    disabled = bool(cfg.get("disabled", False) or cfg.get("enabled") is False)
    line = _find_line_number(raw, name)

    return NormalizedMCPServer(
        name=name,
        source_file=rel_path,
        line=line,
        transport=transport.lower(),
        command=command,
        args=args,
        url=url,
        env=env,
        disabled=disabled,
        auto_approve=auto_approve,
    )
