"""Main scan orchestration engine, configuration loader, and Lighthouse-style scoring."""

from __future__ import annotations

import time
from dataclasses import dataclass
from pathlib import Path

from ctxwarden.analyzers.capability_graph import analyze_mcp_capabilities
from ctxwarden.analyzers.context_rot import analyze_context_health
from ctxwarden.analyzers.hooks_and_tasks import analyze_hooks_and_tasks
from ctxwarden.analyzers.outbound_privacy import analyze_outbound_privacy
from ctxwarden.analyzers.unicode_injection import analyze_unicode_and_injection
from ctxwarden.discovery import discover_workspace
from ctxwarden.models import (
    Direction,
    Finding,
    ScanReport,
    ScoreCard,
    ServerCapabilityNode,
    Severity,
    TokenBreakdown,
    TrifectaPath,
)
from ctxwarden.parsers.mcp_config import NormalizedMCPServer, extract_mcp_servers
from ctxwarden.parsers.toml_loader import loads_toml


@dataclass(frozen=True)
class ScanConfig:
    """Configuration options controlling a ctxwarden workspace audit."""

    mode: str = "check"  # "check" | "inbound" | "outbound" | "budget"
    scan_git_history: bool = True
    self_env_check: bool = True
    max_startup_tokens: int = 12_000
    max_single_file_tokens: int = 4_000
    ignore_rules: tuple[str, ...] = ()
    exclude_globs: tuple[str, ...] = ()


def load_project_config(root: Path) -> dict[str, object]:
    """Load optional [tool.ctxwarden] from pyproject.toml or .ctxwarden.toml."""
    ctx_toml = root / ".ctxwarden.toml"
    if ctx_toml.is_file():
        try:
            return loads_toml(ctx_toml.read_text(encoding="utf-8", errors="replace"))
        except Exception:
            return {}

    pyproject = root / "pyproject.toml"
    if pyproject.is_file():
        try:
            data = loads_toml(pyproject.read_text(encoding="utf-8", errors="replace"))
            tool_cfg = data.get("tool")
            if isinstance(tool_cfg, dict) and isinstance(tool_cfg.get("ctxwarden"), dict):
                return dict(tool_cfg["ctxwarden"])
        except Exception:
            return {}
    return {}


def _compute_pillar_score(findings: list[Finding], direction: Direction) -> int:
    penalties = {
        Severity.CRITICAL: 32,
        Severity.HIGH: 18,
        Severity.MEDIUM: 8,
        Severity.LOW: 3,
        Severity.INFO: 0,
    }
    total_penalty = sum(penalties[f.severity] for f in findings if f.direction == direction)
    return max(0, 100 - total_penalty)


def _compute_scorecard(findings: list[Finding], mode: str) -> ScoreCard:
    inbound = _compute_pillar_score(findings, Direction.INBOUND)
    outbound = _compute_pillar_score(findings, Direction.OUTBOUND)
    context = _compute_pillar_score(findings, Direction.CONTEXT)

    if mode == "inbound":
        overall = inbound
    elif mode == "outbound":
        overall = outbound
    elif mode == "budget":
        overall = context
    else:
        # Security & Privacy carry primary weight (40% inbound, 35% outbound, 25% context)
        overall = int(round(inbound * 0.40 + outbound * 0.35 + context * 0.25))

    return ScoreCard(
        overall=overall,
        grade=ScoreCard.grade_for(overall),
        inbound_security=inbound,
        outbound_privacy=outbound,
        context_health=context,
    )


def scan_workspace(root: Path, config: ScanConfig | None = None) -> ScanReport:
    """Execute a deterministic, 100% offline security, privacy, and context audit on `root`."""
    t0 = time.perf_counter()
    resolved = root.resolve()
    proj_cfg = load_project_config(resolved)

    if config is None:
        raw_max_tok = proj_cfg.get("max_startup_tokens", 12_000)
        max_tok = int(raw_max_tok) if isinstance(raw_max_tok, (int, float, str)) else 12_000
        raw_ignore = proj_cfg.get("ignore_rules", [])
        ignore_rules = tuple(str(r) for r in raw_ignore) if isinstance(raw_ignore, list) else ()
        raw_excl = proj_cfg.get("exclude", [])
        exclude_globs = tuple(str(g) for g in raw_excl) if isinstance(raw_excl, list) else ()
        cfg = ScanConfig(
            max_startup_tokens=max_tok,
            ignore_rules=ignore_rules,
            exclude_globs=exclude_globs,
        )
    else:
        cfg = config

    index = discover_workspace(resolved, exclude_globs=cfg.exclude_globs)
    findings: list[Finding] = []
    capability_nodes: list[ServerCapabilityNode] = []
    trifecta_paths: list[TrifectaPath] = []
    token_breakdowns: list[TokenBreakdown] = []
    startup_tokens = 0
    on_demand_tokens = 0

    run_inbound = cfg.mode in {"check", "inbound"}
    run_outbound = cfg.mode in {"check", "outbound"}
    run_context = cfg.mode in {"check", "budget"}

    # 1. Inbound Prompt-Injection, Hooks, and MCP Capability Graph
    if run_inbound or run_outbound:
        all_mcp_servers: list[NormalizedMCPServer] = []
        for art in index.agent_artifacts:
            try:
                raw = art.abs_path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue

            if run_inbound:
                findings.extend(analyze_unicode_and_injection(art, raw))
                findings.extend(analyze_hooks_and_tasks(art, raw))

            if art.kind == "mcp_config" or art.rel_path.endswith(".codex/config.toml"):
                all_mcp_servers.extend(extract_mcp_servers(art.rel_path, raw))

        if all_mcp_servers:
            mcp_findings, capability_nodes, trifecta_paths = analyze_mcp_capabilities(all_mcp_servers)
            for mf in mcp_findings:
                if (mf.direction == Direction.INBOUND and run_inbound) or (
                    mf.direction == Direction.OUTBOUND and run_outbound
                ):
                    findings.append(mf)

    # 2. Outbound Workstation Privacy, PII & Secret Leak Firewall
    if run_outbound:
        findings.extend(
            analyze_outbound_privacy(
                index,
                scan_git_history=cfg.scan_git_history,
                self_env_check=cfg.self_env_check,
            )
        )

    # 3. Context Grounding, Token Tax & Cross-Agent Drift
    if run_context:
        ctx_findings, token_breakdowns, startup_tokens, on_demand_tokens = analyze_context_health(
            index,
            max_startup_tokens=cfg.max_startup_tokens,
            max_single_file_tokens=cfg.max_single_file_tokens,
        )
        findings.extend(ctx_findings)

    # Filter ignored rules and sort findings deterministically by severity -> file -> line
    ignored_set = set(cfg.ignore_rules)
    filtered = [f for f in findings if f.rule_id not in ignored_set]
    filtered.sort(key=lambda f: (-f.severity.rank, f.file_path, f.line, f.rule_id))

    # Estimate monthly API token tax assuming 80 turns/workday * 22 days @ $3.00 / 1M input tokens
    monthly_cost = (startup_tokens * 80 * 22 / 1_000_000.0) * 3.00

    scorecard = _compute_scorecard(filtered, cfg.mode)
    elapsed_ms = (time.perf_counter() - t0) * 1000.0

    return ScanReport(
        target_name=index.target_name,
        detected_ecosystems=index.ecosystems,
        scanned_files_count=len(index.text_files),
        agent_artifacts_count=len(index.agent_artifacts),
        duration_ms=elapsed_ms,
        findings=filtered,
        capability_nodes=capability_nodes,
        trifecta_paths=trifecta_paths,
        token_breakdowns=token_breakdowns,
        startup_tokens_total=startup_tokens,
        on_demand_tokens_total=on_demand_tokens,
        estimated_monthly_cost_usd=monthly_cost,
        scorecard=scorecard,
    )
