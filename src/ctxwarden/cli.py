"""Command-line interface for ctxwarden."""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence
from pathlib import Path

from ctxwarden import __version__
from ctxwarden.autofix import (
    generate_grounded_agents_md,
    install_git_pre_commit_hook,
    scrub_invisible_unicode,
    sync_agent_instructions,
)
from ctxwarden.discovery import discover_workspace
from ctxwarden.engine import ScanConfig, load_project_config, scan_workspace
from ctxwarden.mcp_server import serve_mcp_stdio
from ctxwarden.reporters.badge import render_svg_badge
from ctxwarden.reporters.html_report import render_html_report
from ctxwarden.reporters.json_report import render_json_report
from ctxwarden.reporters.sarif import render_sarif_report
from ctxwarden.reporters.terminal import render_terminal_report

_SUBCOMMANDS = frozenset(
    {
        "check",
        "inbound",
        "outbound",
        "budget",
        "init",
        "sync",
        "scrub",
        "install-hook",
        "badge",
        "mcp",
    }
)


def _add_common_scan_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "path",
        nargs="?",
        default=".",
        help="Target workspace or repository directory (default: current directory).",
    )
    parser.add_argument(
        "-f",
        "--format",
        choices=("terminal", "json", "sarif", "html"),
        default="terminal",
        help="Output report format (default: terminal).",
    )
    parser.add_argument(
        "-o",
        "--output",
        default="",
        help="Write formatted output report to FILE instead of stdout.",
    )
    parser.add_argument(
        "--badge",
        default="",
        metavar="SVG_PATH",
        help="Also generate a Shields-style SVG score badge at SVG_PATH.",
    )
    parser.add_argument(
        "--fail-on",
        choices=("critical", "high", "medium", "low", "none"),
        default="",
        help="Exit with code 1 if any finding meets or exceeds this severity (default: high).",
    )
    parser.add_argument(
        "--git-history",
        dest="git_history",
        action="store_true",
        default=True,
        help="Audit recent git commit metadata for non-noreply email and identity leaks (default).",
    )
    parser.add_argument(
        "--no-git-history",
        dest="git_history",
        action="store_false",
        help="Skip git commit history metadata scanning.",
    )
    parser.add_argument(
        "--no-self-check",
        dest="self_check",
        action="store_false",
        default=True,
        help="Disable volatile in-memory matching against current machine OS username/hostname.",
    )
    parser.add_argument(
        "--max-tokens",
        type=int,
        default=0,
        help="Override maximum recommended startup token budget (default: 12000).",
    )
    parser.add_argument(
        "--ignore",
        default="",
        help="Comma-separated rule IDs to suppress (e.g., CTX005,PRV005).",
    )
    parser.add_argument(
        "--no-color",
        action="store_true",
        help="Disable ANSI terminal colors.",
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ctxwarden",
        description=(
            "ctxwarden — Bidirectional security, privacy-leak, and context-rot firewall "
            "for AI coding agents (Codex, Claude Code, Cursor, Copilot, MCP)."
        ),
    )
    parser.add_argument(
        "-V",
        "--version",
        action="version",
        version=f"ctxwarden {__version__}",
    )

    sub = parser.add_subparsers(dest="command")

    for mode_cmd, help_msg in (
        ("check", "Run full 360-degree audit (inbound security + outbound privacy + context health)."),
        ("inbound", "Audit only inbound agent threats (Unicode prompt injection, hooks, MCP Lethal Trifecta)."),
        ("outbound", "Audit only outbound workstation privacy leaks (home paths, local OS user, IPs, git emails, secrets)."),
        ("budget", "Audit only agent context token tax, dead path/script references, and cross-agent drift."),
    ):
        p_scan = sub.add_parser(mode_cmd, help=help_msg)
        _add_common_scan_args(p_scan)

    p_init = sub.add_parser("init", help="Generate a grounded, token-lean AGENTS.md from workspace manifests.")
    p_init.add_argument("path", nargs="?", default=".", help="Workspace root directory.")
    p_init.add_argument("--force", action="store_true", help="Overwrite existing AGENTS.md.")
    p_init.add_argument("--sync", action="store_true", help="Also sync CLAUDE.md to reference AGENTS.md.")

    p_sync = sub.add_parser("sync", help="Synchronize CLAUDE.md (and optional Cursor rule) with canonical AGENTS.md.")
    p_sync.add_argument("path", nargs="?", default=".", help="Workspace root directory.")
    p_sync.add_argument("--cursor", action="store_true", help="Also generate .cursor/rules/00-agents-canonical.mdc.")

    p_scrub = sub.add_parser("scrub", help="Strip invisible Unicode Tag, BiDi, and zero-width characters from agent files.")
    p_scrub.add_argument("path", nargs="?", default=".", help="Workspace root directory.")

    p_hook = sub.add_parser("install-hook", help="Install local Git pre-commit security & privacy airlock.")
    p_hook.add_argument("path", nargs="?", default=".", help="Git repository root directory.")

    p_badge = sub.add_parser("badge", help="Generate an SVG Agent Safety & Readiness score badge.")
    p_badge.add_argument("path", nargs="?", default=".", help="Workspace root directory.")
    p_badge.add_argument("-o", "--output", default="ctxwarden-badge.svg", help="Output SVG path.")

    sub.add_parser("mcp", help="Start built-in Model Context Protocol (MCP) stdio server.")
    return parser


def _run_scan_command(args: argparse.Namespace, mode: str) -> int:
    target = Path(args.path)
    if not target.exists() or not target.is_dir():
        print(f"ctxwarden: error: target directory does not exist: {args.path}", file=sys.stderr)
        return 2

    proj_cfg = load_project_config(target.resolve())
    default_fail = str(proj_cfg.get("fail_on") or "high")
    fail_on = args.fail_on or (default_fail if default_fail in {"critical", "high", "medium", "low", "none"} else "high")

    raw_max_tok = proj_cfg.get("max_startup_tokens", 12_000)
    cfg_max_tok = int(raw_max_tok) if isinstance(raw_max_tok, (int, float, str)) else 12_000
    max_tok = args.max_tokens if args.max_tokens > 0 else cfg_max_tok

    cfg_ignore = proj_cfg.get("ignore_rules", [])
    ignore_list = [str(r) for r in cfg_ignore] if isinstance(cfg_ignore, list) else []
    if args.ignore:
        ignore_list.extend(tok.strip().upper() for tok in args.ignore.split(",") if tok.strip())

    raw_excl = proj_cfg.get("exclude", [])
    excl_tuple = tuple(str(g) for g in raw_excl) if isinstance(raw_excl, list) else ()

    scan_cfg = ScanConfig(
        mode=mode,
        scan_git_history=bool(args.git_history),
        self_env_check=bool(args.self_check),
        max_startup_tokens=max_tok,
        ignore_rules=tuple(sorted(set(ignore_list))),
        exclude_globs=excl_tuple,
    )
    report = scan_workspace(target, scan_cfg)

    if args.badge:
        badge_path = Path(args.badge)
        badge_path.parent.mkdir(parents=True, exist_ok=True)
        badge_path.write_text(render_svg_badge(report.scorecard), encoding="utf-8")

    if args.format == "json":
        rendered = render_json_report(report)
    elif args.format == "sarif":
        rendered = render_sarif_report(report, version=__version__)
    elif args.format == "html":
        rendered = render_html_report(report)
    else:
        rendered = render_terminal_report(
            report,
            no_color=bool(args.no_color or args.output),
            show_budget_table=(mode in {"check", "budget"}),
        )

    if args.output:
        out_path = Path(args.output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(rendered + "\n", encoding="utf-8")
    else:
        print(rendered)

    return 1 if report.should_fail(fail_on) else 0


def main(argv: Sequence[str] | None = None) -> int:
    raw_args = list(sys.argv[1:] if argv is None else argv)

    # Zero-config UX: `uvx ctxwarden` or `ctxwarden ./my-repo` defaults cleanly to `check`
    if not raw_args:
        raw_args = ["check", "."]
    elif raw_args[0] not in _SUBCOMMANDS and raw_args[0] not in {"-h", "--help", "-V", "--version"}:
        raw_args = ["check", *raw_args]

    parser = build_parser()
    args = parser.parse_args(raw_args)
    cmd = str(args.command or "check")

    if cmd in {"check", "inbound", "outbound", "budget"}:
        return _run_scan_command(args, mode=cmd)

    if cmd == "mcp":
        return serve_mcp_stdio()

    if cmd == "init":
        root = Path(args.path).resolve()
        dest = root / "AGENTS.md"
        if dest.exists() and not args.force:
            print("ctxwarden: AGENTS.md already exists (pass --force to overwrite).", file=sys.stderr)
            return 1
        dest.write_text(generate_grounded_agents_md(root), encoding="utf-8")
        print("✔ Generated grounded AGENTS.md")
        if args.sync:
            synced = sync_agent_instructions(root)
            print(f"✔ Synchronized {', '.join(synced)}")
        return 0

    if cmd == "sync":
        root = Path(args.path).resolve()
        try:
            synced = sync_agent_instructions(root, write_cursor_rule=bool(args.cursor))
        except FileNotFoundError as exc:
            print(f"ctxwarden: {exc}", file=sys.stderr)
            return 1
        print(f"✔ Synchronized {', '.join(synced)} -> canonical AGENTS.md")
        return 0

    if cmd == "scrub":
        root = Path(args.path).resolve()
        idx = discover_workspace(root)
        rel_targets = [a.rel_path for a in idx.agent_artifacts]
        cleaned = scrub_invisible_unicode(root, rel_targets)
        if cleaned:
            print(f"✔ Scrubbed invisible Unicode characters from: {', '.join(cleaned)}")
        else:
            print("✔ All agent artifacts are free of invisible Unicode control characters.")
        return 0

    if cmd == "install-hook":
        root = Path(args.path).resolve()
        try:
            hook_path = install_git_pre_commit_hook(root)
        except FileNotFoundError as exc:
            print(f"ctxwarden: {exc}", file=sys.stderr)
            return 1
        rel_hook = hook_path.relative_to(root).as_posix()
        print(f"✔ Installed ctxwarden pre-commit airlock at {rel_hook}")
        return 0

    if cmd == "badge":
        root = Path(args.path).resolve()
        report = scan_workspace(root)
        out_file = Path(args.output)
        out_file.parent.mkdir(parents=True, exist_ok=True)
        out_file.write_text(render_svg_badge(report.scorecard), encoding="utf-8")
        print(f"✔ Wrote score badge ({report.scorecard.overall}/100 {report.scorecard.grade}) to {args.output}")
        return 0

    return 0
