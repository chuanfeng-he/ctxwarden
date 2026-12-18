"""Generators and remediation utilities: `init`, `sync`, `scrub`, and `install-hook`."""

from __future__ import annotations

import os
import stat
from pathlib import Path

from ctxwarden.parsers.jsonc import loads_jsonc
from ctxwarden.parsers.toml_loader import loads_toml


def _is_scrub_codepoint(cp: int) -> bool:
    return (0xE0000 <= cp <= 0xE007F) or cp in {
        0x202A,
        0x202B,
        0x202C,
        0x202D,
        0x202E,
        0x2066,
        0x2067,
        0x2068,
        0x2069,
        0x061C,
        0x200B,
        0x200C,
        0x200D,
        0x2060,
        0x180E,
    }


def generate_grounded_agents_md(root: Path) -> str:
    """Inspect real repository manifests and directory layout to synthesize a grounded, token-lean AGENTS.md."""
    resolved = root.resolve()
    proj_name = resolved.name or "project"
    commands: list[str] = []
    stack_notes: list[str] = []

    pyproject = resolved / "pyproject.toml"
    if pyproject.is_file():
        try:
            data = loads_toml(pyproject.read_text(encoding="utf-8", errors="replace"))
            proj = data.get("project", {}) if isinstance(data.get("project"), dict) else {}
            proj_name = str(proj.get("name") or proj_name)
            req_py = str(proj.get("requires-python") or ">=3.10")
            stack_notes.append(f"- **Language / Runtime**: Python (`{req_py}`)")
            commands.append("pytest")
            tool_sec = data.get("tool", {}) if isinstance(data.get("tool"), dict) else {}
            if "ruff" in tool_sec:
                commands.append("ruff check .")
            if "mypy" in tool_sec:
                commands.append("mypy")
        except Exception:
            stack_notes.append("- **Language / Runtime**: Python")

    pkg_json = resolved / "package.json"
    if pkg_json.is_file():
        try:
            pkg = loads_jsonc(pkg_json.read_text(encoding="utf-8", errors="replace"))
            if isinstance(pkg, dict):
                proj_name = str(pkg.get("name") or proj_name)
                stack_notes.append("- **Language / Runtime**: Node.js / TypeScript (`package.json`)")
                scripts = pkg.get("scripts")
                if isinstance(scripts, dict):
                    for candidate in ("test", "lint", "typecheck", "build"):
                        if candidate in scripts:
                            commands.append(f"npm run {candidate}")
        except Exception:
            pass

    if (resolved / "Cargo.toml").is_file():
        stack_notes.append("- **Language / Runtime**: Rust (`Cargo.toml`)")
        commands.extend(["cargo test", "cargo clippy --all-targets"])

    if (resolved / "go.mod").is_file():
        stack_notes.append("- **Language / Runtime**: Go (`go.mod`)")
        commands.extend(["go test ./...", "go vet ./..."])

    existing_dirs = [
        d
        for d in ("src", "lib", "app", "packages", "tests", "test", "docs", "scripts", "examples", ".github")
        if (resolved / d).is_dir()
    ]

    layout_lines = "\n".join(f"- `{d}/`" for d in existing_dirs) if existing_dirs else "- Root workspace layout"
    cmd_lines = "\n".join(f"```bash\n{c}\n```" for c in commands[:4]) if commands else "```bash\nctxwarden check .\n```"
    stack_section = "\n".join(stack_notes) if stack_notes else "- **Stack**: Polyglot repository"

    return (
        f"# AGENTS.md — {proj_name}\n\n"
        "Canonical, token-lean engineering guide for AI coding agents (OpenAI Codex, Claude Code, Cursor, Copilot).\n\n"
        "## Tech Stack\n\n"
        f"{stack_section}\n\n"
        "## Verified Directory Layout\n\n"
        f"{layout_lines}\n\n"
        "## Verification Commands\n\n"
        f"{cmd_lines}\n\n"
        "## Safety & Privacy Guardrails\n\n"
        "- Never commit absolute workstation paths, OS usernames, internal IPs, or plaintext secrets.\n"
        "- Run `ctxwarden check .` before opening a pull request.\n"
    )


def sync_agent_instructions(root: Path, write_cursor_rule: bool = False) -> list[str]:
    """Synchronize CLAUDE.md (and optionally .cursor/rules) to delegate cleanly to canonical AGENTS.md."""
    agents_file = root / "AGENTS.md"
    if not agents_file.is_file():
        raise FileNotFoundError("Cannot sync without a canonical `AGENTS.md`. Run `ctxwarden init` first.")

    updated: list[str] = []
    claude_file = root / "CLAUDE.md"
    claude_content = (
        "# CLAUDE.md\n\n"
        "All repository architecture, verification commands, and security guardrails are maintained "
        "in canonical [AGENTS.md](AGENTS.md).\n\n"
        "@AGENTS.md\n"
    )
    claude_file.write_text(claude_content, encoding="utf-8")
    updated.append("CLAUDE.md")

    if write_cursor_rule:
        cursor_dir = root / ".cursor" / "rules"
        cursor_dir.mkdir(parents=True, exist_ok=True)
        mdc_file = cursor_dir / "00-agents-canonical.mdc"
        agents_body = agents_file.read_text(encoding="utf-8", errors="replace")
        mdc_content = (
            "---\n"
            "description: Canonical project rules synchronized from AGENTS.md via ctxwarden\n"
            "alwaysApply: true\n"
            "---\n\n"
            f"{agents_body}"
        )
        mdc_file.write_text(mdc_content, encoding="utf-8")
        updated.append(".cursor/rules/00-agents-canonical.mdc")

    return updated


def scrub_invisible_unicode(root: Path, rel_paths: list[str]) -> list[str]:
    """Strip invisible Unicode Tags, BiDi overrides, and zero-width characters from specified relative files."""
    scrubbed_files: list[str] = []
    for rel in rel_paths:
        target = (root / rel).resolve()
        if not target.is_file():
            continue
        raw = target.read_text(encoding="utf-8", errors="replace")
        cleaned = "".join(ch for ch in raw if not _is_scrub_codepoint(ord(ch)))
        if cleaned != raw:
            target.write_text(cleaned, encoding="utf-8")
            scrubbed_files.append(rel)
    return scrubbed_files


def install_git_pre_commit_hook(root: Path) -> Path:
    """Install a fast local Git pre-commit airlock that blocks privacy leaks and inbound traps."""
    git_dir = root / ".git"
    if not git_dir.is_dir():
        raise FileNotFoundError("No `.git` directory found in target workspace.")

    hooks_dir = git_dir / "hooks"
    hooks_dir.mkdir(parents=True, exist_ok=True)
    hook_path = hooks_dir / "pre-commit"

    script = (
        "#!/usr/bin/env sh\n"
        "# Installed by ctxwarden install-hook — bidirectional AI agent security & privacy airlock\n"
        "set -e\n"
        "if [ -x .venv/bin/ctxwarden ]; then\n"
        "  exec .venv/bin/ctxwarden check . --fail-on high --no-git-history\n"
        "elif command -v ctxwarden >/dev/null 2>&1; then\n"
        "  exec ctxwarden check . --fail-on high --no-git-history\n"
        "elif [ -d src/ctxwarden ]; then\n"
        "  PYTHONPATH=src exec python3 -m ctxwarden check . --fail-on high --no-git-history\n"
        "elif python3 -c 'import ctxwarden' >/dev/null 2>&1; then\n"
        "  exec python3 -m ctxwarden check . --fail-on high --no-git-history\n"
        "elif command -v uvx >/dev/null 2>&1; then\n"
        "  exec uvx ctxwarden check . --fail-on high --no-git-history\n"
        "else\n"
        "  echo 'ctxwarden pre-commit: ctxwarden not found in PATH or Python environment' >&2\n"
        "  exit 1\n"
        "fi\n"
    )
    hook_path.write_text(script, encoding="utf-8")
    current_mode = os.stat(hook_path).st_mode
    os.chmod(hook_path, current_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return hook_path
