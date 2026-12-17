"""Workspace discovery for AI coding agent artifacts and repository files."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

SKIP_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        ".venv",
        "venv",
        "env",
        "node_modules",
        "__pycache__",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        ".tox",
        ".nox",
        "dist",
        "build",
        ".eggs",
        "htmlcov",
        ".next",
        ".nuxt",
        "target",
    }
)

BINARY_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".png",
        ".jpg",
        ".jpeg",
        ".gif",
        ".webp",
        ".ico",
        ".pdf",
        ".zip",
        ".tar",
        ".gz",
        ".bz2",
        ".xz",
        ".7z",
        ".whl",
        ".so",
        ".dylib",
        ".dll",
        ".exe",
        ".bin",
        ".pt",
        ".pth",
        ".onnx",
        ".safetensors",
        ".mp4",
        ".mov",
        ".mp3",
        ".wav",
        ".woff",
        ".woff2",
        ".ttf",
        ".eot",
        ".pyc",
        ".pyo",
    }
)


@dataclass(frozen=True)
class AgentArtifact:
    """Discovered AI coding agent configuration, rule, hook, skill, or MCP manifest."""

    rel_path: str
    abs_path: Path
    ecosystem: str
    kind: str  # "instructions" | "skill" | "mcp_config" | "hooks_settings" | "ide_tasks"
    always_loaded: bool


@dataclass
class WorkspaceIndex:
    """Normalized relative-path index of a workspace."""

    root: Path
    target_name: str
    all_rel_paths: set[str] = field(default_factory=set)
    all_rel_dirs: set[str] = field(default_factory=set)
    text_files: list[tuple[str, Path]] = field(default_factory=list)
    agent_artifacts: list[AgentArtifact] = field(default_factory=list)
    ecosystems: list[str] = field(default_factory=list)


def _classify_agent_artifact(rel_posix: str) -> tuple[str, str, bool] | None:
    """Classify a relative POSIX path into (ecosystem, kind, always_loaded) or None."""
    name = Path(rel_posix).name
    lower_rel = rel_posix.lower()

    # OpenAI Codex
    if name in {"AGENTS.md", "AGENTS.override.md"}:
        return ("OpenAI Codex", "instructions", True)
    if rel_posix == ".codex/config.toml" or lower_rel.endswith("/.codex/config.toml"):
        return ("OpenAI Codex", "hooks_settings", False)
    if ".codex/skills/" in lower_rel and name == "SKILL.md":
        return ("OpenAI Codex", "skill", False)

    # Anthropic Claude Code
    if name in {"CLAUDE.md", "CLAUDE.local.md"} or rel_posix == ".claude/CLAUDE.md":
        return ("Claude Code", "instructions", True)
    if rel_posix in {".claude/settings.json", ".claude/settings.local.json"}:
        return ("Claude Code", "hooks_settings", False)
    if lower_rel.startswith(".claude/commands/") and lower_rel.endswith(".md"):
        return ("Claude Code", "skill", False)
    if ".claude/skills/" in lower_rel and name == "SKILL.md":
        return ("Claude Code", "skill", False)
    if lower_rel.startswith(".claude/agents/") and lower_rel.endswith(".md"):
        return ("Claude Code", "skill", False)

    # Cursor
    if rel_posix == ".cursorrules":
        return ("Cursor", "instructions", True)
    if lower_rel.startswith(".cursor/rules/") and lower_rel.endswith((".mdc", ".md")):
        return ("Cursor", "instructions", True)
    if rel_posix == ".cursor/mcp.json":
        return ("Cursor", "mcp_config", True)

    # GitHub Copilot
    if rel_posix == ".github/copilot-instructions.md":
        return ("GitHub Copilot", "instructions", True)
    if lower_rel.startswith(".github/instructions/") and lower_rel.endswith(".instructions.md"):
        return ("GitHub Copilot", "instructions", False)
    if lower_rel.startswith(".github/prompts/") and lower_rel.endswith(".prompt.md"):
        return ("GitHub Copilot", "skill", False)

    # Windsurf / Cline / Roo
    if rel_posix == ".windsurfrules" or (
        lower_rel.startswith(".windsurf/rules/") and lower_rel.endswith(".md")
    ):
        return ("Windsurf", "instructions", True)
    if rel_posix == ".clinerules" or (
        lower_rel.startswith(".roo/rules/") and lower_rel.endswith(".md")
    ):
        return ("Cline / Roo", "instructions", True)

    # Gemini / Antigravity
    if name == "GEMINI.md" or (
        lower_rel.startswith(".agent/rules/") and lower_rel.endswith(".md")
    ):
        return ("Gemini / Antigravity", "instructions", True)
    if rel_posix == ".gemini/settings.json":
        return ("Gemini / Antigravity", "hooks_settings", False)
    if ".agent/skills/" in lower_rel and name == "SKILL.md":
        return ("Gemini / Antigravity", "skill", False)

    # Generic Skills & MCP
    if name == "SKILL.md":
        return ("Agent Skills", "skill", False)
    if rel_posix in {".mcp.json", "mcp.json", ".vscode/mcp.json"}:
        return ("MCP", "mcp_config", True)

    # VS Code auto-run tasks
    if rel_posix == ".vscode/tasks.json":
        return ("VS Code", "ide_tasks", False)

    return None


def is_probably_text(path: Path, max_bytes: int = 1_048_576) -> bool:
    """Return True if path is a regular text file within max_bytes."""
    if path.suffix.lower() in BINARY_EXTENSIONS:
        return False
    try:
        stat = path.stat()
        if stat.st_size > max_bytes:
            return False
        with path.open("rb") as fh:
            chunk = fh.read(4096)
        return b"\x00" not in chunk
    except OSError:
        return False


def discover_workspace(root: Path, exclude_globs: tuple[str, ...] = ()) -> WorkspaceIndex:
    """Index workspace files and AI coding agent artifacts using privacy-safe relative paths."""
    resolved_root = root.resolve()
    target_name = resolved_root.name or "workspace"
    index = WorkspaceIndex(root=resolved_root, target_name=target_name)
    ecosystems_seen: set[str] = set()

    for current_dir, dirnames, filenames in os.walk(resolved_root, topdown=True):
        # Prune heavy or VCS directories in place while preserving dot-config dirs like .claude/.codex/.cursor
        dirnames[:] = sorted(
            d for d in dirnames if d not in SKIP_DIRS and not d.endswith(".egg-info")
        )

        cur_path = Path(current_dir)
        if cur_path != resolved_root:
            rel_dir = cur_path.relative_to(resolved_root).as_posix()
            index.all_rel_dirs.add(rel_dir)

        for fname in sorted(filenames):
            fpath = cur_path / fname
            if fpath.is_symlink():
                continue
            rel_posix = fpath.relative_to(resolved_root).as_posix()
            if any(Path(rel_posix).match(pattern) for pattern in exclude_globs):
                continue

            index.all_rel_paths.add(rel_posix)

            classified = _classify_agent_artifact(rel_posix)
            if classified is not None:
                ecosystem, kind, always_loaded = classified
                ecosystems_seen.add(ecosystem)
                index.agent_artifacts.append(
                    AgentArtifact(
                        rel_path=rel_posix,
                        abs_path=fpath,
                        ecosystem=ecosystem,
                        kind=kind,
                        always_loaded=always_loaded,
                    )
                )

            if is_probably_text(fpath):
                index.text_files.append((rel_posix, fpath))

    index.ecosystems = sorted(ecosystems_seen)
    return index
