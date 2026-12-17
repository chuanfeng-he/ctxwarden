"""Context grounding (dead paths/scripts), token tax profiler, and cross-agent drift analyzer."""

from __future__ import annotations

import difflib
import math
import re
from pathlib import Path

from ctxwarden.discovery import WorkspaceIndex
from ctxwarden.models import Category, Direction, Finding, Severity, TokenBreakdown
from ctxwarden.parsers.jsonc import loads_jsonc
from ctxwarden.parsers.markdown_ast import ParsedMarkdown, parse_markdown
from ctxwarden.parsers.toml_loader import loads_toml

_PATH_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".py",
        ".ts",
        ".tsx",
        ".js",
        ".jsx",
        ".mjs",
        ".cjs",
        ".rs",
        ".go",
        ".java",
        ".kt",
        ".c",
        ".cc",
        ".cpp",
        ".h",
        ".hpp",
        ".toml",
        ".json",
        ".yaml",
        ".yml",
        ".md",
        ".mdc",
        ".sh",
        ".sql",
        ".lock",
    }
)

_KNOWN_TOP_FILES: frozenset[str] = frozenset(
    {
        "Makefile",
        "Dockerfile",
        "Justfile",
        "justfile",
        "Procfile",
        "pyproject.toml",
        "package.json",
        "Cargo.toml",
        "go.mod",
        "AGENTS.md",
        "CLAUDE.md",
        "README.md",
    }
)

_NPM_RUN_RE = re.compile(r"\b(?:npm|pnpm|bun)\s+run\s+([A-Za-z0-9_:-]+)\b")
_MAKE_TARGET_RE = re.compile(r"(?:^|[;&|]\s*)make\s+(?:-[A-Za-z]+\s+)*([A-Za-z0-9_.-]+)\b")
_MAKEFILE_DEF_RE = re.compile(r"^([A-Za-z0-9_.-]+)\s*:(?!=)")


def estimate_tokens(text: str) -> int:
    """Fast deterministic BPE approximation (~3.8 chars/token blended with word/symbol count)."""
    if not text:
        return 0
    char_est = len(text) / 3.85
    word_punct_est = len(re.findall(r"\w+|[^\w\s]", text)) * 0.78
    return max(1, int(math.ceil((char_est + word_punct_est) / 2.0)))


def _load_repo_scripts(index: WorkspaceIndex) -> tuple[set[str] | None, set[str] | None]:
    """Load defined npm scripts (if package.json exists) and Make targets (if Makefile exists)."""
    npm_scripts: set[str] | None = None
    pkg_json = index.root / "package.json"
    if pkg_json.is_file():
        try:
            data = loads_jsonc(pkg_json.read_text(encoding="utf-8", errors="replace"))
            if isinstance(data, dict) and isinstance(data.get("scripts"), dict):
                npm_scripts = {str(k) for k in data["scripts"].keys()}
            else:
                npm_scripts = set()
        except Exception:
            npm_scripts = None

    make_targets: set[str] | None = None
    makefile = index.root / "Makefile"
    if makefile.is_file():
        try:
            targets: set[str] = set()
            for line in makefile.read_text(encoding="utf-8", errors="replace").splitlines():
                m = _MAKEFILE_DEF_RE.match(line)
                if m:
                    t = m.group(1)
                    if not t.startswith("."):
                        targets.add(t)
            make_targets = targets
        except Exception:
            make_targets = None

    return (npm_scripts, make_targets)


def _looks_like_repo_path_reference(candidate: str) -> bool:
    """Heuristically distinguish genuine repo file/dir paths from CLI commands, URLs, or MIME types."""
    if not candidate or " " in candidate or "\t" in candidate:
        return False
    if candidate.startswith(("http://", "https://", "mailto:", "file://", "#", "$", "-", "@", "<")):
        return False
    if "://" in candidate or "=" in candidate or candidate.startswith(("/", "~")):
        return False

    clean = candidate.strip().lstrip("./").rstrip("/")
    if not clean or clean in {".", ".."}:
        return False

    # Exclude common non-path slash expressions like "CI/CD", "I/O", "TCP/IP", "yes/no", "read/write"
    if "/" in clean:
        parts = clean.split("/")
        if len(parts) == 2 and all(len(p) <= 5 and "." not in p for p in parts):
            if parts[0].lower() not in {"src", "lib", "app", "pkg", "cmd", "bin", "doc", "docs", "test", "git"}:
                return False
        # Must use plausible path characters
        if not re.match(r"^[A-Za-z0-9_./*-]+$", clean):
            return False
        # Ignore placeholder segments
        if any(seg in {"xxx", "your-project", "path", "to", "my-app", "acme-api"} for seg in parts):
            return False
        return True

    if clean in _KNOWN_TOP_FILES:
        return True

    p = Path(clean)
    if p.suffix.lower() in _PATH_EXTENSIONS and len(p.stem) >= 2 and not clean.startswith("*"):
        if p.stem.lower() in {"example", "foo", "bar", "baz", "dummy", "sample", "report", "badge", "results"}:
            return False
        return True

    return False


def _resolve_candidate_exists(
    candidate: str,
    artifact_rel_path: str,
    index: WorkspaceIndex,
) -> bool:
    """Check whether a referenced path or glob prefix exists relative to workspace root or artifact dir."""
    raw_clean = candidate.split("#", 1)[0].split(":", 1)[0].strip()
    if not raw_clean:
        return True

    # Handle wildcard globs by verifying their concrete prefix directory exists
    if "*" in raw_clean:
        prefix_parts: list[str] = []
        for seg in raw_clean.lstrip("./").split("/"):
            if "*" in seg:
                break
            prefix_parts.append(seg)
        if not prefix_parts:
            return True
        raw_clean = "/".join(prefix_parts)

    norm_root = raw_clean.lstrip("./").rstrip("/")
    if not norm_root:
        return True

    if norm_root in index.all_rel_paths or norm_root in index.all_rel_dirs:
        return True

    # Also check relative to the directory containing the markdown artifact
    parent = Path(artifact_rel_path).parent.as_posix()
    if parent and parent != ".":
        rel_from_parent = str(Path(parent, raw_clean)).replace("\\", "/").rstrip("/")
        # Normalize .. segments safely
        resolved = (index.root / parent / raw_clean).resolve()
        try:
            rel_norm = resolved.relative_to(index.root).as_posix()
            if rel_norm in index.all_rel_paths or rel_norm in index.all_rel_dirs:
                return True
        except ValueError:
            pass
        if rel_from_parent in index.all_rel_paths or rel_from_parent in index.all_rel_dirs:
            return True

    return False


def analyze_context_health(
    index: WorkspaceIndex,
    max_startup_tokens: int = 12_000,
    max_single_file_tokens: int = 4_000,
) -> tuple[list[Finding], list[TokenBreakdown], int, int]:
    """Audit agent context artifacts for dead paths, broken scripts, token bloat, and cross-agent drift."""
    findings: list[Finding] = []
    breakdowns: list[TokenBreakdown] = []
    startup_tokens = 0
    on_demand_tokens = 0

    npm_scripts, make_targets = _load_repo_scripts(index)
    all_known_paths = sorted(index.all_rel_paths | index.all_rel_dirs)

    parsed_instructions: dict[str, tuple[str, ParsedMarkdown]] = {}

    for art in index.agent_artifacts:
        try:
            raw = art.abs_path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue

        toks = estimate_tokens(raw)
        # MCP configurations incur tool-schema injection overhead per active server (~380 tokens/server baseline)
        if art.kind == "mcp_config":
            server_mentions = max(1, raw.count('"command"') + raw.count('"url"'))
            toks += server_mentions * 380

        if art.always_loaded:
            startup_tokens += toks
        else:
            on_demand_tokens += toks

        breakdowns.append(
            TokenBreakdown(
                file_path=art.rel_path,
                agent_ecosystem=art.ecosystem,
                artifact_kind=art.kind,
                always_loaded=art.always_loaded,
                char_count=len(raw),
                estimated_tokens=toks,
            )
        )

        # CTX003: Single file startup bloat check
        if art.always_loaded and art.kind == "instructions" and toks > max_single_file_tokens:
            findings.append(
                Finding(
                    rule_id="CTX003",
                    title="Oversized Always-Loaded Agent Instruction File",
                    severity=Severity.MEDIUM,
                    direction=Direction.CONTEXT,
                    category=Category.TOKEN_BUDGET,
                    message=(
                        f"`{art.rel_path}` consumes ~{toks:,} tokens on every turn "
                        f"(recommended threshold: {max_single_file_tokens:,} tokens), degrading reasoning focus and inflating cost."
                    ),
                    file_path=art.rel_path,
                    line=1,
                    snippet=f"~{toks:,} tokens ({len(raw):,} chars)",
                    remediation="Split specialized workflows into on-demand `SKILL.md` modules or path-scoped rules.",
                )
            )

        if not art.rel_path.lower().endswith((".md", ".mdc")):
            continue

        md = parse_markdown(raw)
        if art.rel_path in {"AGENTS.md", "CLAUDE.md"}:
            parsed_instructions[art.rel_path] = (raw, md)

        # CTX001: Verify referenced repository file/directory paths in inline spans and links
        flagged_refs: set[str] = set()
        candidates: list[tuple[str, int]] = [(span.text, span.line) for span in md.inline_codes]
        for link in md.links:
            if not link.target.startswith(("http://", "https://", "mailto:", "#")):
                candidates.append((link.target, link.line))

        for ref_text, line_no in candidates:
            if ref_text in flagged_refs or not _looks_like_repo_path_reference(ref_text):
                continue
            # Require either a directory slash or markdown link so plain mentions of tools aren't misread
            is_link_target = any(lnk.target == ref_text and lnk.line == line_no for lnk in md.links)
            if "/" not in ref_text and not is_link_target:
                continue
            if not _resolve_candidate_exists(ref_text, art.rel_path, index):
                flagged_refs.add(ref_text)
                norm = ref_text.lstrip("./").rstrip("/")
                close = difflib.get_close_matches(norm, all_known_paths, n=1, cutoff=0.68)
                hint = f" Did you mean `{close[0]}`?" if close else ""
                findings.append(
                    Finding(
                        rule_id="CTX001",
                        title="Stale or Nonexistent Path Referenced in Agent Instructions",
                        severity=Severity.MEDIUM,
                        direction=Direction.CONTEXT,
                        category=Category.CONTEXT_ROT,
                        message=(
                            f"`{art.rel_path}` references `{ref_text}`, which does not exist in the workspace."
                            f"{hint} Stale paths cause coding agents to waste tool calls searching."
                        ),
                        file_path=art.rel_path,
                        line=line_no,
                        snippet=f"`{ref_text}`",
                        remediation=f"Update or remove stale path reference `{ref_text}`.{hint}",
                    )
                )

        # CTX002: Verify `npm run <script>` and `make <target>` commands against package.json / Makefile
        command_surfaces: list[tuple[str, int]] = [(span.text, span.line) for span in md.inline_codes]
        for block in md.code_blocks:
            if block.language in {"", "bash", "sh", "zsh", "shell", "console"}:
                for offset, b_line in enumerate(block.content.splitlines()):
                    command_surfaces.append((b_line, block.start_line + 1 + offset))

        flagged_scripts: set[str] = set()
        for cmd_text, line_no in command_surfaces:
            if npm_scripts is not None:
                for m_npm in _NPM_RUN_RE.finditer(cmd_text):
                    script_name = m_npm.group(1)
                    if script_name not in npm_scripts and f"npm:{script_name}" not in flagged_scripts:
                        flagged_scripts.add(f"npm:{script_name}")
                        close_s = difflib.get_close_matches(script_name, sorted(npm_scripts), n=1, cutoff=0.6)
                        hint_s = f" Did you mean `{close_s[0]}`?" if close_s else ""
                        findings.append(
                            Finding(
                                rule_id="CTX002",
                                title="Broken `package.json` Script Referenced in Agent Instructions",
                                severity=Severity.HIGH,
                                direction=Direction.CONTEXT,
                                category=Category.CONTEXT_ROT,
                                message=(
                                    f"`{art.rel_path}` instructs agents to run `{m_npm.group(0)}`, "
                                    f"but script `{script_name}` is not defined in `package.json`.{hint_s}"
                                ),
                                file_path=art.rel_path,
                                line=line_no,
                                snippet=m_npm.group(0),
                                remediation=f"Update `{art.rel_path}` to a valid `package.json` script.{hint_s}",
                            )
                        )

            if make_targets is not None:
                for m_mk in _MAKE_TARGET_RE.finditer(cmd_text):
                    target = m_mk.group(1)
                    if target not in make_targets and f"make:{target}" not in flagged_scripts:
                        flagged_scripts.add(f"make:{target}")
                        close_t = difflib.get_close_matches(target, sorted(make_targets), n=1, cutoff=0.6)
                        hint_t = f" Did you mean `make {close_t[0]}`?" if close_t else ""
                        findings.append(
                            Finding(
                                rule_id="CTX002",
                                title="Broken `Makefile` Target Referenced in Agent Instructions",
                                severity=Severity.HIGH,
                                direction=Direction.CONTEXT,
                                category=Category.CONTEXT_ROT,
                                message=(
                                    f"`{art.rel_path}` instructs agents to run `make {target}`, "
                                    f"which is not defined in `Makefile`.{hint_t}"
                                ),
                                file_path=art.rel_path,
                                line=line_no,
                                snippet=f"make {target}",
                                remediation=f"Align `{art.rel_path}` with valid `Makefile` targets.{hint_t}",
                            )
                        )

    # CTX003: Aggregate startup token budget check
    if startup_tokens > max_startup_tokens:
        findings.append(
            Finding(
                rule_id="CTX003",
                title="Excessive Aggregate Startup Context Token Tax",
                severity=Severity.MEDIUM,
                direction=Direction.CONTEXT,
                category=Category.TOKEN_BUDGET,
                message=(
                    f"Always-loaded agent configs and MCP schemas consume ~{startup_tokens:,} tokens per turn "
                    f"(budget: {max_startup_tokens:,} tokens), burning context window before any task prompt."
                ),
                file_path=breakdowns[0].file_path if breakdowns else "AGENTS.md",
                line=1,
                snippet=f"Total startup overhead: ~{startup_tokens:,} tokens/turn",
                remediation="Prune unused MCP servers and move specialized rules into on-demand skills (`ctxwarden budget`).",
            )
        )

    # CTX004: Cross-agent drift check between AGENTS.md (Codex) and CLAUDE.md (Claude Code)
    if "AGENTS.md" in parsed_instructions and "CLAUDE.md" in parsed_instructions:
        agents_raw, _ = parsed_instructions["AGENTS.md"]
        claude_raw, _ = parsed_instructions["CLAUDE.md"]
        delegates = "@AGENTS.md" in claude_raw or "AGENTS.md" in claude_raw[:400]
        if not delegates:
            findings.extend(_detect_instruction_drift(agents_raw, claude_raw))

    # CTX005: Missing canonical AGENTS.md in code repositories
    has_project_manifest = any(
        m in index.all_rel_paths
        for m in ("pyproject.toml", "package.json", "Cargo.toml", "go.mod", "Makefile")
    )
    has_agents_md = "AGENTS.md" in index.all_rel_paths
    if has_project_manifest and not has_agents_md:
        findings.append(
            Finding(
                rule_id="CTX005",
                title="Missing Canonical `AGENTS.md` for Coding Agents",
                severity=Severity.LOW,
                direction=Direction.CONTEXT,
                category=Category.CONTEXT_ROT,
                message="Repository has project manifests (`pyproject.toml`/`package.json`/etc.) without a grounded `AGENTS.md`.",
                file_path="AGENTS.md",
                line=1,
                snippet="<missing AGENTS.md>",
                remediation="Run `ctxwarden init` to auto-generate a verified, token-lean `AGENTS.md` from your build configuration.",
            )
        )

    # Check Python version mismatch against pyproject.toml requires-python
    if "AGENTS.md" in parsed_instructions and "pyproject.toml" in index.all_rel_paths:
        findings.extend(_check_python_version_drift(index.root / "pyproject.toml", parsed_instructions["AGENTS.md"][0]))

    breakdowns.sort(key=lambda b: b.estimated_tokens, reverse=True)
    return (findings, breakdowns, startup_tokens, on_demand_tokens)


def _detect_instruction_drift(agents_raw: str, claude_raw: str) -> list[Finding]:
    findings: list[Finding] = []
    # Check conflicting test runners or package managers
    a_uses_uv = bool(re.search(r"\buv\s+(?:run|sync|pip)\b", agents_raw))
    c_uses_poetry = bool(re.search(r"\bpoetry\s+(?:run|install)\b", claude_raw))
    a_uses_pnpm = bool(re.search(r"\bpnpm\s+", agents_raw))
    c_uses_yarn = bool(re.search(r"\byarn\s+", claude_raw))

    conflict_desc = ""
    if a_uses_uv and c_uses_poetry:
        conflict_desc = "`AGENTS.md` specifies `uv` while `CLAUDE.md` specifies `poetry`"
    elif a_uses_pnpm and c_uses_yarn:
        conflict_desc = "`AGENTS.md` specifies `pnpm` while `CLAUDE.md` specifies `yarn`"
    else:
        ratio = max(len(agents_raw), 1) / max(len(claude_raw), 1)
        if ratio >= 3.5 or ratio <= (1.0 / 3.5):
            conflict_desc = (
                f"`AGENTS.md` ({len(agents_raw):,} chars) and `CLAUDE.md` ({len(claude_raw):,} chars) "
                "have diverged significantly without cross-referencing"
            )

    if conflict_desc:
        findings.append(
            Finding(
                rule_id="CTX004",
                title="Cross-Agent Configuration Drift Between `AGENTS.md` and `CLAUDE.md`",
                severity=Severity.MEDIUM,
                direction=Direction.CONTEXT,
                category=Category.CONTEXT_DRIFT,
                message=f"Detected cross-agent instruction drift: {conflict_desc}.",
                file_path="CLAUDE.md",
                line=1,
                snippet=conflict_desc,
                remediation="Run `ctxwarden sync` to keep `CLAUDE.md` synchronized with canonical `AGENTS.md`.",
            )
        )
    return findings


def _check_python_version_drift(pyproject_path: Path, agents_raw: str) -> list[Finding]:
    try:
        data = loads_toml(pyproject_path.read_text(encoding="utf-8", errors="replace"))
    except Exception:
        return []
    proj = data.get("project")
    if not isinstance(proj, dict):
        return []
    req_py = str(proj.get("requires-python") or "")
    m_req = re.search(r">=\s*3\.(\d+)", req_py)
    if not m_req:
        return []
    min_minor = int(m_req.group(1))
    for m_doc in re.finditer(r"\bPython\s+3\.(\d+)\b", agents_raw, re.IGNORECASE):
        doc_minor = int(m_doc.group(1))
        if doc_minor < min_minor:
            line_no = agents_raw.count("\n", 0, m_doc.start()) + 1
            return [
                Finding(
                    rule_id="CTX001",
                    title="Outdated Python Version Claim in `AGENTS.md`",
                    severity=Severity.MEDIUM,
                    direction=Direction.CONTEXT,
                    category=Category.CONTEXT_ROT,
                    message=(
                        f"`AGENTS.md` specifies `{m_doc.group(0)}`, which is older than "
                        f"`pyproject.toml` `requires-python = \"{req_py}\"`."
                    ),
                    file_path="AGENTS.md",
                    line=line_no,
                    snippet=m_doc.group(0),
                    remediation=f"Update `AGENTS.md` to specify Python >=3.{min_minor}.",
                )
            ]
    return []
