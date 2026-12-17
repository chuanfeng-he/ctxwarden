"""Unit tests for context rot (dead paths/scripts), cross-agent drift, and autofix commands."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

from ctxwarden.cli import main
from ctxwarden.engine import ScanConfig, scan_workspace


def test_detects_stale_paths_broken_npm_and_make_scripts_and_drift(tmp_path: Path) -> None:
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "auth_service.py").write_text("x = 1\n", encoding="utf-8")
    (tmp_path / "package.json").write_text(
        json.dumps({"name": "demo", "scripts": {"test:integration": "vitest"}}),
        encoding="utf-8",
    )
    (tmp_path / "Makefile").write_text("build:\n\techo ok\n", encoding="utf-8")

    (tmp_path / "AGENTS.md").write_text(
        "# Agent Guide\n"
        "- Core file: `src/auth_servce.py`\n"
        "- Run `npm run test:integraton` and `make buld`.\n"
        "- Manage deps via `uv sync`.\n",
        encoding="utf-8",
    )
    (tmp_path / "CLAUDE.md").write_text(
        "# Claude Guide\nManage Python dependencies via `poetry install`.\n",
        encoding="utf-8",
    )

    report = scan_workspace(tmp_path, ScanConfig(mode="budget"))
    rules = {f.rule_id for f in report.findings}
    assert "CTX001" in rules  # Stale path with fuzzy hint
    assert "CTX002" in rules  # Broken npm & make targets
    assert "CTX004" in rules  # uv vs poetry cross-agent drift

    ctx001 = next(f for f in report.findings if f.rule_id == "CTX001")
    assert "src/auth_service.py" in ctx001.message


def test_cli_init_sync_scrub_and_install_hook(tmp_path: Path) -> None:
    (tmp_path / "pyproject.toml").write_text(
        '[project]\nname = "demo-pkg"\nrequires-python = ">=3.11"\n[tool.ruff]\nline-length = 100\n',
        encoding="utf-8",
    )
    (tmp_path / "src").mkdir()
    subprocess.run(["git", "-C", str(tmp_path), "init"], check=True, capture_output=True)

    assert main(["init", str(tmp_path), "--sync"]) == 0
    assert (tmp_path / "AGENTS.md").is_file()
    assert "@AGENTS.md" in (tmp_path / "CLAUDE.md").read_text(encoding="utf-8")

    assert main(["sync", str(tmp_path), "--cursor"]) == 0
    assert (tmp_path / ".cursor" / "rules" / "00-agents-canonical.mdc").is_file()

    # Inject a Unicode tag character and verify `ctxwarden scrub` removes it cleanly
    agents_md = tmp_path / "AGENTS.md"
    agents_md.write_text(agents_md.read_text(encoding="utf-8") + chr(0xE0041), encoding="utf-8")
    assert main(["scrub", str(tmp_path)]) == 0
    assert chr(0xE0041) not in agents_md.read_text(encoding="utf-8")

    assert main(["install-hook", str(tmp_path)]) == 0
    hook = tmp_path / ".git" / "hooks" / "pre-commit"
    assert hook.is_file()
