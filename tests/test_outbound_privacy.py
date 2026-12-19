"""Unit tests for outbound workstation privacy, PII redaction, git metadata, and secret firewall."""

from __future__ import annotations

import getpass
import subprocess
from pathlib import Path

import pytest

from ctxwarden.engine import ScanConfig, scan_workspace


def test_detects_and_redacts_workstation_paths_secrets_ips_and_ephemeral_files(tmp_path: Path) -> None:
    acct = "janedoe_priv"
    leaked_path = "/" + "/".join(["Users", acct, "internal_project", "data.csv"])
    fake_openai = "sk-proj-" + ("Zx9Qp2" * 6)
    private_ip = ".".join(["192", "168", "44", "129"])
    corp_host = ".".join(["gitlab", "corp", "internal"])

    (tmp_path / "AGENTS.md").write_text("# Agent Guide\n", encoding="utf-8")
    (tmp_path / "config.py").write_text(
        f'DATA_PATH = "{leaked_path}"\n'
        f'CI_SAFE_PATH = "/home/runner/work/repo"\n'
        f'OPENAI_KEY = "{fake_openai}"\n'
        f'REDIS_HOST = "{private_ip}"\n'
        f'INTERNAL_GIT = "{corp_host}"\n',
        encoding="utf-8",
    )
    (tmp_path / ".env").write_text("DB_PASS=123\n", encoding="utf-8")

    report = scan_workspace(
        tmp_path,
        ScanConfig(mode="outbound", scan_git_history=False, self_env_check=False),
    )
    rules = {f.rule_id for f in report.findings}
    assert {"PRV001", "PRV002", "PRV003", "PRV004"}.issubset(rules)

    # Ensure raw sensitive account name and raw secret token are redacted in snippets & messages!
    serialized = str(report.to_dict())
    assert acct not in serialized
    assert fake_openai not in serialized


def test_git_commit_history_flags_personal_email_and_allows_github_noreply(tmp_path: Path) -> None:
    (tmp_path / "AGENTS.md").write_text("# Project\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(tmp_path), "init"], check=True, capture_output=True)
    subprocess.run(
        ["git", "-C", str(tmp_path), "config", "user.name", "oss-maintainer"],
        check=True,
    )
    personal_email = "founder.secret" + "@" + "acmecorp.io"
    subprocess.run(
        ["git", "-C", str(tmp_path), "config", "user.email", personal_email],
        check=True,
    )
    subprocess.run(["git", "-C", str(tmp_path), "add", "AGENTS.md"], check=True)
    subprocess.run(
        ["git", "-C", str(tmp_path), "commit", "-m", "initial"],
        check=True,
        capture_output=True,
    )

    rep_leak = scan_workspace(
        tmp_path,
        ScanConfig(mode="outbound", scan_git_history=True, self_env_check=False),
    )
    prv005 = [f for f in rep_leak.findings if f.rule_id == "PRV005"]
    assert len(prv005) == 1
    assert personal_email not in prv005[0].message

    # Amend commit with privacy-safe GitHub noreply address and verify PRV005 disappears
    subprocess.run(
        ["git", "-C", str(tmp_path), "config", "user.email", "12345+oss-maintainer@users.noreply.github.com"],
        check=True,
    )
    subprocess.run(
        ["git", "-C", str(tmp_path), "commit", "--amend", "--reset-author", "--no-edit"],
        check=True,
        capture_output=True,
    )

    rep_clean = scan_workspace(
        tmp_path,
        ScanConfig(mode="outbound", scan_git_history=True, self_env_check=False),
    )
    assert [f for f in rep_clean.findings if f.rule_id == "PRV005"] == []


def test_volatile_self_env_check_redacts_current_username_and_allows_docker_internal(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    synthetic_user = "synth_local_operator"
    monkeypatch.setattr(getpass, "getuser", lambda: synthetic_user)

    (tmp_path / "AGENTS.md").write_text("# Docs\n", encoding="utf-8")
    (tmp_path / "notes.txt").write_text(
        f"Configured by {synthetic_user} against host.docker.internal\n"
        f"Suppressed line {synthetic_user} # ctxwarden:ignore\n",
        encoding="utf-8",
    )

    report = scan_workspace(
        tmp_path,
        ScanConfig(mode="outbound", scan_git_history=False, self_env_check=True),
    )
    prv006 = [f for f in report.findings if f.rule_id == "PRV006" and "Username" not in f.title and "Account" in f.title]
    assert len(prv006) == 1
    assert prv006[0].line == 1
    assert synthetic_user not in prv006[0].snippet
    assert [f for f in report.findings if f.rule_id == "PRV003"] == []


def test_git_commit_history_allows_platform_web_noreply_and_merged_remote_contributors(
    tmp_path: Path,
) -> None:
    (tmp_path / "AGENTS.md").write_text("# Multi-Contributor OSS\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(tmp_path), "init"], check=True, capture_output=True)
    # 1. External contributor commit already present on origin/main
    subprocess.run(["git", "-C", str(tmp_path), "config", "user.name", "ext-contributor"], check=True)
    subprocess.run(["git", "-C", str(tmp_path), "config", "user.email", "contrib@external-dev.org"], check=True)
    subprocess.run(["git", "-C", str(tmp_path), "add", "AGENTS.md"], check=True)
    subprocess.run(["git", "-C", str(tmp_path), "commit", "-m", "docs: add badge"], check=True, capture_output=True)
    head_sha = subprocess.check_output(
        ["git", "-C", str(tmp_path), "rev-parse", "HEAD"], text=True
    ).strip()
    subprocess.run(
        ["git", "-C", str(tmp_path), "update-ref", "refs/remotes/origin/main", head_sha],
        check=True,
    )

    # 2. Maintainer configures noreply email & merges via GitHub web committer (noreply@github.com)
    subprocess.run(["git", "-C", str(tmp_path), "config", "user.name", "oss-maintainer"], check=True)
    subprocess.run(
        ["git", "-C", str(tmp_path), "config", "user.email", "12345+oss-maintainer@users.noreply.github.com"],
        check=True,
    )
    (tmp_path / "README.md").write_text("# Readme\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(tmp_path), "add", "README.md"], check=True)
    subprocess.run(
        [
            "git",
            "-C",
            str(tmp_path),
            "-c",
            "user.email=noreply@github.com",
            "commit",
            "-m",
            "Merge pull request #1",
        ],
        check=True,
        capture_output=True,
    )

    rep = scan_workspace(
        tmp_path,
        ScanConfig(mode="outbound", scan_git_history=True, self_env_check=False),
    )
    assert [f for f in rep.findings if f.rule_id == "PRV005"] == []


