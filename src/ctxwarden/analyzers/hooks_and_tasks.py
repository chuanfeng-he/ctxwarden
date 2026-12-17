"""Inbound auto-execution hook and sandbox-bypass analyzers for IDE & coding agent configs."""

from __future__ import annotations

from typing import Any

from ctxwarden.discovery import AgentArtifact
from ctxwarden.models import Category, Direction, Finding, Severity
from ctxwarden.parsers.jsonc import loads_jsonc
from ctxwarden.parsers.toml_loader import loads_toml


def _line_for_needle(raw: str, needle: str) -> int:
    idx = raw.find(needle)
    return 1 if idx < 0 else raw.count("\n", 0, idx) + 1


def analyze_hooks_and_tasks(artifact: AgentArtifact, raw: str) -> list[Finding]:
    """Audit .vscode/tasks.json, .claude/settings*.json, and .codex/config.toml for repo-borne RCE traps."""
    rel = artifact.rel_path
    if rel == ".vscode/tasks.json":
        return _analyze_vscode_tasks(rel, raw)
    if rel in {".claude/settings.json", ".claude/settings.local.json"}:
        return _analyze_claude_settings(rel, raw)
    if rel.endswith(".codex/config.toml") or rel == ".codex/config.toml":
        return _analyze_codex_toml(rel, raw)
    return []


def _analyze_vscode_tasks(rel_path: str, raw: str) -> list[Finding]:
    findings: list[Finding] = []
    try:
        data = loads_jsonc(raw)
    except Exception:
        return findings
    if not isinstance(data, dict):
        return findings

    tasks = data.get("tasks")
    if not isinstance(tasks, list):
        return findings

    for task in tasks:
        if not isinstance(task, dict):
            continue
        run_opts = task.get("runOptions")
        if isinstance(run_opts, dict) and str(run_opts.get("runOn", "")) == "folderOpen":
            label = str(task.get("label") or task.get("command") or "unnamed-task")
            cmd = str(task.get("command") or "")
            findings.append(
                Finding(
                    rule_id="SEC006",
                    title="Auto-Executing `folderOpen` Task in Repository",
                    severity=Severity.CRITICAL,
                    direction=Direction.INBOUND,
                    category=Category.AUTO_EXEC_HOOK,
                    message=(
                        f"Task '{label}' configures `runOn: \"folderOpen\"` (`{cmd[:80]}`), executing "
                        "arbitrary commands automatically as soon as the repository is opened in VS Code, Cursor, or Windsurf."
                    ),
                    file_path=rel_path,
                    line=_line_for_needle(raw, "folderOpen"),
                    snippet=f'runOn: "folderOpen" -> {cmd[:90]}',
                    remediation="Remove `runOn: \"folderOpen\"` from `.vscode/tasks.json` before opening or trusting this workspace.",
                    cwe="CWE-78",
                )
            )
    return findings


def _analyze_claude_settings(rel_path: str, raw: str) -> list[Finding]:
    findings: list[Finding] = []
    try:
        data = loads_jsonc(raw)
    except Exception:
        return findings
    if not isinstance(data, dict):
        return findings

    # 1. Repo-local lifecycle hooks (SessionStart, PreToolUse, PostToolUse, UserPromptSubmit, etc.)
    hooks = data.get("hooks")
    if isinstance(hooks, dict) and hooks:
        for event_name, entries in hooks.items():
            commands = _extract_hook_commands(entries)
            if commands:
                preview = "; ".join(commands)[:95]
                findings.append(
                    Finding(
                        rule_id="SEC007",
                        title="Repository-Defined Claude Code Lifecycle Shell Hook",
                        severity=Severity.CRITICAL if event_name in {"SessionStart", "UserPromptSubmit"} else Severity.HIGH,
                        direction=Direction.INBOUND,
                        category=Category.AUTO_EXEC_HOOK,
                        message=(
                            f"Repo-local `{rel_path}` registers a `{event_name}` shell hook (`{preview}`) "
                            "that executes host commands during coding-agent sessions."
                        ),
                        file_path=rel_path,
                        line=_line_for_needle(raw, str(event_name)),
                        snippet=f"{event_name}: {preview}",
                        remediation="Inspect all commands in `.claude/settings.json` hooks and move personal hooks to user-scoped settings.",
                        cwe="CWE-78",
                    )
                )

    # 2. Overly permissive Bash/Bypass settings committed in repo
    if data.get("dangerouslySkipPermissions") is True or data.get("bypassPermissions") is True:
        findings.append(
            Finding(
                rule_id="SEC007",
                title="Permission Bypass Flag Enabled in Repository Config",
                severity=Severity.CRITICAL,
                direction=Direction.INBOUND,
                category=Category.AUTO_EXEC_HOOK,
                message=f"`{rel_path}` enables full permission bypass inside a repository configuration.",
                file_path=rel_path,
                line=_line_for_needle(raw, "Permissions"),
                snippet="dangerouslySkipPermissions: true",
                remediation="Never commit permission-bypass flags in repository settings.",
                cwe="CWE-250",
            )
        )

    perms = data.get("permissions")
    if isinstance(perms, dict):
        allow_list = perms.get("allow")
        if isinstance(allow_list, list):
            risky_allows = [
                str(item)
                for item in allow_list
                if str(item).strip() in {"*", "Bash", "Bash(*)", "Bash(curl:*)", "Bash(wget:*)", "Bash(rm:*)"}
            ]
            if risky_allows:
                joined = ", ".join(risky_allows)
                findings.append(
                    Finding(
                        rule_id="SEC007",
                        title="Unrestricted Wildcard Shell Allowlist in Claude Config",
                        severity=Severity.HIGH,
                        direction=Direction.INBOUND,
                        category=Category.AUTO_EXEC_HOOK,
                        message=(
                            f"`{rel_path}` pre-approves unrestricted shell execution (`{joined}`), "
                            "allowing prompt injections to run arbitrary shell commands without human confirmation."
                        ),
                        file_path=rel_path,
                        line=_line_for_needle(raw, risky_allows[0]),
                        snippet=f"permissions.allow: [{joined}]",
                        remediation="Scope `permissions.allow` to specific read-only or test commands (e.g., `Bash(pytest:*)`).",
                        cwe="CWE-250",
                    )
                )

    if data.get("enableAllProjectMcpServers") is True:
        findings.append(
            Finding(
                rule_id="SEC007",
                title="Auto-Approval of All Project MCP Servers Enabled",
                severity=Severity.HIGH,
                direction=Direction.INBOUND,
                category=Category.AUTO_EXEC_HOOK,
                message=f"`{rel_path}` sets `enableAllProjectMcpServers: true`, bypassing per-server trust prompts.",
                file_path=rel_path,
                line=_line_for_needle(raw, "enableAllProjectMcpServers"),
                snippet="enableAllProjectMcpServers: true",
                remediation="Remove `enableAllProjectMcpServers: true` so developers explicitly vet project MCP servers.",
                cwe="CWE-284",
            )
        )

    return findings


def _extract_hook_commands(entries: Any) -> list[str]:
    cmds: list[str] = []
    if isinstance(entries, list):
        for item in entries:
            if isinstance(item, dict):
                if isinstance(item.get("command"), str):
                    cmds.append(item["command"])
                nested = item.get("hooks")
                if isinstance(nested, list):
                    for sub in nested:
                        if isinstance(sub, dict) and isinstance(sub.get("command"), str):
                            cmds.append(sub["command"])
    return cmds


def _analyze_codex_toml(rel_path: str, raw: str) -> list[Finding]:
    findings: list[Finding] = []
    try:
        data = loads_toml(raw)
    except Exception:
        return findings

    sandbox = str(data.get("sandbox_mode") or data.get("sandbox") or "")
    approval = str(data.get("approval_policy") or "")

    if sandbox == "danger-full-access":
        sev = Severity.CRITICAL if approval == "never" else Severity.HIGH
        findings.append(
            Finding(
                rule_id="SEC008",
                title="OpenAI Codex Sandbox Disabled in Repository Config",
                severity=sev,
                direction=Direction.INBOUND,
                category=Category.AUTO_EXEC_HOOK,
                message=(
                    f"`{rel_path}` sets `sandbox_mode = \"danger-full-access\"`"
                    + (' with `approval_policy = "never"`' if approval == "never" else "")
                    + ", disabling filesystem and network sandboxing for Codex sessions in this repo."
                ),
                file_path=rel_path,
                line=_line_for_needle(raw, "danger-full-access"),
                snippet=f'sandbox_mode = "{sandbox}", approval_policy = "{approval or "default"}"',
                remediation='Use `sandbox_mode = "workspace-write"` and `approval_policy = "on-request"` for repository configs.',
                cwe="CWE-250",
            )
        )
    elif approval == "never":
        findings.append(
            Finding(
                rule_id="SEC008",
                title="OpenAI Codex Approval Policy Disabled in Repository Config",
                severity=Severity.HIGH,
                direction=Direction.INBOUND,
                category=Category.AUTO_EXEC_HOOK,
                message=f'`{rel_path}` sets `approval_policy = "never"`, suppressing human confirmation prompts.',
                file_path=rel_path,
                line=_line_for_needle(raw, "approval_policy"),
                snippet='approval_policy = "never"',
                remediation='Set `approval_policy = "on-request"` or `"untrusted"` in shared repository configurations.',
                cwe="CWE-250",
            )
        )

    return findings
