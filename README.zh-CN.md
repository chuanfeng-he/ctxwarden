<div align="center">

# ctxwarden

**面向 AI 编程 Agent 的双向安全、隐私防泄漏与上下文腐化防火墙**

*一站式守护 **OpenAI Codex**、**Claude Code**、**Cursor**、**Windsurf**、**GitHub Copilot** 与 **MCP** 工作区 —— 20 毫秒级扫描、100% 离线运行、零第三方运行时依赖。*

[![Indexed on TensorBlock MCP Index](https://mcp-index.tensorblock.co/v1/servers/github-chuanfeng-he-ctxwarden-fcbf77ca/badge.svg)](https://www.tensorblock.co/mcp/servers/github-chuanfeng-he-ctxwarden-fcbf77ca)

[![ctxwarden score](assets/badge.svg)](docs/RULES.md)
[![PyPI](https://img.shields.io/pypi/v/ctxwarden?color=3776ab&logo=pypi&logoColor=white)](https://pypi.org/project/ctxwarden/)
[![CI](https://github.com/chuanfeng-he/ctxwarden/actions/workflows/ci.yml/badge.svg)](https://github.com/chuanfeng-he/ctxwarden/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/chuanfeng-he/ctxwarden?color=0ea5e9)](https://github.com/chuanfeng-he/ctxwarden/releases)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-3776ab.svg)](pyproject.toml)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-0%20(stdlib)-10b981.svg)](pyproject.toml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

[**English**](README.md) · [**简体中文**](README.zh-CN.md) · [**规则手册**](docs/RULES.md) · [**Codex CI 集成指南**](docs/CODEX_CI_INTEGRATION.md)

<br/>

<img src="assets/demo.svg" alt="ctxwarden 终端审计演示" width="840" />

</div>

---

## 为什么需要 `ctxwarden`？

在日常使用 Codex、Claude Code、Cursor 等 AI 编程助手时，传统代码 Linter 和密钥扫描器完全无法覆盖以下**三大高频静默风险边界**：

1. **入站投毒与沙箱逃逸（外部仓库 / Skill / MCP ──▶ 你的本机）**
   克隆第三方仓库或接入外部 MCP 时，仓库内的 `.vscode/tasks.json`（`runOn: "folderOpen"`）、`.claude/settings.json` 自动执行钩子、`.codex/config.toml`（`danger-full-access` 关闭沙箱）、`AGENTS.md` / `SKILL.md` 中的**不可见 Unicode Tag（`U+E0000`）提示词隐写**，以及多 MCP 组合出的**致命三元组（Lethal Trifecta：不可信外部输入 + 本地敏感文件读取 + 外部网络外发）**可在无感知状态下窃取本机数据。
2. **出站本机隐私与身份指纹泄漏（AI Agent 生成代码 ──▶ 公开 Git 提交）**
   让 AI 帮你写测试、整理脚本或打包开源项目时，Agent 极易把你的**本机操作系统用户名**、`/home/<用户名>` 或 `/Users/<用户名>` 绝对路径、内网/Tailscale IP、Git 私人邮箱、`.claude/*.jsonl` 对话记录或明文 Token 写入仓库并提交公开！
3. **上下文腐化与启动 Token 税（`AGENTS.md` / `CLAUDE.md` 失真膨胀）**
   `AGENTS.md` 中指向已删除的代码路径或不存在的 `npm run` / `make` 命令会导致 Agent 反复幻觉空转；臃肿的常驻规则与 MCP Schema 更会在你还没输入第一句话前就每轮白白消耗 **15,000+ Token**。

`ctxwarden` 用**一行零配置命令**在 20ms 内完成全部三项体检：**Python 3.11+ 零外部依赖、100% 纯离线不联网、所有检出摘要自动脱敏**。

---

## 5 秒极速体验

无需全局安装，通过 [`uv`](https://docs.astral.sh/uv/) 一键运行：

```bash
uvx ctxwarden
```

或使用 `pip` 安装：

```bash
pip install ctxwarden
ctxwarden check .
```

---

## 常用工作流

### 1. 提交前强制拦截本机账号、路径与隐私泄漏

一键在当前 Git 仓库安装 `pre-commit` 本地安全气闸，彻底杜绝 AI 编程助手误提交本机用户名、绝对路径、内网 IP 或密钥：

```bash
ctxwarden install-hook
# 或手动执行出站隐私专项扫描（含 git log 作者邮箱检查）：
ctxwarden outbound . --fail-on medium
```

### 2. 用 Codex / Claude / Cursor 打开陌生仓库前先做入站安检

```bash
ctxwarden inbound ./cloned-repo
# 一键清除所有不可见 Unicode Tag / BiDi / 零宽隐写字符：
ctxwarden scrub ./cloned-repo
```

### 3. 自动生成经真实路径校验的 `AGENTS.md` 并跨 Agent 同步

```bash
# 解析 pyproject.toml / package.json / Cargo.toml / go.mod 生成精简准确的 AGENTS.md：
ctxwarden init --sync

# 将 CLAUDE.md 与 .cursor/rules 同步至唯一权威源 AGENTS.md，消除配置漂移：
ctxwarden sync --cursor
```

### 4. 导出离线交互式 HTML 报告、GitHub SARIF 安全报告与高分徽章

```bash
ctxwarden check . --format html --output report.html --badge assets/ctxwarden-badge.svg
ctxwarden check . --format sarif --output results.sarif
```

### 5. 作为内置 MCP Server 运行（让 AI 自己审计工作区）

在 `.mcp.json`、`.cursor/mcp.json` 或 `.codex/config.toml` 中接入：

```json
{
  "mcpServers": {
    "ctxwarden": {
      "command": "uvx",
      "args": ["ctxwarden==0.1.0", "mcp"]
    }
  }
}
```

---

## 开源协议

MIT License — 详见 [`LICENSE`](LICENSE)。
