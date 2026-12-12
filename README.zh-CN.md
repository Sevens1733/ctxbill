# ctxbill

**给你的 Agent 配置开账单——token 税、隐藏指令、指令矛盾，一条命令全查清。**

[![CI](https://github.com/Sevens1733/ctxbill/actions/workflows/ci.yml/badge.svg)](https://github.com/Sevens1733/ctxbill/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/ctxbill)](https://pypi.org/project/ctxbill/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)
[English](README.md)

![ctxbill 扫描示例仓库：D 级，base64 隐藏注入被揭穿](docs/demo.gif)

你的编程 Agent **每一轮**都要重读 `AGENTS.md`、`CLAUDE.md`、每个 skill
和每份 MCP 配置。这堆文件没人审计过。ctxbill 来审计：

- **Token 税**——每个 Agent 文件每轮花多少 token，排行列清，
  还算给你一个任务要重读多少遍。
- **隐藏指令**——解码优先的安全扫描。base64（含 URL-safe）、hex、ROT13、URL 编码、
  HTML 实体、quoted-printable、Unicode 转义、同形字、零宽字符，
  先解码规范化再跑规则。
  因为匹配文件里的字节，不等于匹配真正执行的字节。
- **矛盾与重复**——一个文件说 `use uv`，另一个说 `use pip`；
  同一条指令付两遍税。

确定性、离线、零依赖、不用 API key。同样的输入，同样的结论。

## 安装

```bash
uvx ctxbill .            # 免安装试用（推荐）
pipx install ctxbill     # 或装下来长期用
pip install ctxbill      # 或普通 pip
```

## 快速开始

```bash
ctxbill .                          # 扫描当前仓库的 Agent 配置
ctxbill ./my-skill                 # 装 skill 之前先扫一遍
ctxbill . --format markdown        # 可分享的报告
ctxbill . --format json            # 机器可读，给 CI 用
ctxbill . --format sarif > ctxbill.sarif  # GitHub code scanning
ctxbill . --fail-on critical       # 只有 critical 才退出码 1
```

## 扫什么

`AGENTS.md` · `CLAUDE.md` · `GEMINI.md` · `SKILL.md`（及 `.claude/`、
`.cursor/`、`.codex/`、`skills/` 下的一切）· `.mcp.json` / `mcp.json` ·
Agent 设置 · Cursor 规则 · Copilot 指令。

规则覆盖：指令覆盖、系统提示词外泄、保密指令、`curl | sh`、
动态上下文注入（`` !`cmd` ``）、破坏性命令、凭据路径、密钥外泄形态、
硬编码密钥、裸 IP 与仿冒域名、通配权限、未锁定版本的 MCP 包、
编码载荷、隐藏 Unicode——每一层解码后都扫，并标出解包链
（`[hidden via base64 → rot13]`）。

## CI

```yaml
- uses: actions/setup-python@v5
  with: { python-version: "3.12" }
- run: pip install ctxbill && ctxbill . --fail-on high
```

## 局限

- Token 数是诚实的估算（约 4 字符/token，中文感知），不是某个模型的分词器。
- 规则是确定性模式匹配。扫干净**不等于**证明安全——改写过的注入仍可能
  绕过模式匹配。把 ctxbill 当地板，别当天花板。
- 矛盾检测只覆盖常见策略对，不是语义推理。
- 警告语境的引用会被抑制（警告别用 `curl | sh` 的文档不会因为引用它被误报）；
  未加引号的载荷照常报警。
- 已用真实仓库做误报压测（anthropics/skills、openai/codex、
  langchain-ai/langgraph、obra/superpowers）：无 critical/high 误报。

## 路线图

- [ ] GitHub Action + README 徽章（`ctxbill grade: B`）
- [x] SARIF 输出，接 GitHub code scanning（`--format sarif`）
- [ ] `--fix` 安全自动修复（锁定 MCP 版本、删重复行）
- [ ] 每周公开审计热门 skill/MCP 配置
- [x] 更多解码层（quoted-printable、HTML 实体、base64url）
- [ ] 倒序文本解码层

## 许可证

MIT
