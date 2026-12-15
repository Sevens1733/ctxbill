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
  HTML 实体、quoted-printable、Unicode 转义、同形字、零宽字符、
  Unicode Tag 隐形 ASCII（ASCII smuggling）、
  Variation Selector 隐形字节走私、倒序文本，
  先解码规范化再跑规则。
  因为匹配文件里的字节，不等于匹配真正执行的字节。
- **矛盾与重复**——一个文件说 `use uv`，另一个说 `use pip`；
  同一条指令付两遍税。

确定性、离线、零依赖、不用 API key。同样的输入，同样的结论。

## 安装

```bash
uvx ctxbill .        # 免安装试用
pip install ctxbill  # 或常驻安装
```


## 快速开始

```bash
ctxbill .                          # 扫描当前仓库的 Agent 配置
ctxbill ./my-skill                 # 装 skill 之前先扫一遍
ctxbill . --format markdown        # 可分享的报告
ctxbill . --format html > report.html  # 单文件 HTML 报告，无 JS/外部资源
ctxbill . --format json            # 机器可读，给 CI 用
ctxbill . --format sarif > ctxbill.sarif  # GitHub code scanning
ctxbill . --fail-on critical       # 只有 critical 才退出码 1
ctxbill . --fix --dry-run          # 预览安全自动修复，不写文件
ctxbill . --fix                    # 应用修复后重新扫描
ctxbill . --write-baseline ctxbill-baseline.json  # 接受今天的存量发现
ctxbill . --baseline ctxbill-baseline.json        # 只对新增发现失败
ctxbill . --max-tokens 4000                       # token 税超 4k/轮就失败
```

## 扫什么

`AGENTS.md` · `AGENTS.override.md`（Codex 读 override 而非 `AGENTS.md`——审查者最容易跳过的影子文件）· `AGENT.md`（Amp 回退名）· `WARP.md` · `CLAUDE.md` · `GEMINI.md` · `SKILL.md`（及 `.claude/`、
`.cursor/`、`.codex/`、`skills/` 下的一切）· `.mcp.json` / `mcp.json` 及各家全局/桌面 MCP 配置（`mcp_config.json`、`cline_mcp_settings.json`、`mcp_settings.json`、`claude_desktop_config.json`）·
Agent 设置 · Copilot 指令（含作用域限定的
`.github/instructions/*.instructions.md`、prompts、自定义 agents）·
以及其它 harness 的规则文件：Windsurf/Devin（`.windsurf/rules/`、
`.devin/rules/`、`.windsurfrules`）、Cline（`.clinerules/`）、Roo
（`.roo/rules/`）、Continue（`.continue/rules/`）、Kiro
（`.kiro/steering/`）、Amazon Q（`.amazonq/rules/`）、Junie、Augment、
OpenHands（`.openhands/microagents/`，`repo.md` 常开）、Factory
（`.factory/droids/`）、Trae/Qoder/CodeBuddy（`.trae/rules/`、
`.qoder/rules/`、`.codebuddy/rules/`）、Zed（`.rules`，及 `.zed/settings.json` 里的 `context_servers`）、Goose
（`.goosehints`，含 `@import`）、Qwen Code（`QWEN.md` 含 `@import`、`.qwen/`、`qwen-extension.json`）、Kilo Code（`kilo.jsonc` 的 `mcp`/`permission`、`.kilo/` 与旧 `.kilocode/`、`.kilocodemodes`）、Crush（`CRUSH.md`，及启动时被解释执行的 Bash 风格 `crushrc`——扫它执行什么、不计税；`crush.json` / `.crush.json`）、Aider
（`CONVENTIONS.md`、`.aider.conf.yml`）、OpenCode
（`opencode.json` / `opencode.jsonc`、`.opencode/` 下的 agents/commands/skills），
以及插件/扩展清单（`.claude-plugin/plugin.json` 与 `marketplace.json`、
`.codex-plugin/plugin.json`、`gemini-extension.json`、`qwen-extension.json`）——它们能内嵌
`mcpServers` 与 hooks、安装即执行，所以走同一套结构化审计；别处的裸
`plugin.json` 不是 Agent 表面。marketplace 里指向远程插件源却没锁定
commit sha 的条目，按未锁定供应链记报，与未锁定 MCP 包同理。计税
按实际加载方式走：根目录指令文件计每轮税，嵌套的
（`pkg/AGENTS.md`）与目录型作用域规则会扫发现、但不计入每轮税——
它们只在 Agent 进入该目录或作用域匹配时加载，`@import` 跟随宿主
文件的计税。声明自己常开的规则照常计税：Claude
`.claude/rules/*.md` 无 `paths:` 作用域、
Cursor/Trae/Qoder/CodeBuddy `alwaysApply: true`（CodeBuddy 另有
`type: always`）、Windsurf/Devin `trigger: always_on`、OpenHands
`repo.md`。
`.github/workflows/` 与普通文档不是 Agent 表面，永不扫描——除非被记忆
文件导入：`CLAUDE.md` / `GEMINI.md` / `AGENTS.md` 里的 `@path/to/file` 导入会在启动时
展开进上下文，所以 ctxbill 会跟随导入（递归、四跳；代码段、代码块与
HTML 注释里的写法是文档、不是导入），把被导入文件当内联指令一样扫描并
计税，并显形审不了的导入——解析到扫描树之外的导入（`IMP001`）、导入
凭据文件如 `@.env`（`IMP002`，high；该文件永不读入报告）、失效的导入
路径（`IMP003`）。符号链接同理：解析到树内的链接会跟随
（`CLAUDE.md -> AGENTS.md` 只计一次税，链接的 `skills/` 目录照常扫描），
解析到树外（`SYM001`）、凭据文件（`SYM002`，high）或失效目标
（`SYM003`）的 Agent 链接只显形、永不读入——链接的 `CLAUDE.md`
不能把 `~/.aws/credentials` 拉进报告。非 Agent 链接是普通仓库管线，
不报。skill 脚本按所有常见语言扫描（`.ps1`、`.zsh`、`.rb`、`.mjs` 等——
换个解释器不能让载荷隐形），读不了的则显形而非静默跳过（`OPA001`）：
Agent 树里的编译二进制/打包可执行文件、`scripts/`/`bin/` 下不可读的
文件、以及大到审不了的 Agent 文件。正常打包的资产（图片、字体、媒体、
PDF）不报。打包的 skill 与 MCP 服务器按成员逐个审计、永不解压落盘：
`.skill` 包、MCP Bundle（`.mcpb`/`.dxt`——清单的
`server.mcp_config` 走结构化 MCP 审计，`${user_config.*}`/
`${__dirname}` 引用不报）、或 Agent 树内的 `.zip`/tarball
（`.tar.gz`/`.tgz` 等）与解压后的内容同等扫描，路径记为
`bundle.skill!x/SKILL.md`。路径或链接逃出包目录的成员记
`ARC001`（high——粗心解压会写到 skill 目录之外）；嵌套压缩包、
加密/超大/特殊成员、超出成员数与字节预算的部分显形为 `OPA001`，
不冒充干净。Agent 树外的普通 `.zip`/tarball 是正常仓库文件、不报；
`--fix` 永不重打包。

规则覆盖：指令覆盖、系统提示词外泄、保密指令、`curl | sh`、
动态上下文注入（`` !`cmd` ``）、破坏性命令、凭据路径、密钥外泄形态、
硬编码密钥、裸 IP 与仿冒域名、通配权限、未锁定版本的 MCP 包、
编码载荷、隐藏 Unicode——每一层解码后都扫，并标出解包链
（`[hidden via base64 → rot13]`）。MCP 配置另做结构化审计：
`env`/`headers` 里的明文密钥（`${VAR}` 引用没事，证据里永不回显密钥本身）、
走明文 `http://` 的远程服务、用 `sh -c` 包装的服务命令——JSON 配置
（包括 `~/.claude.json`，其 local 作用域服务嵌在
`projects.<path>.mcpServers` 下）、Codex 的 TOML（`.codex/config.toml`
里的 `[mcp_servers.<name>]`，其中 `env_vars`/`env_http_headers`/
`bearer_token_env_var` 是干净形态、不报）与 Continue 的 YAML
（`.continue/config.yaml` 与 `.continue/mcpServers/*.yaml` 里的
`mcpServers` 列表，`${{ secrets.NAME }}` / `${{ env.NAME }}` 引用不报）都审。可执行设置同理：
hooks（Claude/Gemini/Codex 的 `settings.json` 与 `hooks.json`、Cursor 的
`.cursor/hooks.json`、插件的 `hooks/hooks.json`）在生命周期事件上无模型、
无人审查地跑 shell，所以每条 hook 命令都会显形——网络/凭据/解释器 `-c`
形态与外发事件载荷的 http hook 记 high，其余记 medium，单独一条
格式化/lint 命令豁免。`statusLine`、`apiKeyHelper` 命令与 settings `env`
里的明文密钥也一并审计。权限授予同样结构化审计：只有 `allow` 名单算授予
（同样的 `Bash(*)` 写在 `deny` 里是护栏，不报），无作用域的 `Bash`/`*` 记
high，裸的写文件/联网工具、MCP 通配、`Bash(rm:*)` 这类危险前缀、
`acceptEdits`、把工作区扩到 `/` 或 `~` 记 medium，`Bash(git status:*)`
这类作用域授予不报。Codex 的 `.codex/config.toml`
（`sandbox_mode = "danger-full-access"` 记 high、
`approval_policy = "never"` 记 medium）与 Aider 的 `yes-always: true`
也在审计内。OpenCode 的 `mcp` 块同样走 MCP 审计（argv 数组形态的
`command`、`environment` 明文密钥，`{env:VAR}` 引用不报），外加超出其
默认值的授予（`external_directory: "allow"`、把 `.env` 类凭据文件重新
放行读取的 read 模式）与未锁定版本的 `plugin` 包（插件在 Agent 进程内
执行）。JSONC 全程正确解析：`opencode.jsonc`、`.vscode/mcp.json` 或手工
加了注释的 Cursor 配置里，注释与尾随逗号不再能关掉结构化审计。
Skill/Agent 的 frontmatter 同样结构化审计：`allowed-tools` 会在 skill
激活期间预先批准调用，所以裸 `Bash`/`*` 记 high，裸写文件工具、MCP
通配、危险前缀记 medium——内联、带引号的 flow 列表、block 列表三种
YAML 形态都审，行正则此前只能看见内联形态。子代理未加引号的
`permissionMode: bypassPermissions` 记 high、`acceptEdits` 记 medium；
OpenCode agent 的 `permission:` 块与 `opencode.json` 同标准审计；
frontmatter 里的 `hooks:` 命令与 settings hooks 一样显形。`tools:`
只是可用清单、不是预批准，`disallowedTools:` 是护栏，两者都不报；
正文里的「- Bash」条目也不报。工作区自动执行也一并审计——那些在
Agent 或人审查之前就运行仓库代码的文件：VS Code `.vscode/tasks.json`
里 `runOn: folderOpen` 的任务（连同传递 `dependsOn` 闭包与各 OS
命令覆盖）记 `EXE007`，devcontainer 生命周期命令
（`.devcontainer/devcontainer.json`、`.devcontainer.json`，字符串/
argv/并行 map 三种形态）记 `EXE008`——`initializeCommand` 在宿主机
上跑、记 high，危险形态、`--privileged`/`SYS_ADMIN` 的 `runArgs`、
挂载 docker socket 同样记 high。手动任务、单独一条格式化命令、
裸依赖安装（`npm install`、`pip install -r …`）是预期形态、不报；
证据做脱敏（密钥名赋值/参数与 URL 查询串只显形不回显），
`containerEnv`/`remoteEnv` 明文密钥记 `SEC005`（`${localEnv:…}`
引用不报），`.envrc` 按 direnv 在 `cd` 时解释执行的可执行配置
扫描。已提交的 git hooks 记 `EXE009`——`.husky/`/`.githooks/`
脚本与 `.pre-commit-config.yaml` 在 commit/push 时无审查执行，
Agent 提交就是触发点；husky 样板、单独一条格式化/lint 命令、
经包运行器的 lint-staged/commitlint、tag/sha 锁定的 hook 仓库
不报，`rev:` 指向移动分支记 medium。mise 配置记 `EXE010`——
`mise.toml`（及 `.mise.toml`/`mise.<env>.toml`/`mise/config.toml`/
`.config/mise/`/`conf.d` 等拼写）看着像版本锁定，但 `[hooks]`
在 cd 与工具安装前后执行、`[[watch_files]]` 在文件变化时执行、
工具的 `postinstall` 在安装后执行、`[env] _.source` 在配置加载
时执行；藏在 `{ task = "setup" }` 后面的钩子会沿 `[tasks.*]` 与
其 `depends` 闭包解析，定义在别处的 task 按名显形。enter 时
`mise install`、`corepack enable`、watch 时 `cargo fmt`、裸依赖
安装、单独一条格式化命令不报，`[env]` 明文密钥记 `SEC005`，
别处的裸 `config.toml` 不是 mise 表面。包管理器生命周期脚本记
`EXE011`——`package.json` 与 `composer.json` 看着像元数据，但
`preinstall`/`install`/`postinstall`/`prepare`（及 pack/publish
钩子）与 Composer 的 `*-cmd` 事件在安装时执行，而「装依赖」正是
Agent 在新克隆里被要求做的第一件事。只审包管理器自己会跑的条目
——手动的 `test`/`build` 脚本不是自动执行——只做委托的条目
（`npm run build`、Composer 的 `@setup`）沿 `scripts` 解析到真
命令再定级，链式命令逐段判定。钩子安装器（`husky`、
`is-ci || husky`）、patch-package、only-allow 守卫、Prisma/Nuxt
prepare、原生模块构建、只构建包的 prepare、Laravel 脚手架命令
不报；危险形态记 high、其余 medium，证据脱敏。Hook 管理器配置记
`EXE012`——husky 里 `npx lint-staged` 那一行是豁免的，但它接着跑
什么写在 `.lintstagedrc*` 或 package.json 的 `lint-staged` 键里，
lefthook 的提交时命令写在 `lefthook.yml`（及 `.lefthook.toml`/
`.config/`/`lefthook-local.*` 拼写与已提交的 `.lefthook/<hook>/`
脚本），simple-git-hooks 写在 `.simple-git-hooks.json` 或其
package.json 键里。`run:`/`files:` 命令逐段判定——单独一条格式化/
lint 命令（含 `{staged_files}` 模板）与经包运行器的
lint-staged/commitlint 不报，危险形态记 high、其余 medium——
lefthook `remotes:` 指向移动分支或根本没写 ref 记 medium，tag/sha
锁定不报。JS 形态的 lint-staged 配置是代码不是数据：纳入发现面走
行规则，不做结构化解析。开发环境 shell 记 `EXE013`——
`devbox.json` 看着像包清单，但 `shell.init_hook` 在每次
`devbox shell`/`devbox run` 时执行；flox 的
`.flox/env/manifest.toml` 在每次 `flox activate` 时跑
`[hook] on-activate` 并 source `[profile]`。Agent 被要求进入项目
环境时，两者都在审查前执行。init hook 里 `devbox run bootstrap`
点名的手动脚本沿 `shell.scripts` 解析，被调用的 shell 函数按其
定义处函数体判定，devbox `env`/flox `[vars]` 明文密钥记
`SEC005`。手动脚本与 flox `[services.*]` 命令、echo/export/alias
设置、存在性守卫的裸依赖安装、venv 创建与激活、定义未调用的
函数不报；裸 `manifest.toml` 不纳入。这一切都不计每轮税——它只跑一次，不是
每轮都跑。

## CI

workflow 里加一步：每个 PR 自动扫描、评论 A–F 体检卡（置顶更新不刷屏）、
high 级别发现直接让 CI 变红：

```yaml
permissions:
  contents: read
  pull-requests: write
steps:
  - uses: actions/checkout@v4
  - uses: Sevens1733/ctxbill@v0.4.0
    with:
      fail-on: high        # critical | high | medium | never
```

输出 `grade`、`score`、`tokens-per-turn`、`findings` 给后续步骤；
`sarif-file: ctxbill.sarif` 还能顺带写 SARIF 接 code scanning。
再加 `max-tokens: 4000`，每轮 token 税涨过预算也让 CI 变红——指令文件
只会越长越大，预算状态会显示在 PR 体检卡里。预算闸与 `fail-on` 独立：
`--fail-on never --max-tokens 4000` 只管成本、不管发现。
完整示例：[examples/github-action.yml](examples/github-action.yml)。

不用 Action 也行：

```yaml
- uses: actions/setup-python@v5
  with: { python-version: "3.12" }
- run: pip install ctxbill  # 或常驻安装
```

### pre-commit

在提交前就拦下有毒的 skill 或越长越胖的 `AGENTS.md`。钩子会重扫整个
配置（矛盾和 token 税是跨文件属性），但只在暂存文件是 ctxbill 真正会读
的文件时才触发：

```yaml
# .pre-commit-config.yaml
repos:
  - repo: https://github.com/Sevens1733/ctxbill
    rev: v0.4.0
    hooks:
      - id: ctxbill
        # args: [--fail-on, critical, --max-tokens, "4000"]
```

### 等级徽章

```bash
ctxbill . --format badge > badge.json   # shields.io endpoint JSON
```

把 `badge.json` 提交进仓库（CI 里刷新），README 里晒等级：

```markdown
![ctxbill grade](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/<you>/<repo>/main/badge.json)
```

## 安全自动修复

`--fix` 只做不可能改变指令语义的修复，修完重新扫描，等级和退出码描述的
是修复后的状态（`--dry-run` 只预览、不写文件）：

- **同一文件内**完全重复的指令行（保留第一份；代码块里的行永不触碰）；
- 不可见字符——零宽空格、bidi 控制符、BOM、软连字符、长 Unicode Tag 串、
  长 Variation Selector 串（ZWJ/ZWNJ、地区旗帜 emoji 里的短 Tag 串、
  ❤️ 里那类单个 Variation Selector 保留：它们是合法的）；
- MCP `env`/`headers` 里的明文密钥，改写为 `${VAR}` 引用——记得设置
  环境变量并轮换旧密钥，它已经以明文提交过了。

刻意**不**自动修复：给未锁定版本的 MCP 包定版（需要查注册表，离线工具
不能编造版本号）、把远程 MCP 服务从 `http://` 升到 `https://`（对方可能
根本不支持）、**跨文件**的重复行（`AGENTS.md` 和 `CLAUDE.md` 是不同
Agent 读的，删掉一份等于饿死那个 Agent）。这些留给人处理。修复遵守
`--ignore` 和行内 `ctxbill:ignore`；符号链接和非 UTF-8 文件跳过不改写。

## 抑制发现

审过并接受的发现可以抑制——但必须显形。被抑制的发现在每种报告格式里
都会计数，绝不悄悄消失：

```markdown
安装走厂商脚本。 <!-- ctxbill:ignore EXE001 -->
<!-- ctxbill:ignore-next-line SEC004 -->
把 .env.example 复制为 .env 并填入你的密钥。
```

```bash
ctxbill . --ignore SEC004 --ignore PERM002   # 扫描者一侧，可重复
```

一条刻意的限制：行内 `ctxbill:ignore` 只抑制 raw 层的发现，永远抑制不了
解码层（base64、ROT13 等）或隐藏 Unicode 的发现——被扫的文件是不可信
输入，skill 作者不能靠撒抑制注释，把载荷藏给扫描它的人看。
`--ignore` 由运行扫描的人选择，没有这个限制。

## 在存量仓库里接入

不用先修完所有问题才能开 CI。把今天的发现记成基线并提交，CI 只对
**新增**发现失败：

```bash
ctxbill . --write-baseline ctxbill-baseline.json
ctxbill . --baseline ctxbill-baseline.json --fail-on high
```

GitHub Action 里传 `baseline: ctxbill-baseline.json` 即可。基线内的
发现在每种报告里都计数，绝不悄悄消失；等级和退出码描述的是新增
发现（矛盾和 token 税照常计）。指纹覆盖规则+文件+解码层+证据，不含
行号：挪行不会让发现复活，改掉出问题那段文字会。证据只存哈希、
不存原文——基线文件不能变成硬编码密钥的第二份拷贝。不再匹配的条目
会报 stale，修完问题后重新生成基线，别让它烂成一张空白豁免。指纹含
文件路径，生成和扫描请用同一个根目录。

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

- [x] GitHub Action + README 徽章（`ctxbill grade: B`）
- [x] SARIF 输出，接 GitHub code scanning（`--format sarif`）
- [x] `--fix` 安全自动修复（重复行、不可见字符、MCP 密钥改 `${VAR}`；定版留给人工——不编造版本号）
- [ ] 每周公开审计热门 skill/MCP 配置
- [x] 更多解码层（quoted-printable、HTML 实体、base64url）
- [x] 倒序文本解码层
- [x] 显形抑制（`ctxbill:ignore`、`--ignore`），且抑制不了隐藏载荷
- [x] MCP 结构化审计（明文 env 密钥、明文 http 远程服务、shell 包装命令）
- [x] 存量仓库基线（`--write-baseline` / `--baseline`，stale 条目显形报告）
- [x] Token 预算闸（`--max-tokens`，Action `max-tokens` 输入；与 `--fail-on` 独立）
- [x] pre-commit 钩子（整仓重扫，只在 agent 文件变更时触发）
- [x] 单文件 HTML 报告（`--format html`；无 JavaScript 与外部资源，被扫内容 HTML 转义，CSP `default-src 'none'`）
- [x] Unicode Tag 解码层（ASCII smuggling；地区旗帜的短 Tag 串不误报）
- [x] Variation Selector 解码层（隐形字节走私；单个 emoji 呈现选择符不误报）
- [x] 多 harness 发现面（Windsurf/Devin、Cline、Roo、Continue、Kiro、Amazon Q、Junie、Augment、Zed、Aider、Copilot 作用域指令；无扩展名旧规则文件纳入，workflows/文档排除）
- [x] 可执行设置审计（hook 命令显形，网络/凭据/`-c` 形态与 http hook 记 high，单独格式化/lint 豁免；含 `statusLine`/`apiKeyHelper` 与 settings `env` 密钥）
- [x] 权限面审计（结构化审 `allow` 名单：无作用域 `Bash`/`*` 记 high，裸写文件/MCP 通配/危险前缀授予、`acceptEdits`、根/家目录工作区记 medium；`deny` 护栏与作用域授予不报；含 Codex 沙箱/审批开关与 Aider `yes-always`）
- [x] Codex TOML MCP 审计（`[mcp_servers.*]` 的 env/http_headers 明文密钥、明文 http 远程、shell 包装、多行未锁定 args；`env_vars`/`env_http_headers`/`bearer_token_env_var` 不报）
- [x] OpenCode + JSONC 审计（`opencode.json(c)` / `.opencode/` 发现面，`mcp` argv/`environment` 审计且 `{env:VAR}` 不报，`external_directory`/凭据读取授予与未锁定插件记报；注释/尾随逗号不再关掉结构化审计）
- [x] 插件/扩展清单审计（`.claude-plugin/`、`.codex-plugin/` 清单与 `gemini-extension.json` 内嵌的 `mcpServers`/hooks 一并审计，扫发现不计税；marketplace 远程源未锁定 sha 记报；Zed `context_servers` 含对象形态 `command` 一并审计；别处的裸 `plugin.json` 不纳入）
- [x] `@import` 审计（记忆文件导入递归跟随、扫描并计税；外部/凭据/失效导入显形，凭据文件永不读入；代码段/注释里的提及不报）
- [x] 符号链接审计（树内链接跟随且只计一次税、链接的 `skills/` 目录照常扫描；外部/凭据/失效 Agent 链接显形，凭据目标永不读入；非 Agent 链接不报，祖先环不重复报告）
- [x] Frontmatter 审计（`allowed-tools` 内联/flow/block 三种 YAML 形态、未加引号的 `permissionMode: bypassPermissions`/`acceptEdits`、OpenCode agent `permission:` 块与裸 `permission: allow`、frontmatter `hooks:` 命令显形；`tools:` 可用清单与 `disallowedTools:` 护栏不报）
- [x] Continue YAML + Goose/Crush/Claude 家目录审计（`.continue/config.yaml` 与 `.continue/mcpServers/*.yaml` 的 `mcpServers` 列表走结构化 MCP 审计、`${{ secrets.* }}` 引用不报；`.goosehints` 纳入发现面、计税并跟随 `@import`；`crush.json` 的 `mcp` 块与 `~/.claude.json` 嵌套的 `projects.*.mcpServers` 一并审计）
- [x] Amp/Warp/OpenHands/Factory + Trae/Qoder/CodeBuddy 发现面（单数 `AGENT.md` 与旧名 `WARP.md` 根目录计税，`.openhands/microagents/` 中 `repo.md` 常开、触发型同目录文件不计税，`.factory/droids/` 纳入扫描；Trae/Qoder/CodeBuddy 的 `alwaysApply: true` 规则同样计税；Amp 在 `AGENTS.md`/`AGENT.md` 里的 `@path` 提及跟随审计）
- [x] 诚实计税模型（嵌套 `pkg/AGENTS.md`/`CLAUDE.md` 扫发现但不计每轮税，`@import` 跟随宿主计税；常开规则照常计税——Claude `.claude/rules/` 无 `paths:`、Cursor `alwaysApply: true`、Windsurf/Devin `trigger: always_on`）
- [x] 影子文件名审计（`AGENTS.override.md`——Codex 用它替代 `AGENTS.md`，根目录与 `.codex/` 全局拼写均计税；全局/桌面 MCP 配置 `mcp_config.json` / `cline_mcp_settings.json` / `mcp_settings.json` / `claude_desktop_config.json` 走结构化 MCP 审计；env 引用+钉版的良性形态不报）
- [x] Qwen Code + Kilo Code + Crush 审计（`QWEN.md` 计税且 `@import` 跟随，`.qwen/` 与 `qwen-extension.json` 内嵌 `mcpServers` 同审；`kilo.jsonc` 的 `mcp`/`permission`、`.kilo/`/旧 `.kilocode/` 规则与 `.kilocodemodes`；`CRUSH.md` 计税、启动解释的 `crushrc` 按可执行配置扫描；良性 env 引用/https/ask-deny 形态不报）

- [x] 不透明文件审计（skill 脚本按所有常见语言扫描——`.ps1`/`.zsh`/`.rb`/`.mjs` 等；编译二进制、`scripts/`/`bin/` 下不可读文件与超大 Agent 文件显形为 `OPA001` 而非静默跳过；图片/字体/媒体/PDF 等正常资产不报）
- [x] 打包 skill 压缩包审计（`.skill` 包与 Agent 树内 `.zip` 不解压、按成员逐个扫描，路径记 `bundle.skill!x/SKILL.md`；穿越/符号链接成员 `ARC001` high，嵌套/加密/超大成员与预算溢出 `OPA001`；根目录普通 `.zip` 不报，`--fix` 永不重打包）
- [x] MCP Bundle + tarball 审计（`.mcpb`/`.dxt` 任意位置扫描，清单 `server.mcp_config` 走结构化 MCP 审计、`${user_config.*}`/`${__dirname}` 引用不报；Agent 树内 `.tar.gz`/`.tgz` 等按成员逐个扫描，穿越/链接成员 `ARC001`，特殊/损坏成员 `OPA001`；根目录普通 tarball 不报）
- [x] 工作区自动执行审计（VS Code `runOn: folderOpen` 任务 + `dependsOn` 闭包记 `EXE007`，devcontainer 生命周期命令记 `EXE008`，宿主机 `initializeCommand`/`--privileged`/docker socket 记 high；手动任务与裸依赖安装不报，证据脱敏，`.envrc` 纳入扫描）
- [x] 已提交 git hooks 审计（`.husky/`/`.githooks/` 脚本与 `.pre-commit-config.yaml` 记 `EXE009`——危险形态 high，移动分支 `rev:` 与 local entry 显形；husky 样板、lint-staged/commitlint、单独格式化命令、tag/sha 锁定 hook 仓库不报，生成的 `.husky/_/` 不纳入）
- [x] mise 自动执行审计（`mise.toml` 及 `.mise.toml`/`mise.<env>.toml`/`mise/config.toml`/`.config/mise/`/`conf.d` 拼写记 `EXE010`——hooks、`watch_files`、工具 `postinstall`、`[env] _.source` 显形，`{ task = ... }` 沿 `[tasks.*]`+`depends` 解析，`[env]` 明文密钥记 `SEC005`；`mise install`/`corepack enable`/`cargo fmt`/裸安装/单独格式化不报，裸 `config.toml` 不纳入）
- [x] 包管理器生命周期审计（`package.json` 的 preinstall/install/postinstall/prepare 与 pack/publish 钩子、`composer.json` 的 `*-cmd` 事件记 `EXE011`——`npm run <script>` / `@<script>` 委托解析到真命令、链式命令逐段判定；husky/patch-package/only-allow/Prisma/Nuxt prepare/原生构建/只构建的 prepare/Laravel 脚手架不报，手动脚本不报）
- [x] Hook 管理器配置审计（lefthook 的 `run:`/`files:` + `.lefthook/<hook>/` 脚本 + 未锁定 `remotes:`、lint-staged 的 `.lintstagedrc*`/package.json 键、simple-git-hooks 的 JSON/package.json 键记 `EXE012`——带 `{staged_files}` 的单独格式化命令、经运行器的 lint-staged/commitlint、tag/sha 锁定的 remote 不报；JS 形态 lint-staged 配置纳入发现面走行规则）
- [x] 开发环境 shell 审计（devbox `shell.init_hook` + flox `[hook] on-activate`/`[profile]` 记 `EXE013`——`devbox run <script>` 委托与被调用函数体解析到真命令，`env`/`[vars]` 明文密钥记 `SEC005`；手动脚本/services、echo/export/alias、守卫的裸安装、venv 创建/激活、未调用函数不报，裸 `manifest.toml` 不纳入）

## 许可证

MIT
