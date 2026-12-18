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
普通文档不是 Agent 表面，永不扫描——除非被记忆文件导入：`CLAUDE.md` / `GEMINI.md` / `AGENTS.md` 里的 `@path/to/file` 导入会在启动时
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
函数不报；裸 `manifest.toml` 不纳入。Nix 开发 shell 记
`EXE014`——`flake.nix`/`shell.nix` 看着像包定义，但 mkShell 的
`shellHook` 在每次 `nix develop`/`nix-shell` 时执行，devenv 的
`enterShell` 在每次 `devenv shell` 时执行；Agent 被要求进入
环境时，两者都在审查前执行。两种字符串形态（缩进
`''...''` 与双引号）逐行审计——`${pkgs.curl}/bin/curl` 插值
藏不住命令，被调用的函数按其定义处函数体判定，devenv `env`
明文密钥记 `SEC005`。packages 列表、echo/export/alias 设置、
存在性守卫的裸依赖安装、venv 创建与激活、注释里的 hook、
非字面量 hook（`lib.concatStringsSep`、`inherit shellHook`）、
定义未调用的函数不报；其它 `.nix` 文件（`default.nix`、
`home.nix`）不纳入。proto 工具链配置记 `EXE015`——`.prototools`
（及 `.prototools.<env>`）看着像版本锁定，但 shell 激活会在 cd 时
把 `[env]` 导出进 shell（`BASH_ENV`、`PROMPT_COMMAND`、
`NODE_OPTIONS=--require`、`LD_PRELOAD` 让导出变成执行），
`[shell.aliases]` 可影子日常命令，插件定位符
（`[plugins.tools]`、`[tools.*] plugin =`）下载并执行第三方
WASM，`[settings.url-rewrites]` 重定向工具下载来源。新版 proto
以 `proto trust` 把关，但信任按路径不按内容，CI 更是整体可信。
普通版本锁定、普通 env（含 dotenv `file =`）、
`gs = "git status"` 别名、钉版插件定位符不报；env 明文密钥记
`SEC005`。Agent 启动时进入的环境记 `EXE016`——Cursor
云端 agent 在构建时跑 `.cursor/environment.json` 的
`baseInstall`/`install`、每次运行跑 `start`/`terminals`，
Cursor worktree 创建时跑 `.cursor/worktrees.json` 的
`setup-worktree*` 命令（或其指向的脚本），Codex 创建
worktree 时跑 `.codex/environments/*.toml` 的 `[setup]`
脚本、删除时跑 `[cleanup]`，Copilot 在云端 agent 启动前
跑 `.github/workflows/copilot-setup-steps.yml`（及
code-review 双生文件）。仓库
脚本、危险形态、未钉版/移动 ref 的 action、写权限、
self-hosted runner 显形；裸安装、启动 docker
服务/compose 栈、terminal 本就要跑的应用进程、从示例
种子 `.env`、tag 钉版 action、`contents: read` 不报。
Codex `[[actions]]` 是手动按钮，只报藏在其后的危险
形态；`env:` 明文密钥记 `SEC005`。
编辑器项目本地配置记 `EXE017`——编辑器最先打开克隆的仓库，
而它的本地配置会执行：Neovim/Vim 的 `exrc` 在启动时 source
`.nvim.lua`/`.nvimrc`/`.exrc`，Emacs 在访问文件时求值
`.dir-locals.el` 的 `eval` 条目，VS Code/Zed 工作区设置可把
仓库内程序指定为 terminal profile（或任务/调试用的
automation profile）、Zed terminal shell、语言服务器二进制
或外部格式化器。新版 Neovim 与 Emacs 以按文件的信任提示
把关 exrc/dir-locals——已审查仓库后来多出毒文件时继承的是
提示疲劳——Vim 则完全不把关。只设选项的 exrc、只 put 属性
或定义函数的 `eval`、指向系统 shell 并带 login 参数的
profile、`.venv` 解释器、`node_modules` 里的语言服务器/
格式化器不报；启动进程的 exrc/eval、仓库程序当 shell、
shell `-c` 启动参数、执行型 terminal env（`LD_PRELOAD`、
`BASH_ENV`、`NODE_OPTIONS=--require`）显形，危险形态记
high，terminal env 明文密钥记 `SEC005`。
构建时代码记 `EXE018`——`setup.py` 在 pip install/build 时
执行、`build.rs` 在 cargo build 时执行，而「装依赖、跑测试」
正是 Agent 在新克隆里被要求做的第一件事。元数据形态的同类
也算：`pyproject.toml` 的 `backend-path`、直链 URL 构建
依赖、Hatch hook 路径，以及 Cargo `.cargo/config.toml` 里
指向仓库程序的 `runner`/`rustc-wrapper`/`linker`（含
`LD_PRELOAD` 等执行型 `[env]` 变量）。声明式
`setup()`/`Extension`、`cc::Build` 编译、钉版索引构建后端、
裸名/绝对路径的系统工具、普通 `[env]` 值不报；
setup.py/build.rs 的进程/网络形态与直链 URL 构建依赖记
high，cargo `[env]` 明文密钥记 `SEC005`。
包管理器配置记 `EXE019`——`package.json` 旁边的配置文件
决定包管理器本身在新克隆首次 install 时怎么跑：`.npmrc`
的 `script-shell`/`node-options=--require` 预加载、被重定向
的默认 registry、`strict-ssl=false`；`.yarnrc.yml` 里 Yarn
每条命令都加载的 `yarnPath` 与 `plugins`；`pnpm install`
内部执行的 `.pnpmfile.cjs` hooks；`bunfig.toml` 的
`preload` 与 `[install]` registry。标准形态不报：钉版
`.yarn/releases/yarn-<version>.cjs`、带 checksum 的
`.yarn/plugins/` 插件、作用域私有 registry、已知公共
registry/镜像、env 引用的 token、系统 `script-shell`、
只调内存的 `node-options`、纯改清单的 pnpmfile、项目内
bun test preload。明文 registry token 记 `SEC005` 且永不
回显。
Python 包来源记 `EXE020`——包从哪来在首次 install
执行其构建脚本之前就已决定：requirements 文件的
`--index-url`/`--extra-index-url`（依赖混淆形态）/
`--trusted-host`/直链 URL 与未锁定 VCS 依赖，
`uv.toml` 与 `[tool.uv]` 的默认索引、
`allow-insecure-host`、`python-install-mirror` 下载
重定向，Poetry source，以及 `verify_ssl = false` 的
Pipfile `[[source]]`。PyPI 与已知镜像、PyTorch/NVIDIA
extra index、作用域限于具名包的 uv explicit /
Poetry explicit-priority 索引、hash 与 sha 锁定的
requirements、本地 path/editable/workspace 依赖不报；
索引 URL 明文口令记 `SEC005` 且永不回显。
Go/Cargo 依赖来源记 `EXE021`——Python 一侧的编译语言
双生面：`go.mod` 的 `replace` 把模块换成 fork 或仓库外
目录、`go.work` 的 `use` 拉入仓库外模块、`Cargo.toml`
的 git 依赖绕过 crates.io 校验和、`[patch.crates-io]`
整体覆盖已发布 crate、不是受审 `build.rs` 的自定义
构建脚本，以及 `.cargo/config.toml` 的 source
replacement 重定向全部 crate 拉取（外加仓库程序形态的
credential provider）。同模块钉版与仓库内 `./`
replace、版本/registry 作用域依赖、`rev` 锁定的 git
依赖、仓库内 path/workspace 依赖、vendored source 与
已知 crates.io 镜像不报；明文 registry token 记
`SEC005` 且永不回显。
Ruby/JVM/.NET/PHP 依赖来源记 `EXE022`——其余生态：
Gemfile 的 `source` 与未锁定 git gem（及 Bundler 每条命令
都求值的进程/网络形态）、`.gemrc`/`.bundle/config` 的
镜像与 TLS 开关、pom 里重定义 `central` 的 repository、
Gradle 的 http `maven` url、被改写的 `mavenCentral`、
远程 `apply from:` 脚本与 `allowInsecureProtocol`、
nuget.config 里替换 nuget.org 的 feed、Composer 的
repositories 与 `packagist.org` 禁用、`secure-http`/
`disable-tls` 弱化，以及下载构建工具本身的 Gradle/Maven
wrapper properties。作用域限定的私有 feed 与额外 https
repository、已知 registry/镜像、`ref` 锁定的 git gem、
仓库内 path 依赖、env 引用的凭据、sha256 锁定的 wrapper
下载不报；明文凭据记 `SEC005` 且永不回显。
`package.json` 的 JS 依赖规格记 `EXE023`——夹在生命周期
脚本（`EXE011`）与包管理器自身配置（`EXE019`）之间：
未锁定的 `git+https`/`github:` 简写依赖、http 或离
registry 的 tarball URL、解析到仓库外的 `file:`/`link:`
路径、`overrides`/`resolutions`/`pnpm.overrides` 把传递
依赖悄悄换成上述形态、仓库外的 patch 文件与 workspace。
registry 版本范围、`npm:` 别名、`workspace:`/`catalog:`、
仓库内路径、sha 或 `#semver:` 锁定的 git、已知 registry
的 tarball、版本范围 override（常规安全钉版）不报；
URL 口令记 `SEC005` 且永不回显。
任务运行器的解析期执行记 `EXE024`——「跑测试」是新克隆里
另一条首要指令，而任务文件在被点名的任务之前先跑：make
在解析时就展开 `$(shell …)` / `!=`（`make -n` 也跑）、
just 在任意 recipe 运行时求值反引号赋值、go-task 的
`includes:` 能拉远程 Taskfile 并在本地执行其任务。危险的
解析期命令（网络、凭据、解释器 `-c`、写仓库外）、把仓库
程序设为 `SHELL` / `set shell`、解析期运行仓库程序、
解析到仓库外的 include/import、无 checksum 的远程
Taskfile include（http 记 high）会显形；普通 recipe、
版本探针（`git describe`、`uname`）、系统 shell、仓库内
include、checksum 锁定的远程 include 不报。
git 子模块记 `EXE025`——「初始化子模块」是新克隆里的另一条
首要指令，而 `.gitmodules` 决定那份代码从哪来、落到哪：
命令执行的 `<transport>::` 远程 helper、以 `-` 开头的 URL
（clone 选项注入）、以 `-` 开头的 ssh 主机（ssh 选项注入）、
http/git/ftp 明文传输、本地路径克隆（`file://`、绝对路径、
裸相对路径）、子模块 name/path 逃出仓库树、两个子模块
占同一 path。https/ssh 与 scp 形态 URL、相对 superproject
origin 解析的 `../` 相对 URL、branch/shallow/ignore/update
模式不报——包括 `update = !command`，git 在 `.gitmodules`
里刻意忽略它；URL 内嵌口令记 `SEC005` 且永不回显。
容器配置记 `EXE026`——「用 docker compose up 跑起来」是
新克隆里的另一条首要指令，而 Dockerfile/compose 决定
容器能碰到宿主的什么：特权服务、宿主 network/pid/ipc
命名空间、`SYS_ADMIN` 级 capability、unconfined 的
seccomp/AppArmor、把 docker socket / 宿主根目录 /
凭据目录 bind 进容器（其他绝对路径或仓库外 bind 记
medium）、宿主设备、远程或仓库外的 build context /
include / extends 文件、Dockerfile 无 checksum 的远程
`ADD`（http 记 high）、`RUN --security=insecure` /
`--network=host` / 宿主 bind mount、把凭据文件 COPY
进镜像。普通镜像、端口、命名卷、仓库内 bind、
`env_file: .env`、env 引用的环境值、checksum 锁定的
`ADD`、本地 tarball `ADD` 与普通构建步骤不报；
environment/build args/`ENV`/`ARG` 明文密钥记
`SEC005` 且永不回显。
GitHub Actions workflow 与 composite action 记 `EXE027`——
workflow 是 Agent 的 push/PR 会以仓库 token 触发的可执行
配置：特权触发（`pull_request_target` / `workflow_run`）
checkout PR head（「pwn request」）、用户可控 context
（issue/PR/comment 的 title/body、head ref、commit
message）直接插进 `run:` 脚本、`permissions: write-all`、
不可信触发后的 self-hosted runner、钉在移动分支的
action 与未钉版 Docker action 会显形。tag/sha 钉版
action、作用域写权限、不 checkout PR 代码的 labeler、
只在 push 后跑的 self-hosted runner、经 `env:` 传递的
context（官方缓解写法）不报；`env:` 明文密钥记
`SEC005` 且永不回显。
其他 CI 记 `EXE028`——GitLab CI、CircleCI、Jenkins、
Azure Pipelines、Bitbucket Pipelines、Drone、Buildkite、
Travis、AppVeyor 的配置是换了名字的同类可执行配置：
远程 include（http 记 high）、钉在移动 ref 的 project
include / shared library / orb / plugin、未钉版 pipe 或
容器镜像、privileged 步骤或把 docker socket 挂进步骤、
Azure `persistCredentials`，以及各 CI 的模板替换注入
（Azure `$(...)` PR/分支宏、Jenkins 双引号 `sh` 插
`params`/`env.CHANGE_*`、CircleCI command 里的
`<< parameters.* >>`）会显形。本地 include、tag/sha 钉版
的 ref/orb/pipe/library/镜像、env 引用的密钥值、单引号
Jenkins `sh` 不报；`variables:`/`environment:` 明文密钥
记 `SEC005` 且永不回显。
原生构建配置期代码记 `EXE029`——「配置构建」是新克隆里
另一条首要指令，CMake（`execute_process`、FetchContent、
`file(DOWNLOAD)`）、Meson（`run_command`、
`subprojects/*.wrap` 拉取）、Bazel（`http_archive` /
`git_repository`、`.bazelrc` 的 `--run_under` /
`--credential_helper`）都在点名任何 target 之前执行或
拉取：危险配置期命令（网络、凭据、解释器 `-c`）与明文
http 拉取记 high，配置期跑仓库程序、移动 git ref、无
hash 压缩包、include/子目录/仓库解析到仓库外记 medium。
普通 target、`find_package`、版本探针、hash/commit 锁定
拉取与仓库内 include 不报；明文密钥记 `SEC005` 且永不
回显。
Terraform/OpenTofu 记 `EXE030`——「plan/apply 基础设施」
是新克隆里的另一条首要指令，`*.tf`/`*.tofu`、
`terragrunt.hcl`、`.terraformrc` 与提交进仓库的
`*.tfvars` 都在任何资源被审查之前执行或拉取：
`local-exec` provisioner 与 `external` 数据源在操作者
机器上跑，模块 `source` 决定那份代码从哪来，Terragrunt
钩子包住每一次运行。危险命令（网络、凭据、shell `-c`）
与明文 http 的模块/backend/provider 镜像记 high；普通
local-exec/external/钩子命令、移动或缺失的 git ref、
无版本约束的 registry 模块、无 hash 的压缩包模块、
仓库外/自定义来源记 medium。普通资源、有版本的
registry 模块、tag/commit 锁定 git 模块、本地模块与
变量引用的密钥不报；明文密钥记 `SEC005` 且永不回显。
Vagrant/Packer 记 `EXE031`——「vagrant up / packer
build」是新克隆里的另一条首要指令：`Vagrantfile` 是
Vagrant 对每条命令都在宿主机求值的 Ruby（触发器与自动
安装的插件也在宿主机跑、同步宿主机根目录等于把整台
机器交给 guest、`box_url` 决定基础镜像从哪来），Packer
的 `shell-local` provisioner/post-processor 在操作者
机器上跑，`required_plugins` 下载 `packer init` 要执行
的二进制。危险命令、明文 http、同步宿主机根/凭据目录
记 high；普通宿主机命令、自动安装插件、自定义 box/
插件来源、无版本插件、同步仓库外路径记 medium。guest
内 provisioning 是预期形态——普通不报、危险记 high。
普通 box/网络、有版本 HashiCorp 插件、仓库内同步目录、
变量引用密钥不报；明文密钥记 `SEC005` 且永不回显。
Ansible 记 `EXE032`——「跑 playbook」是新克隆里的另一条
首要指令，它读起来像只在远程执行、实则分工两处：普通
任务跑在被管主机上，但 `connection: local` /
`delegate_to: localhost` / `local_action` 任务与
`lookup('pipe', ...)` 跑在控制机上，`ansible.cfg` 指名
控制机要加载的插件/模块代码与要执行的 vault 密码脚本，
`requirements.yml` 决定拉取并执行什么 Galaxy 代码。
危险命令（网络、凭据、shell `-c`）、明文 http、把凭据
文件拷到主机记 high；普通控制机命令、仓库插件代码、
vault 密码脚本、关掉 host-key 检查、SSH `ProxyCommand`、
跟随移动分支的 git checkout、无版本锁定的 Galaxy
role/collection 记 medium。远程任务是预期形态——普通
不报、危险记 high。普通模块、https 拉取、tag 锁定
checkout、有版本锁定的 Galaxy 需求、仓库内 roles 路径、
vault 引用密钥不报；明文密钥记 `SEC005` 且永不回显。
别处的裸 `*.yml` 不纳入。
本地开发编排记 `EXE033`——「earthly +app / tilt up /
skaffold dev」是新克隆里的另一条首要指令，三者读起来像
只在容器里跑、实则分工两处：Earthly target 在容器里跑，
直到 `LOCALLY` 把 `RUN` 切到宿主机，远程 `FROM`/`IMPORT`
拉取的 Earthfile 其 target 随后执行；Tiltfile 的 `local()`
在文件加载期就跑，`load('ext://...')` 拉取的扩展代码
同样如此；Skaffold host hooks 与自定义 `buildCommand`
在操作者机器上跑，`requires` 还能拉远程配置。危险宿主机
命令与明文 http 记 high；普通宿主机命令、无锁定远程
Earthfile/扩展/配置、跟随移动分支的 `GIT CLONE`、
privileged `RUN`、把 artifact 存到仓库外记 medium。
容器内工作是预期形态——普通 Earthly `RUN`、普通
`local_resource`/`custom_build` 命令、Skaffold container
hooks 不报，危险 `local_resource` 命令记 high。tag/commit
锁定的远程引用不报；明文密钥记 `SEC005` 且永不回显。
Kubernetes 部署配置记 `EXE034`——「helm install /
kustomize build / helmfile sync」是新克隆里的另一条首要
指令：`Chart.yaml` 依赖或 helmfile repository 决定 chart
代码从哪拉、跟随移动分支的 Kustomize 远程 base 决定什么
manifest 被 apply、helmfile hook 在操作者机器上跑、
`secretGenerator` literal 是提交进仓库的明文密钥。危险
hook 命令、明文 http、把凭据文件拉进生成的 secret 记
high；普通 hook 命令、无锁定远程 base/chart、通配 chart
版本、绝对本地路径记 medium。预期形态不报：https/oci/
`@alias` repository、精确或范围 chart 版本、tag/commit
锁定的远程 base、本地 base/chart（含 `../` monorepo
路径）、仓库内 generator 文件；明文密钥记 `SEC005` 且
永不回显。别处的裸 `values.yaml` 不纳入。
托管平台配置记 `EXE035`——「deploy 一下 / 本地跑起来」是
新克隆里的另一条首要指令：Netlify/Vercel/Wrangler 的
build（及 install/dev）命令与 Firebase 的
`predeploy`/`postdeploy` hook 是在操作者机器上跑的 shell
命令，env/vars 块是明文密钥被提交进仓库的地方。危险
（联网/凭据/解释器）命令记 high，绝对的入口/base/插件
路径记 medium。普通构建命令——包括 Firebase 规范的
`npm --prefix "$RESOURCE_DIR" run build`——是预期形态不报，
注册表/本地 Netlify 插件与引用式密钥（Vercel `@name`）
也不报；明文密钥记 `SEC005` 且永不回显。别处的
`netlify.json`/`vercel.toml` 不纳入。
Deno 配置记 `EXE036`——「deno task dev / deno test」是
新克隆里的另一条首要指令：task 命令是 shell 命令，import
map 决定裸 specifier 实际解析到哪，lint 插件以代码形态
加载。危险（联网/凭据/解释器）task、明文 http specifier
与内嵌 `data:` specifier 记 high；未锁定的
`jsr:`/`npm:`/https specifier 与绝对的
workspace/exports/patch 路径记 medium。普通 task、锁定
版本的 specifier 与仓库内相对 import 是预期形态不报；
明文密钥记 `SEC005` 且永不回显。别处的裸
`import_map.json` 不纳入。
PaaS 部署配置记 `EXE037`——「deploy 一下」是新克隆里的
另一条首要指令：Fly、Render、Railway 与 Heroku
（`Procfile`）的 build/release/start 命令是 shell 命令
（Fly 的 `release_command` 在部署机器上跑、手边就是应用
的密钥），Fly build image 是拉下来的代码，env 块是明文
密钥被提交进仓库的地方。危险（联网/凭据/解释器）命令
记 high；未锁定（`:latest` 或无 tag）的 build image 与
绝对的 dockerfile/root 路径记 medium。普通
build/start/release 命令、tag/digest 锁定的 image、留给
同步（`sync: false`）或自动生成的 Render env var 是
预期形态不报；明文密钥记 `SEC005` 且永不回显。别处的
`fly.json`/`render.json`/`railway.yaml`/小写 `procfile`
不纳入。
Serverless / Pulumi 配置记 `EXE038`——「sls deploy /
pulumi up」是新克隆里的另一条首要指令：Serverless 插件
在每条命令时以代码形态加载，`custom.scripts` hook 在
package/deploy 时跑 shell，Pulumi 的 `main` 指名
`pulumi up` 执行的程序，stack 配置
（`Pulumi.<stack>.yaml`）是明文密钥与加密值并排存放的
地方。危险（联网/凭据/解释器）hook 命令记 high；指向
仓库外的插件、handler 或 `main` 记 medium。普通插件名、
普通 hook 命令、仓库内 handler/`main`、
`${env:...}`/`${ssm:...}` 引用与 Pulumi `secure:` 值是
预期形态不报；明文密钥记 `SEC005` 且永不回显。别处的小写
`pulumi.yaml` 或 `serverless.toml` 不纳入。
这一切都不计每轮税——它只跑一次，不是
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
- [x] Nix 开发 shell 审计（flake/shell `shellHook` + devenv `enterShell` 记 `EXE014`，两种字符串形态——`${pkgs.curl}/bin/curl` 插值与被调用函数体解析到真命令，devenv `env` 明文密钥记 `SEC005`；packages/echo/export/alias/守卫的裸安装/venv 创建/激活/注释与非字面量 hook/未调用函数不报，其它 `.nix` 文件不纳入）
- [x] proto 工具链审计（`.prototools` `[env]` 执行型变量、影子命令的 `[shell.aliases]`、未钉版/http 插件定位符、`url-rewrites` 下载重定向、弱化下载 TLS 记 `EXE015`，env 明文密钥记 `SEC005`；普通锁定、普通 env/dotenv 文件、不影子别名、钉版插件不报）
- [x] Agent 环境 setup 审计（Cursor `.cursor/environment.json` 的 install/start/terminals + `.cursor/worktrees.json` setup、Codex `.codex/environments/*.toml` 的 setup/cleanup、Copilot `copilot-setup-steps.yml`/`copilot-code-review.yml` 的 run 步骤/未钉版 action/写权限/self-hosted runner 记 `EXE016`，`env:` 明文密钥记 `SEC005`；裸安装、docker 服务/compose 启动、dev-server terminal、`.env` 种子、tag 钉版 action、`contents: read` 与普通 workflow 不报）
- [x] 编辑器项目本地配置审计（Neovim/Vim `exrc` 的 `.nvim.lua`/`.nvimrc`/`.exrc` 启动进程行、Emacs `.dir-locals.el` `eval` 的进程/URL/加载形态、VS Code terminal/automation profile + terminal env + 非解释器的 `python.defaultInterpreterPath`、Zed terminal shell/env + 语言服务器二进制 + 外部格式化器记 `EXE017`，terminal env 明文密钥记 `SEC005`；只设选项的 exrc、put/defun 型 `eval`、系统 shell + login 参数的 profile、`.venv` 解释器、`node_modules` 服务器/格式化器不报）
- [x] 构建时代码审计（`setup.py`/`build.rs` 进程/网络行、`pyproject.toml` 的 `backend-path` + 直链 URL 构建依赖 + Hatch hook 路径、`.cargo/config.toml` 指向仓库程序的 `runner`/`rustc-wrapper`/`linker` + 执行型 `[env]` 记 `EXE018`，cargo `[env]` 明文密钥记 `SEC005`；声明式 `setup()`、`cc::Build`、钉版索引后端、裸名/绝对路径系统工具、普通 `[env]` 不报）
- [x] 包管理器配置审计（`.npmrc` 仓库程序 `script-shell`/`node-options` 预加载/默认 registry 重定向/`strict-ssl=false`、`.yarnrc.yml` 非标准 `yarnPath`/插件/http 白名单、`.pnpmfile.cjs` 进程/网络 hook 行、`bunfig.toml` 项目外 `preload`/`[install]` registry 记 `EXE019`，明文 registry token 记 `SEC005`；钉版 `.yarn/releases` yarn、带 checksum 的 `.yarn/plugins/`、作用域私有 registry、已知 registry/镜像、env 引用 token、系统 shell、只调内存的 `node-options`、纯改清单 pnpmfile、项目内 bun test preload 不报）
- [x] Python 包来源审计（requirements 的 `--index-url`/`--extra-index-url`/`--trusted-host`/直链 URL 与未锁定 VCS 依赖/`--find-links`/`--global-option`、`uv.toml` 与 `[tool.uv]` 默认索引/`allow-insecure-host`/`python-install-mirror`、Poetry source、Pipfile `[[source]]` 的 `verify_ssl = false` 记 `EXE020`，索引 URL 明文口令记 `SEC005`；PyPI/已知镜像、PyTorch/NVIDIA extra index、uv/Poetry explicit 索引、hash/sha 锁定与本地 path/editable/workspace 依赖不报，裸 `notes.txt` 不纳入）
- [x] Go/Cargo 依赖来源审计（`go.mod` fork/仓库外 `replace`、`go.work` 仓库外 `use`、`Cargo.toml` 未锁定 git + 仓库外 path + `[patch]` 依赖 + 自定义构建脚本、`.cargo/config.toml` crates-io source replacement + 仓库 credential provider 记 `EXE021`，明文 registry token 记 `SEC005`；同模块/仓库内 replace、rev 锁定 git、仓库内 path/workspace、vendored source、已知镜像不报）
- [x] Ruby/JVM/.NET/PHP 依赖来源审计（Gemfile source/未锁定 git + 仓库外 path + 求值进程/网络、`.gemrc`/`.bundle/config` 镜像 + TLS、pom `central` 重定义、Gradle http maven/`mavenCentral` 改写/远程 `apply from:`/`allowInsecureProtocol`、nuget.config 默认 feed 替换、Composer packagist 禁用 + `secure-http`/`disable-tls`、Gradle/Maven wrapper 下载记 `EXE022`，明文凭据记 `SEC005`；作用域私有 feed、已知 registry/镜像、ref 锁定 git gem、仓库内 path 依赖、env 凭据、sha256 锁定 wrapper 不报，裸 `*.properties` 不纳入）
- [x] JS 依赖规格审计（`package.json` 未锁定 git/`github:` 简写、http/离 registry tarball、仓库外 `file:`/`link:`/patch/workspace、`overrides`/`resolutions`/`pnpm.overrides` 换包记 `EXE023`，URL 口令记 `SEC005`；registry 范围、`npm:` 别名、`workspace:`/`catalog:`、仓库内路径、sha/`#semver:` 锁定 git、已知 registry tarball、版本范围 override 不报）
- [x] 任务运行器解析期审计（`Makefile`/`.mk` 的 `$(shell …)`/`!=` + 仓库程序 `SHELL` + 仓库外 `include`、`justfile` 反引号赋值 + 仓库程序 `set shell` + 仓库外 `import`、`Taskfile.yml` 无 checksum/http 远程 include + 仓库外 include + 危险 `sh:` 变量记 `EXE024`；普通 recipe、版本探针、系统 shell、仓库内 include、checksum 锁定远程 include 不报）
- [x] git 子模块审计（`.gitmodules` 命令执行 `<transport>::` + dash URL/ssh 主机选项注入 + http/git/ftp 明文 + 本地路径克隆 + name/path 逃逸 + 重复 path 记 `EXE025`；https/ssh/scp 形态与 `../` 相对 URL、branch/shallow/update 模式——含 git 刻意忽略的 `update = !command`——不报，URL 口令记 `SEC005`）

- [x] GitHub Actions 审计（`.github/workflows/*.yml` + composite `action.yml`：特权触发 checkout PR head、用户可控 context 插进 `run:`、`permissions: write-all`、不可信触发后的 self-hosted runner、移动 ref/未钉版 Docker action 记 `EXE027`，`env:` 明文密钥记 `SEC005`；tag/sha 钉版 action、作用域写权限、不 checkout 的 PR labeler、push 后的 self-hosted、`env:` 传递 context 不报）
- [x] 非 GitHub CI 审计（GitLab/CircleCI/Jenkins/Azure/Bitbucket/Drone/Buildkite/Travis/AppVeyor：远程 include、移动 ref 的 library/orb/plugin、未钉版 pipe/镜像、privileged 步骤/docker socket 挂载、`persistCredentials`、宏/GString/参数注入记 `EXE028`，`variables:` 明文密钥记 `SEC005`；本地 include、钉版 ref/镜像、env 引用值、单引号 `sh` 不报）
- [x] 原生构建配置期审计（CMake `execute_process`/FetchContent/`file(DOWNLOAD)`、Meson `run_command` + `subprojects/*.wrap`、Bazel `http_archive`/`git_repository` + `.bazelrc` `--run_under`/`--credential_helper`：危险配置期命令/http 拉取 high，配置期仓库程序、移动 git ref、无 hash 压缩包、仓库外 include/仓库 medium `EXE029`，明文密钥 `SEC005`；普通 target、`find_package`、版本探针、hash/commit 锁定拉取、仓库内 include 不报，裸 `*.wrap`/`BUILD.bazel` 不纳入）
- [x] Terraform/OpenTofu 审计（`*.tf`/`*.tofu` 的 `local-exec` provisioner + `external` 数据源、模块 `source` 移动 ref/无版本 registry/压缩包/仓库外、Terragrunt 钩子与 source、`.terraformrc` provider 镜像/凭据、提交的 `*.tfvars`：危险命令/明文 http high，普通 plan/apply 命令与未锁定拉取 medium `EXE030`，明文密钥 `SEC005`；普通资源、有版本 registry 与 tag/commit 锁定 git 模块、本地模块、变量引用密钥不报，裸 `*.hcl` 不纳入）
- [x] Vagrant/Packer 审计（`Vagrantfile` 宿主机 Ruby/触发器/自动安装插件/`box_url`/同步宿主机根、`*.pkr.hcl` 的 `shell-local` provisioner/post-processor + `required_plugins` 来源/版本、提交的 `*.pkrvars.hcl`：危险命令/明文 http/同步凭据目录 high，普通宿主机命令/自定义或无版本拉取/同步仓库外路径 medium `EXE031`，明文密钥 `SEC005`；具名 box、普通 guest provisioning、有版本 HashiCorp 插件、仓库内同步目录不报，裸 `*.hcl` 不纳入）
- [x] Ansible 审计（`ansible.cfg` 插件/模块路径 + vault 密码脚本 + host-key 检查 + SSH `ProxyCommand`、playbook/role 的 `delegate_to: localhost`/`local_action`/`lookup('pipe')` 控制机命令、http 拉取 + 移动分支 git checkout + 凭据文件拷贝、无版本锁定的 Galaxy `requirements.yml`：危险命令/明文 http/凭据拷贝 high，普通控制机命令/仓库插件代码/关 host-key 检查/无锁定拉取 medium `EXE032`，明文密钥 `SEC005`；普通远程任务、https 拉取、tag 锁定 checkout、有版本锁定 Galaxy 需求、仓库内 roles、vault 引用密钥不报，裸 `*.yml` 不纳入）
- [x] 本地开发编排审计（Earthfile `LOCALLY` 宿主机 `RUN` + 远程 `FROM`/`IMPORT` + 移动分支 `GIT CLONE` + artifact 存仓库外、Tiltfile 加载期 `local()` + `ext://` 扩展 + 危险 `local_resource`/`custom_build` 命令、Skaffold host hooks + 自定义 `buildCommand` + 无锁定远程 `requires`：危险宿主机命令/明文 http high，普通宿主机命令/无锁定远程拉取 medium `EXE033`，明文密钥 `SEC005`；普通容器 `RUN`、普通 dev-server/构建命令、container hooks、锁定远程引用不报）
- [x] Kubernetes 部署审计（`Chart.yaml` 依赖 + helmfile repositories/releases/hooks、Kustomize 远程 base/`helmCharts`/`secretGenerator`：危险 hook 命令/明文 http/凭据文件进生成的 secret high，普通 hook 命令/无锁定远程 base/通配 chart 版本 medium `EXE034`，明文密钥 `SEC005`；https/oci repository、精确或范围版本、锁定远程 base、本地 base/chart 不报，裸 `values.yaml` 不纳入）
- [x] 托管平台审计（Netlify/Vercel/Wrangler build/install/dev 命令 + Firebase `predeploy`/`postdeploy` hook + env/vars 块：危险命令 high，绝对入口/base/插件路径 medium `EXE035`，明文密钥 `SEC005`；普通构建命令、注册表/本地插件、引用式 `@name` 密钥不报，`netlify.json`/`vercel.toml` 不纳入）
- [x] Deno 配置审计（`deno.json(c)` task 命令 + import map specifier + lint 插件 + workspace/exports 路径：危险 task/明文 http/`data:` specifier 记 high，未锁定 `jsr:`/`npm:`/https specifier 与绝对路径记 medium `EXE036`，明文密钥 `SEC005`；普通 task、锁定版本 specifier、仓库内相对 import 不报，裸 `import_map.json` 不纳入）
- [x] Serverless/Pulumi 审计（`serverless.yml|yaml|json` 插件 + `custom.scripts` hook + handler、`Pulumi.yaml` `main`、`Pulumi.<stack>.yaml` stack 配置：危险 hook 命令 high，指向仓库外的插件/handler/`main` medium `EXE038`，明文密钥 `SEC005`；普通/本地插件、普通 hook 命令、仓库内路径、`${env:...}`/`${ssm:...}` 引用、Pulumi `secure:` 值不报，小写 `pulumi.yaml`/`serverless.toml` 不纳入）
- [x] PaaS 部署审计（`fly.toml` release/process 命令 + build image、`render.yaml` build/start 命令 + `envVars`、`railway.json|toml` build/start 命令、`Procfile` process 命令：危险命令记 high，未锁定 build image 与绝对 dockerfile/root 路径记 medium `EXE037`，明文密钥 `SEC005`；普通命令、锁定 image、`sync: false`/自动生成 env var 不报，`fly.json`/`render.json`/`railway.yaml`/小写 `procfile` 不纳入）
- [x] 容器配置审计（Dockerfile/Containerfile + compose 宿主逃逸形态：privileged、宿主命名空间、`SYS_ADMIN` cap、unconfined seccomp/AppArmor、docker socket/宿主根/凭据 bind、宿主设备、远程/仓库外 build context、无锁定远程 `ADD`、`RUN --security=insecure`/`--network=host`、凭据 `COPY` 记 `EXE026`，environment 明文密钥记 `SEC005`；普通镜像/端口、命名卷、仓库内 bind、`env_file: .env`、env 引用值、checksum 锁定 `ADD` 不报）

## 许可证

MIT
