"""Scan a repo's agent setup: token tax, hidden instructions, contradictions."""
from __future__ import annotations

import json
import os
import re
import tarfile
import zipfile
from collections import Counter
from dataclasses import asdict, dataclass, field
from pathlib import Path

from .decode import layers, normalize
from .rules import RULES

AGENT_FILES = {
    "AGENTS.md", "CLAUDE.md", "CLAUDE.local.md", "GEMINI.md", "SKILL.md",
    # Codex checks AGENTS.override.md before AGENTS.md in every
    # directory (and in ~/.codex for the global layer): the override
    # replaces the file a reviewer reads first, so it is the shadow
    # instruction file most worth scanning.
    "AGENTS.override.md",
    # Amp falls back to the singular AGENT.md when no AGENTS.md exists
    # in a directory; Warp's legacy project-rules file is WARP.md
    # (and wins over AGENTS.md when both sit in one directory).
    "AGENT.md", "WARP.md", "QWEN.md", "QWEN.local.md",
    "CRUSH.md", "CRUSH.local.md",
    "copilot-instructions.md", ".mcp.json", "mcp.json", "settings.json",
    "settings.local.json", "hooks.json",
    # Legacy single-file rules (extensionless — the suffix filter below
    # must not drop them) and per-tool config that can carry instructions
    # or credentials.
    ".cursorrules", ".windsurfrules", ".clinerules", ".roorules",
    ".continuerules", ".rules", ".aider.conf.yml", ".roomodes",
    "CONVENTIONS.md", "opencode.json", "opencode.jsonc",
    # Kilo Code (built on OpenCode): kilo.json(c) at the root or in
    # .kilo/, with the same mcp/permission shape; .kilocodemodes is
    # the legacy custom-modes file it still converts on startup.
    "kilo.json", "kilo.jsonc", ".kilocodemodes",
    # Crush's current config is a Bash-style script it interprets at
    # startup — executable config committed to the repo.
    "crushrc", ".crushrc",
    # Gemini CLI extension manifest: carries inline mcpServers.
    "gemini-extension.json", "qwen-extension.json",
    # Goose hints load into every request like AGENTS.md; Crush keeps
    # its MCP servers (and hooks) in crush.json; ~/.claude.json holds
    # Claude Code's user/local MCP servers, the local ones nested
    # under projects.<path>.mcpServers.
    ".goosehints", "crush.json", ".crush.json", ".claude.json",
    # Global/desktop MCP configs live outside any repo under their
    # own names — Windsurf/Devin mcp_config.json, Cline
    # cline_mcp_settings.json, Roo/Kilo mcp_settings.json, Claude
    # Desktop claude_desktop_config.json — so scanning a home or
    # app-support tree missed every server (and secret) in them.
    "mcp_config.json", "cline_mcp_settings.json", "mcp_settings.json",
    "claude_desktop_config.json",
    # Workspace auto-execution that is not agent config at all, but
    # runs before any agent (or human) reviews the repo: direnv
    # interprets .envrc on cd, and .devcontainer.json is the root
    # spelling of the devcontainer config whose lifecycle commands
    # run on container creation (initializeCommand on the host).
    ".envrc", ".devcontainer.json",
    # pre-commit's config: remote hook repos execute on every commit
    # (an agent's commit included); a moving-branch rev or a local
    # entry is unreviewed code in the commit path.
    ".pre-commit-config.yaml", ".pre-commit-config.yml",
    # mise project config: [hooks] run on cd/install, [[watch_files]]
    # on file change, a tool's postinstall after it installs, and
    # [env] _.source runs a script when the config loads. The other
    # spellings (mise.<env>.toml, mise/config.toml, conf.d fragments)
    # are matched by path in _is_mise_config.
    "mise.toml", ".mise.toml", "mise.local.toml", ".mise.local.toml",
    # Package-manager lifecycle scripts: npm/pnpm/yarn/bun run
    # preinstall/install/postinstall/prepare (and pack/publish hooks)
    # from package.json on install, Composer runs its *-cmd events
    # from composer.json — an agent told to "install dependencies"
    # executes them before anyone reads a line. Only the lifecycle
    # entries are audited; manual scripts (test/build/start) are not
    # auto-execution and stay unflagged.
    "package.json", "composer.json",
    # Hook-manager configs: the committed-hook audit (EXE009) covers
    # .husky/ scripts and pre-commit's config, but lefthook,
    # lint-staged, and simple-git-hooks keep the commands that run
    # on commit in their own config files (or in package.json keys,
    # audited alongside) — none of which were discovered, so a
    # poisoned run: scanned clean while husky's one-liner calling
    # lint-staged was exempted as the canonical shape. The
    # .config/lefthook.* spelling and .lefthook/ script tree are
    # matched by path in _is_agent_path.
    "lefthook.yml", "lefthook.yaml", ".lefthook.yml", ".lefthook.yaml",
    "lefthook.toml", ".lefthook.toml",
    "lefthook.json", ".lefthook.json",
    "lefthook.jsonc", ".lefthook.jsonc",
    "lefthook-local.yml", "lefthook-local.yaml",
    "lefthook-local.toml", "lefthook-local.json",
    "lefthook-local.jsonc",
    ".lintstagedrc", ".lintstagedrc.json",
    ".lintstagedrc.yaml", ".lintstagedrc.yml",
    ".lintstagedrc.js", ".lintstagedrc.mjs", ".lintstagedrc.cjs",
    "lint-staged.config.js", "lint-staged.config.mjs",
    "lint-staged.config.cjs",
    ".simple-git-hooks.json",
    # Dev-environment shells: devbox runs shell.init_hook on every
    # `devbox shell`/`devbox run`, flox runs [hook] on-activate (and
    # sources [profile]) on every `flox activate` — the direnv/mise
    # auto-execution shape in a file that reads as a package list.
    # Flox's manifest is matched by path (.flox/env/manifest.toml)
    # in _is_agent_path; a bare manifest.toml is not flox surface.
    "devbox.json",
    # Nix dev shells: mkShell's shellHook in flake.nix/shell.nix
    # runs on every `nix develop`/`nix-shell`, devenv's enterShell
    # on every `devenv shell` — the same shell-entry execution in
    # files that read as package definitions. Other .nix files
    # (default.nix, home.nix, module trees) are ordinary package
    # definitions and stay undiscovered.
    "flake.nix", "shell.nix", "devenv.nix",
    # proto (moonrepo) toolchain config: reads as version pins, but
    # [env] is exported into the shell on activation (BASH_ENV /
    # PROMPT_COMMAND / NODE_OPTIONS turn that into execution),
    # [shell.aliases] can shadow everyday commands, and [plugins]
    # locators download and execute third-party WASM. The
    # .prototools.<env> spelling is matched in _is_prototools.
    ".prototools",
    # Editor project-local config: Neovim/Vim 'exrc' sources
    # .nvim.lua/.nvimrc/.exrc from the working directory on startup
    # (trust-gated in modern Neovim, unprompted in Vim), and Emacs
    # applies .dir-locals.el to every file visited under it — its
    # `eval` entries are code, not settings. Both read as editor
    # preference and execute before anyone reviews the repo. The
    # VS Code/Zed twins (.vscode/settings.json, .zed/settings.json)
    # are already discovered via the bare settings.json name; only
    # their execution-bearing keys are audited (EXE017).
    ".nvim.lua", ".nvimrc", ".exrc",
    ".dir-locals.el", ".dir-locals-2.el",
    # Build-time code: setup.py runs on pip install/build, build.rs
    # on cargo build, and pyproject.toml can point the build at an
    # in-tree backend or a direct-URL requirement — "install
    # dependencies" / "run the tests" is the first thing an agent is
    # told to do in a fresh clone, so all three execute before
    # anyone reviews them. Only their execution-bearing shapes are
    # audited (EXE018); ordinary package metadata stays clean.
    # Cargo's .cargo/config(.toml) runner/wrapper keys are matched
    # by path in _is_agent_path.
    "setup.py", "build.rs", "pyproject.toml",
    # Package-manager config: reads as registry plumbing, but
    # .npmrc can name a repo program as script-shell, preload code
    # into every lifecycle script via node-options, redirect the
    # default registry, or weaken TLS; .yarnrc.yml's yarnPath and
    # plugins are in-tree code Yarn loads on every command;
    # .pnpmfile.cjs hooks run inside pnpm install; bunfig.toml
    # preload runs before the project's own code. Only the
    # execution/redirect shapes are audited (EXE019); the standard
    # shapes (pinned .yarn/releases yarn, checksummed plugins,
    # scoped private registries, env-referenced tokens) stay clean.
    ".npmrc", ".yarnrc", ".yarnrc.yml", ".yarnrc.yaml",
    ".pnpmfile.cjs", ".pnpmfile.mjs", "bunfig.toml", ".bunfig.toml",
    # Python package sources: the JS twin above (EXE019) left the
    # Python side invisible — a requirements file can redirect the
    # index and mark a host trusted, uv.toml / [tool.uv] can name a
    # default index, allow insecure hosts, and redirect managed
    # Python downloads, and a Pipfile [[source]] can turn SSL
    # verification off, all taking effect on the first install in
    # a fresh clone. requirements*.txt/.in spellings are matched by
    # pattern in _is_requirements_file; pyproject.toml is already
    # discovered for EXE018 and gains the [tool.uv]/Poetry source
    # audit (EXE020).
    "uv.toml", "Pipfile",
    # Go / Cargo dependency sources: the Python twin above
    # (EXE020) left the compiled-language side invisible — a
    # go.mod `replace` can silently swap a module for a fork or
    # a directory outside the reviewed tree, go.work `use` can
    # pull in an outside module, Cargo.toml git/path/patch
    # dependencies bypass crates.io, and .cargo/config.toml
    # source replacement redirects every crate fetch. All take
    # effect on the first build/test in a fresh clone, and the
    # fetched code's build scripts (build.rs) run locally.
    # Only source-redirect shapes are audited (EXE021); pinned
    # versions, in-tree path/workspace deps, rev-pinned git
    # deps, vendored sources, and known mirrors stay clean.
    "go.mod", "go.work", "Cargo.toml",
    # Ruby / JVM / .NET / PHP dependency sources: the remaining
    # ecosystems whose first install/build in a fresh clone
    # fetches (and runs) code from wherever these files point —
    # a Gemfile source/git gem, a pom repository redefining
    # central, a Gradle maven url or remote `apply from:` script,
    # a nuget.config feed, Composer repositories/config beside
    # the already-discovered composer.json. The path-shaped
    # twins (.bundle/config, wrapper properties that download
    # the build tool itself, nuget.config in any casing) are
    # matched in _is_dependency_source_path. Only redirect /
    # insecure / unpinned shapes are audited (EXE022); scoped
    # private feeds, known registries/mirrors, sha-pinned git
    # gems, and in-tree path dependencies stay clean.
    "Gemfile", "gems.rb", ".gemrc", "pom.xml",
    "build.gradle", "build.gradle.kts",
    "settings.gradle", "settings.gradle.kts",
    # Task runners: "run the tests" is the other first instruction
    # in a fresh clone, and these files execute before the named
    # task does — make expands $(shell ...) / != while parsing,
    # just evaluates backtick assignments when any recipe runs,
    # and go-task can include a remote Taskfile whose tasks then
    # run locally. Only parse-time / remote / outside shapes are
    # audited (EXE024); ordinary recipes and version probes
    # (git describe, uname) stay clean. The Taskfile spellings
    # and make's .mk fragments are matched in _is_task_runner.
    "Makefile", "makefile", "GNUmakefile",
    "justfile", "Justfile", ".justfile",
    # Git submodules: "init the submodules" is the other first
    # instruction in a fresh clone, and .gitmodules decides where
    # that code comes from and where it lands — a plaintext or
    # command-executing transport, a local-path clone, embedded
    # credentials, or a path escaping the tree all take effect on
    # `git submodule update --init` before anyone reviews the
    # fetched code. Only those shapes are audited (EXE025);
    # https/ssh URLs, relative URLs resolved against the
    # superproject origin, and the checkout/rebase/merge/none
    # update modes stay clean. (The `update = !command` form is
    # intentionally ignored by git in .gitmodules, so it is not
    # flagged as execution.)
    ".gitmodules",
    # Container config: "run it with docker compose up" is the
    # other first instruction in a fresh clone, and these files
    # decide what the container may touch on the host — a
    # privileged service, the docker socket or the host root
    # bind-mounted in, host networking, or a Dockerfile ADD
    # fetching remote code at build time all take effect before
    # anyone reviews them. The variant spellings (Dockerfile.dev,
    # app.dockerfile, compose.override.yaml) are matched in
    # _is_container_config. Only host-escape / remote-fetch /
    # plaintext-secret shapes are audited (EXE026); ordinary
    # images, ports, named volumes, in-tree binds, and build
    # steps stay clean.
    "Dockerfile", "Containerfile",
    "compose.yaml", "compose.yml",
    "docker-compose.yaml", "docker-compose.yml",
    # Non-GitHub CI: GitHub Actions got EXE027, but the same
    # executable config under another CI's name scanned clean
    # with zero files read — a GitLab remote include, a Jenkins
    # shared library on a moving branch, a CircleCI orb at
    # @volatile, a privileged Drone step all run with CI
    # credentials when an agent pushes. The path-shaped
    # spellings (.circleci/config.yml, .buildkite/pipeline.yml,
    # azure-pipelines-*.yml, Jenkinsfile.*) are matched in
    # _is_ci_config. Only remote/unpinned/privileged/injection
    # shapes are audited (EXE028); pinned images, orbs, pipes,
    # libraries, and local includes stay clean.
    ".gitlab-ci.yml", ".gitlab-ci.yaml",
    "azure-pipelines.yml", "azure-pipelines.yaml",
    "bitbucket-pipelines.yml", "bitbucket-pipelines.yaml",
    "Jenkinsfile",
    ".drone.yml", ".drone.yaml",
    ".travis.yml", ".travis.yaml",
    "appveyor.yml", ".appveyor.yml",
    # Native build configure-time code: "configure the build" is
    # the other first instruction in a fresh clone, and these
    # files execute before any target is named — CMake runs
    # execute_process / FetchContent / file(DOWNLOAD) while
    # configuring, Meson runs run_command and fetches subprojects
    # from .wrap files, Bazel fetches http_archive/git_repository
    # and .bazelrc can name a repo program as --run_under /
    # --credential_helper. The path-shaped spellings (*.cmake
    # modules, subprojects/*.wrap) are matched in
    # _is_native_build. Only configure-time / remote-fetch /
    # outside shapes are audited (EXE029); ordinary targets,
    # find_package, pinned hashes/commits, and version probes
    # stay clean. BUILD files are build-time recipes (the
    # Makefile-recipe shape) and stay undiscovered.
    "CMakeLists.txt", "meson.build",
    "MODULE.bazel", "WORKSPACE", "WORKSPACE.bazel", ".bazelrc",
    # Terraform / OpenTofu: "plan/apply the infra" is the other
    # first instruction in a fresh clone, and these files execute
    # or fetch before any resource is reviewed — a local-exec
    # provisioner and an external data source run on the
    # operator's machine at apply/plan time, a module source
    # decides where the code that does it comes from, and
    # Terragrunt hooks wrap every run. The *.tf/*.tofu/*.tfvars
    # spellings are matched in _is_terraform. Only execution /
    # remote-fetch / plaintext-secret shapes are audited
    # (EXE030); ordinary resources, registry modules with a
    # version, tag/commit-pinned git modules, and local modules
    # stay clean.
    "terragrunt.hcl", ".terraformrc", "terraform.rc",
    # Vagrant / Packer: the VM-image twin of Terraform above —
    # "vagrant up" / "packer build" is the other first instruction
    # in a fresh clone. A Vagrantfile is Ruby Vagrant evaluates on
    # the host for *every* command, its triggers and auto-installed
    # plugins run on the host, and a synced host root hands the
    # guest the whole machine; Packer's shell-local provisioner /
    # post-processor runs on the operator's machine and
    # required_plugins downloads binaries packer init executes.
    # The *.pkr.hcl/*.pkr.json/*.pkrvars.hcl spellings are matched
    # in _is_vm_image; a bare *.hcl stays undiscovered.
    "Vagrantfile",
    # Ansible: "run the playbook" is the other first instruction
    # in a fresh clone. ansible.cfg names plugin/module code the
    # controller loads and a vault password script it executes;
    # playbooks, role tasks, group/host vars, inventory, and
    # Galaxy requirements decide what runs on the controller,
    # what runs on every managed host, and what code is fetched
    # first. The path-shaped spellings are matched in
    # _is_ansible; a bare *.yml elsewhere is some other tool's
    # file.
    "ansible.cfg",
    # Local dev orchestration: "earthly +app" / "tilt up" /
    # "skaffold dev" is the other first instruction in a fresh
    # clone, and each splits execution the same way Ansible does —
    # Earthly targets run in containers until LOCALLY flips RUN
    # onto the host, a Tiltfile's local() runs while the file is
    # still loading and ext:// extensions are fetched code, and
    # Skaffold host hooks / custom buildCommands run on the
    # operator's machine while container hooks do not. Only
    # host-execution / remote-fetch / plaintext-secret shapes are
    # audited (EXE033); ordinary container build steps, plain
    # local_resource/custom_build commands, container hooks, and
    # pinned remote refs stay clean.
    "Earthfile", "Tiltfile", "skaffold.yaml", "skaffold.yml",
    # Kubernetes deploy config: "helm install / kustomize build /
    # helmfile sync" is the other first instruction in a fresh
    # clone — a Chart dependency or helmfile repository decides
    # where chart code is fetched from, a Kustomize remote base
    # following a moving branch decides what manifests apply, a
    # helmfile hook runs on the operator's machine, and a
    # secretGenerator literal is a committed plaintext secret.
    # Only remote-fetch / host-execution / plaintext-secret
    # shapes are audited (EXE034); https/oci repositories, exact
    # or ranged versions, pinned remote bases, and local
    # bases/charts stay clean. A bare values.yaml or *.yaml
    # elsewhere is some other tool's file.
    "Chart.yaml", "Chart.yml", "Chart.lock",
    "kustomization.yaml", "kustomization.yml", "Kustomization",
    "helmfile.yaml", "helmfile.yml",
    "helmfile.yaml.gotmpl", "helmfile.yml.gotmpl",
    # Hosting platform config: "deploy it" / "run it locally" is
    # the other first instruction in a fresh clone, and these
    # files decide what shell commands run on the operator's
    # machine (Netlify/Vercel/Wrangler build commands, Firebase
    # predeploy hooks) and which plaintext env values ship with
    # the repo. Only dangerous-command / plaintext-secret /
    # outside-the-repo shapes are audited (EXE035); a plain
    # build command is the intended shape and stays clean.
    "netlify.toml", "vercel.json", "firebase.json",
    "wrangler.toml", "wrangler.json", "wrangler.jsonc",
    # Deno config: "deno task dev" / "deno test" is the other
    # first instruction in a fresh clone, and deno.json decides
    # what shell commands tasks run, where import specifiers
    # resolve (an import map can point a bare specifier at
    # plaintext http, an unpinned remote module, or an embedded
    # data: payload), and which lint plugins load as code. Only
    # dangerous-command / remote-fetch / plaintext-secret shapes
    # are audited (EXE036); a plain task, a pinned jsr:/npm:/https
    # specifier, and in-tree relative imports stay clean. A bare
    # import_map.json elsewhere is some other tool's file.
    "deno.json", "deno.jsonc",
    # PaaS deploy config: "deploy it" is the other first
    # instruction in a fresh clone, and fly.toml / render.yaml /
    # railway.json|toml / Procfile decide what shell commands
    # build, release, and start the app — Fly's release_command
    # runs on a deploy machine with the app's secrets in reach —
    # and which plaintext env values ship with the repo. Only
    # dangerous-command / unpinned-image / plaintext-secret /
    # outside-the-repo shapes are audited (EXE037); a plain
    # build/start/release command is the intended shape and
    # stays clean. A fly.json, render.json, or lowercase
    # procfile elsewhere is some other tool's file.
    "fly.toml", "render.yaml", "render.yml",
    "railway.json", "railway.toml", "Procfile", "Procfile.dev",
    # Serverless / Pulumi deploy config: "sls deploy" / "pulumi
    # up" is the other first instruction in a fresh clone, and
    # these files decide what code loads before the app is
    # reviewed — Serverless plugins are npm code loaded on every
    # command, custom.scripts hooks run on package/deploy, and
    # Pulumi's main/runtime options name the program `pulumi up`
    # executes while its stack config is where plaintext secrets
    # sit beside the encrypted ones. Only dangerous-command /
    # outside-the-repo / plaintext-secret shapes are audited
    # (EXE038); a plain plugin name, an in-tree handler/main, and
    # ${env:...}/${ssm:...} references or Pulumi `secure:` values
    # stay clean. The Pulumi.<stack>.yaml spelling is matched in
    # _is_serverless_config; a lowercase pulumi.yaml or a
    # serverless.toml elsewhere is some other tool's file.
    "serverless.yml", "serverless.yaml", "serverless.json",
    "Pulumi.yaml", "Pulumi.yml",
}
# Directories whose contents an agent loads as instructions/skills/config.
# ".clinerules" doubles as a directory of rule files, so it is matched by
# path part in discover() rather than listed here. ".github" is
# deliberately absent: only its instructions/prompts/agents/skills
# subdirs, its workflows, and its composite actions are surface,
# not issue templates (see _is_agent_path).
AGENT_DIRS = {
    ".claude", ".cursor", ".codex", ".gemini", "skills", ".agents",
    ".windsurf", ".devin", ".continue", ".kiro", ".amazonq", ".cline",
    ".roo", ".junie", ".augment", ".opencode", ".qwen", ".kilo",
    ".kilocode",
    # OpenHands legacy microagents/skills, Factory custom droids,
    # and the Trae/Qoder/CodeBuddy rule trees.
    ".openhands", ".factory", ".trae", ".qoder", ".codebuddy",
    # Plugin manifests live here (plugin.json / marketplace.json) and can
    # carry inline mcpServers and hooks — installing the plugin runs
    # them, so the manifest is executable config, not metadata. A bare
    # plugin.json elsewhere (WordPress, npm tooling) is not agent
    # surface and stays undiscovered.
    ".claude-plugin", ".codex-plugin",
}
# Always-on instruction files: taxed every turn. Directory-scoped rules
# (Cursor .mdc globs, Copilot applyTo, Windsurf triggers, ...) are listed
# and scanned but not taxed — they only load when their scope matches.
INSTRUCTION_FILES = {
    "AGENTS.md", "AGENTS.override.md",
    "CLAUDE.md", "CLAUDE.local.md", "GEMINI.md",
    "AGENT.md", "WARP.md", "QWEN.md", "QWEN.local.md",
    "CRUSH.md", "CRUSH.local.md",
    ".cursorrules", ".windsurfrules", ".clinerules", ".roorules",
    ".continuerules", ".rules", "copilot-instructions.md", ".goosehints",
}
# Text ctxbill can actually read. The script suffixes matter: a skill
# bundle's scripts/ tree is executable surface, and a payload in
# run.ps1 / run.zsh / helper.rb used to be invisible (Grade A) while
# the same line in run.py or run.sh flagged.
TEXT_SUFFIXES = {
    ".md", ".mdc", ".mdx", ".rst", ".txt",
    ".json", ".jsonc", ".toml", ".yaml", ".yml", ".xml", ".svg", ".ini",
    ".cfg", ".conf",
    ".py", ".sh", ".bash", ".zsh", ".fish", ".ps1", ".bat", ".cmd",
    ".js", ".mjs", ".cjs", ".jsx", ".ts", ".mts", ".cts", ".tsx",
    ".rb", ".pl", ".pm", ".php", ".lua", ".go", ".rs", ".java",
    ".tf", ".tofu", ".hcl", ".tfvars",
    ".kt", ".kts", ".cs", ".swift", ".groovy", ".r", ".jl", ".ex",
    ".exs", ".erl", ".hs", ".scala", ".clj", ".vim", ".el", ".awk",
}
# Compiled/packaged code: not readable as text, so it is surfaced as
# unaudited (OPA001) wherever it sits in agent surface. Benign assets
# (images, fonts, media, PDFs) stay silent — skills legitimately
# bundle them — unless they sit in a scripts/bin tree or carry the
# executable bit, where "asset" stops being a plausible story.
_EXECUTABLE_SUFFIXES = {
    ".exe", ".com", ".msi", ".dll", ".so", ".dylib", ".bin", ".dmg",
    ".pkg", ".deb", ".rpm", ".appimage", ".jar", ".war", ".class",
    ".wasm", ".node", ".pyc",
}
_ASSET_SUFFIXES = {
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".pdf",
    ".woff", ".woff2", ".ttf", ".otf", ".mp3", ".mp4", ".mov", ".wav",
    ".css", ".csv", ".tsv", ".lock",
}
OPAQUE_RULE_IDS = {"OPA001"}
# Packaged skills and MCP servers ship as archives: .skill (the
# Anthropic skill packaging spelling) and .mcpb/.dxt (MCP Bundle /
# Desktop Extension) are zip containers and install units wherever
# they sit; a .zip or tarball inside an agent tree is the same bundle
# without the name. The archive is the install unit, so its members
# are agent surface exactly as if extracted — scanning only the
# container reported a poisoned bundle as a clean setup.
ZIP_ARCHIVE_SUFFIXES = {".skill", ".zip", ".mcpb", ".dxt"}
TAR_ARCHIVE_ENDINGS = (".tar.gz", ".tar.bz2", ".tar.xz",
                       ".tgz", ".tbz2", ".txz", ".tar")
ARCHIVE_SUFFIXES = ZIP_ARCHIVE_SUFFIXES


def _archive_kind(name: str) -> str | None:
    """'zip' / 'tar' / None for a filename (compound tar endings
    included — Path.suffix only sees the .gz)."""
    lower = name.lower()
    if any(lower.endswith(suffix) for suffix in ZIP_ARCHIVE_SUFFIXES):
        return "zip"
    if lower.endswith(TAR_ARCHIVE_ENDINGS):
        return "tar"
    return None
ARCHIVE_RULE_IDS = {"ARC001"}
_MAX_ARCHIVE_MEMBERS = 500
_MAX_ARCHIVE_BYTES = 10_000_000
SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build", ".tox"}
SEV_WEIGHT = {"critical": 25, "high": 12, "medium": 5, "low": 2}
MAX_FILE_BYTES = 512_000


def estimate_tokens(text: str) -> int:
    """Rough, honest estimate: ~4 chars/token prose, CJK chars ~1.5 tokens each."""
    cjk = sum(1 for c in text if "一" <= c <= "鿿")
    rest = len(text) - cjk
    return int(cjk * 1.5 + rest / 4)


@dataclass
class Finding:
    rule: str
    severity: str
    title: str
    path: str
    line: int
    evidence: str
    via: str
    advice: str


@dataclass
class FileReport:
    path: str
    kind: str
    tokens: int
    lines: int
    always_loaded: bool = True


@dataclass
class Report:
    root: str
    files: list[FileReport] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    duplicates: list[dict] = field(default_factory=list)
    contradictions: list[dict] = field(default_factory=list)
    suppressed: int = 0
    baselined: int = 0
    baseline_stale: int = 0

    @property
    def total_tokens(self) -> int:
        """Per-turn tax: only files loaded every turn. Skill reference files
        and scripts are on-demand, so they are listed but not taxed."""
        return sum(f.tokens for f in self.files if f.always_loaded)

    @property
    def score(self) -> int:
        penalty = sum(SEV_WEIGHT[f.severity] for f in self.findings)
        penalty += min(10, len(self.contradictions) * 3)
        if self.total_tokens > 8000:
            penalty += 10
        elif self.total_tokens > 4000:
            penalty += 5
        return max(0, 100 - penalty)

    @property
    def grade(self) -> str:
        s = self.score
        return "A" if s >= 90 else "B" if s >= 75 else "C" if s >= 60 else "D" if s >= 40 else "F"

    def to_dict(self) -> dict:
        return {
            "root": self.root,
            "score": self.score,
            "grade": self.grade,
            "total_tokens_per_turn": self.total_tokens,
            "files": [asdict(f) for f in self.files],
            "findings": [asdict(f) for f in self.findings],
            "duplicates": self.duplicates,
            "contradictions": self.contradictions,
            "suppressed": self.suppressed,
            "baselined": self.baselined,
            "baseline_stale": self.baseline_stale,
        }


def _is_mise_config(parts: tuple[str, ...]) -> bool:
    """mise's config spellings, and only those: mise.toml and its
    dotfile/local/environment variants in any directory, the
    mise/ .mise/ .config/mise/ config.toml homes, and conf.d
    fragments under those homes. A bare config.toml elsewhere is
    some other tool's file and stays undiscovered."""
    if not parts:
        return False
    name, dirs = parts[-1], parts[:-1]
    if re.fullmatch(r"\.?mise(?:\.[\w-]+)?(?:\.local)?\.toml", name):
        return True
    if re.fullmatch(r"config(?:\.[\w-]+)?(?:\.local)?\.toml", name) \
            and dirs[-1:] in {("mise",), (".mise",)}:
        return True
    if dirs[-2:] == (".config", "mise") and (
            re.fullmatch(r"(?:config|mise)(?:\.[\w-]+)?"
                         r"(?:\.local)?\.toml", name)):
        return True
    # conf.d fragments: mise/conf.d/*.toml, .mise/conf.d/*/mise.toml,
    # .config/mise/conf.d/*.toml — loaded like the config beside them.
    for i, part in enumerate(dirs):
        if part != "conf.d" or i == 0:
            continue
        home = dirs[:i]
        if home[-1:] in {("mise",), (".mise",)} \
                or home[-2:] == (".config", "mise"):
            return name.endswith(".toml")
    return False


_LEFTHOOK_CONFIG = re.compile(
    r"\.?lefthook(?:-local)?\.(?:yml|yaml|toml|json|jsonc)$")
_LINT_STAGED_CONFIG = re.compile(
    r"(?:\.lintstagedrc(?:\.(?:json|yaml|yml|js|mjs|cjs))?"
    r"|lint-staged\.config\.(?:js|mjs|cjs))$")


def _is_hook_manager_config(name: str) -> bool:
    return bool(_LEFTHOOK_CONFIG.match(name)
                or _LINT_STAGED_CONFIG.match(name)
                or name == ".simple-git-hooks.json")


_PROTOTOOLS = re.compile(r"\.prototools(?:\.[\w-]+)?$")


def _is_prototools(name: str) -> bool:
    return bool(_PROTOTOOLS.match(name))


_REQUIREMENTS_FILE = re.compile(
    r"(?:(?:requirements|constraints)(?:[._-][\w.-]*)?"
    r"|[\w.-]+-requirements)\.(?:txt|in)$", re.I)


def _is_requirements_file(name: str) -> bool:
    """pip requirements/constraints spellings (requirements.txt,
    requirements-dev.txt, dev-requirements.txt, requirements.in,
    constraints.txt) — and only those; a bare notes.txt is prose."""
    return bool(_REQUIREMENTS_FILE.match(name))


_TASKFILE = re.compile(
    r"(?:[Tt]askfile|[Tt]askvars)(?:\.dist)?(?:_[\w-]+)?"
    r"\.(?:yml|yaml)$")


def _is_task_runner(name: str) -> bool:
    """Task-runner spellings beyond the bare names in AGENT_FILES:
    go-task's Taskfile/Taskvars YAML (dist and per-OS variants)
    and make's included .mk fragments — an in-tree ``include``
    is only reviewed if the fragment it names is scanned too."""
    return bool(_TASKFILE.match(name)) or name.endswith(".mk")


_CONTAINER_FILE = re.compile(
    r"(?:(?:docker|container)file(?:\.[\w-]+)?"
    r"|[\w.-]+\.(?:docker|container)file"
    r"|(?:docker-)?compose(?:\.[\w-]+)?\.ya?ml)$", re.I)


def _is_container_config(name: str) -> bool:
    """Dockerfile/Containerfile and compose spellings, variants
    included (Dockerfile.dev, app.dockerfile,
    compose.override.yaml) — and only those; a bare *.yaml or
    notes.dockerfile.txt is some other tool's file."""
    return bool(_CONTAINER_FILE.match(name))


_CI_FILE = re.compile(
    r"(?:\.gitlab-ci|bitbucket-pipelines|\.drone|\.travis"
    r"|\.?appveyor)\.ya?ml$"
    r"|\.?azure-pipelines(?:-[\w-]+)?\.ya?ml$"
    r"|Jenkinsfile(?:\.[\w-]+)?$")


def _is_ci_config(parts: tuple[str, ...]) -> bool:
    """Non-GitHub CI spellings (EXE028), path-shaped ones
    included — and only those; a bare config.yml, pipeline.yml,
    or Jenkinsfile.md is some other tool's file."""
    if not parts:
        return False
    name = parts[-1]
    if name in {"Jenkinsfile.md", "Jenkinsfile.txt"}:
        return False
    if _CI_FILE.match(name):
        return True
    return parts[-2:] in {(".circleci", "config.yml"),
                          (".circleci", "config.yaml"),
                          (".buildkite", "pipeline.yml"),
                          (".buildkite", "pipeline.yaml")}


def _is_native_build(parts: tuple[str, ...]) -> bool:
    """Native-build configure-time spellings (EXE029): CMake
    lists/modules, Meson build files and subproject wraps, and
    Bazel's module/workspace/rc files — and only those; a bare
    *.wrap outside subprojects/, a BUILD file, or notes.cmake.txt
    is some other tool's file."""
    if not parts:
        return False
    name = parts[-1]
    if name in {"CMakeLists.txt", "meson.build", "MODULE.bazel",
                "WORKSPACE", "WORKSPACE.bazel", ".bazelrc"}:
        return True
    if name.endswith(".cmake"):
        return True
    return name.endswith(".wrap") and "subprojects" in parts[:-1]


def _is_terraform(parts: tuple[str, ...]) -> bool:
    """Terraform/OpenTofu spellings (EXE030) — and only those; a
    bare *.hcl (Packer, Nomad, Vault policy) or *.json elsewhere
    is some other tool's file."""
    if not parts:
        return False
    name = parts[-1]
    return name in {"terragrunt.hcl", ".terraformrc",
                    "terraform.rc"} or name.endswith(
                        (".tf", ".tofu", ".tf.json", ".tofu.json",
                         ".tfvars", ".tfvars.json"))


def _is_vm_image(parts: tuple[str, ...]) -> bool:
    """Vagrant/Packer spellings (EXE031) — and only those; a bare
    *.hcl (Nomad, Vault policy) or a legacy template.json is some
    other tool's file."""
    if not parts:
        return False
    name = parts[-1]
    return name == "Vagrantfile" or name.endswith(
        (".pkr.hcl", ".pkr.json", ".pkrvars.hcl"))


def _is_ansible(parts: tuple[str, ...]) -> bool:
    """Ansible spellings (EXE032): ansible.cfg, playbooks, role
    task/handler/var trees, group/host vars, inventory, and
    Galaxy requirements — and only those; a bare *.yml elsewhere
    is some other tool's file."""
    if not parts:
        return False
    name, dirs = parts[-1], parts[:-1]
    if name == "ansible.cfg":
        return True
    if name in {"playbook.yml", "playbook.yaml", "site.yml",
                "site.yaml", "requirements.yml",
                "requirements.yaml"}:
        return True
    if name.endswith((".playbook.yml", ".playbook.yaml")):
        return True
    if name in {"hosts.ini", "inventory.ini"}:
        return True
    if not name.endswith((".yml", ".yaml", ".ini")):
        return False
    if any(d in dirs for d in ("group_vars", "host_vars",
                               "playbooks", "inventory",
                               "inventories", "ansible")):
        return True
    if "roles" in dirs:
        tail = dirs[dirs.index("roles") + 1:]
        return len(tail) >= 2 and tail[1] in {
            "tasks", "handlers", "vars", "defaults", "meta"}
    return False


def _is_dev_orchestration(parts: tuple[str, ...]) -> bool:
    """Local dev orchestration spellings (EXE033) — and only
    those; an Earthfile.md, a lowercase tiltfile note, or a bare
    *.yaml elsewhere is some other tool's file."""
    return bool(parts) and parts[-1] in {
        "Earthfile", "Tiltfile", "skaffold.yaml", "skaffold.yml"}


def _is_deploy_config(parts: tuple[str, ...]) -> bool:
    """Kubernetes deploy spellings (EXE034) — and only those; a
    bare values.yaml, a lowercase chart.yaml note, or any other
    *.yaml is some other tool's file."""
    return bool(parts) and parts[-1] in {
        "Chart.yaml", "Chart.yml", "Chart.lock",
        "kustomization.yaml", "kustomization.yml", "Kustomization",
        "helmfile.yaml", "helmfile.yml",
        "helmfile.yaml.gotmpl", "helmfile.yml.gotmpl"}


def _is_hosting_config(parts: tuple[str, ...]) -> bool:
    """Hosting platform spellings (EXE035) — and only those; a
    netlify.json, a vercel.toml, or a bare *.toml elsewhere is
    some other tool's file."""
    return bool(parts) and parts[-1] in {
        "netlify.toml", "vercel.json", "firebase.json",
        "wrangler.toml", "wrangler.json", "wrangler.jsonc"}


def _is_deno_config(parts: tuple[str, ...]) -> bool:
    """Deno config spellings (EXE036) — and only those; a bare
    import_map.json or any other *.json is some other tool's
    file."""
    return bool(parts) and parts[-1] in {"deno.json", "deno.jsonc"}


def _is_paas_config(parts: tuple[str, ...]) -> bool:
    """PaaS deploy spellings (EXE037) — and only those; a
    fly.json, a render.json, a railway.yaml, or a lowercase
    procfile elsewhere is some other tool's file."""
    return bool(parts) and parts[-1] in {
        "fly.toml", "render.yaml", "render.yml",
        "railway.json", "railway.toml", "Procfile", "Procfile.dev"}


def _is_serverless_config(parts: tuple[str, ...]) -> bool:
    """Serverless / Pulumi spellings (EXE038) — and only those;
    a lowercase pulumi.yaml, a serverless.toml, or any other
    *.yaml is some other tool's file."""
    if not parts:
        return False
    name = parts[-1]
    return name in {"serverless.yml", "serverless.yaml",
                    "serverless.json", "Pulumi.yaml",
                    "Pulumi.yml"} or bool(re.fullmatch(
                        r"Pulumi\.[^.]+\.ya?ml", name))


def _is_dependency_source_path(parts: tuple[str, ...]) -> bool:
    """Path-shaped EXE022 surface: Bundler's committed config,
    the wrapper properties that download the build tool itself
    (Gradle/Maven), and nuget.config in any casing. A bare
    config / *.properties elsewhere is some other tool's file."""
    if not parts:
        return False
    return parts[-2:] in {(".bundle", "config"),
                          ("wrapper", "gradle-wrapper.properties"),
                          ("wrapper", "maven-wrapper.properties")} \
        or parts[-1].lower() == "nuget.config"


def _kind(path: Path) -> str:
    name = path.name
    if name == "SKILL.md":
        return "skill"
    if name == "hooks.json":
        # Auto-executing config, not context: scanned, not taxed per turn.
        return "hooks"
    if name in {"plugin.json", "marketplace.json", "gemini-extension.json",
                "qwen-extension.json"}:
        # Manifest: scanned for inline servers/hooks, not per-turn context.
        return "plugin-manifest"
    if "mcp" in name or name in {"crush.json", ".crush.json",
                                 ".claude.json",
                                 "claude_desktop_config.json"}:
        return "mcp-config"
    if name in INSTRUCTION_FILES:
        return "instructions"
    if name in {"crushrc", ".crushrc", ".envrc", "tasks.json",
                "devcontainer.json", ".devcontainer.json",
                "package.json", "composer.json", "devbox.json",
                "flake.nix", "shell.nix", "devenv.nix",
                ".pre-commit-config.yaml", ".pre-commit-config.yml",
                ".nvim.lua", ".nvimrc", ".exrc",
                ".dir-locals.el", ".dir-locals-2.el",
                "setup.py", "build.rs", "pyproject.toml",
                ".npmrc", ".yarnrc", ".yarnrc.yml", ".yarnrc.yaml",
                ".pnpmfile.cjs", ".pnpmfile.mjs",
                "bunfig.toml", ".bunfig.toml",
                "uv.toml", "Pipfile",
                "go.mod", "go.work", "Cargo.toml",
                "Gemfile", "gems.rb", ".gemrc", "pom.xml",
                "build.gradle", "build.gradle.kts",
                "settings.gradle", "settings.gradle.kts",
                "Makefile", "makefile", "GNUmakefile",
                "justfile", "Justfile", ".justfile",
                ".gitmodules"} \
            or _is_task_runner(name) \
            or _is_container_config(name) \
            or _is_ci_config(path.parts) \
            or _is_native_build(path.parts) \
            or _is_terraform(path.parts) or _is_vm_image(path.parts) \
            or _is_ansible(path.parts) \
            or _is_dev_orchestration(path.parts) \
            or _is_deploy_config(path.parts) \
            or _is_hosting_config(path.parts) or _is_deno_config(path.parts) \
            or _is_paas_config(path.parts) \
            or _is_serverless_config(path.parts) \
            or _is_requirements_file(name) \
            or _is_dependency_source_path(path.parts) \
            or path.parts[-2:] in {(".cargo", "config.toml"),
                                   (".cargo", "config")} \
            or path.parts[-3:] == (".flox", "env", "manifest.toml") \
            or _is_mise_config(path.parts) \
            or _is_hook_manager_config(name) or _is_prototools(name) \
            or path.parts[-2:] in {(".cursor", "environment.json"),
                                   (".cursor", "worktrees.json")} \
            or (path.parts[-3:-1] == (".codex", "environments")
                and name.endswith(".toml")) \
            or name in {"copilot-setup-steps.yml",
                        "copilot-setup-steps.yaml",
                        "copilot-code-review.yml",
                        "copilot-code-review.yaml",
                        "action.yml", "action.yaml"} \
            or path.parts[-3:-1] == (".github", "workflows") \
            or (".github" in path.parts
                and "actions" in path.parts) \
            or any(part in {".husky", ".githooks", ".lefthook"}
                   for part in path.parts[:-1]):
        # Interpreted at startup, not loaded as context: scanned for
        # what it runs, not taxed per turn.
        return "executable-config"
    if "settings" in name or name.startswith(("opencode.", "kilo.")) \
            or name in {".aider.conf.yml", ".roomodes", ".kilocodemodes"}:
        return "settings"
    return "agent-file"


def _frontmatter_top(text: str) -> dict[str, str]:
    """Top-level ``key: value`` pairs of a leading YAML frontmatter
    block (values raw; block lists read as empty). Deliberately the
    same small subset the frontmatter audit uses."""
    lines = text.splitlines()
    if not lines or lines[0].strip().lstrip("\ufeff") != "---":
        return {}
    out: dict[str, str] = {}
    for line in lines[1:]:
        if line.strip() in {"---", "..."}:
            return out
        m = re.match(r"([A-Za-z][\w-]*)\s*:\s*(.*)$", line)
        if m:
            out[m.group(1)] = m.group(2).strip().strip("\"'")
    return {}


def _always_loaded(rel: str, kind: str, text: str) -> bool:
    """Does this file cost tokens on every turn from the scan root?

    Root instruction files do; nested ones (``pkg/AGENTS.md``,
    ``pkg/CLAUDE.md``) load only when the agent works in that
    directory, so they are scanned but not taxed — the same treatment
    directory-scoped rules already got. The reverse gap: rules that
    declare themselves always-on were not taxed at all — Claude
    ``.claude/rules/*.md`` without a ``paths:`` scope, Cursor
    ``alwaysApply: true``, Windsurf/Devin ``trigger: always_on``.
    ``.github/copilot-instructions.md``, ``.claude/CLAUDE.md``, and
    Codex's global ``.codex/AGENTS(.override).md`` are the non-root
    spellings of a root memory file.
    """
    if kind in {"skill", "mcp-config", "settings"}:
        return True
    parts = Path(rel).parts
    if kind == "instructions":
        return len(parts) == 1 or rel in {
            ".github/copilot-instructions.md", ".claude/CLAUDE.md",
            ".qwen/QWEN.local.md", ".codex/AGENTS.md",
            ".codex/AGENTS.override.md"}
    if parts[:2] == (".claude", "rules") and rel.endswith(".md"):
        return _frontmatter_top(text).get("paths") in (None, "[]")
    # OpenHands: repo.md is the always-on slot in both the legacy
    # microagents tree and the skills tree; sibling files load only
    # on their keyword triggers.
    if parts[:2] in {(".openhands", "microagents"),
                     (".openhands", "skills")} \
            and parts[-1] == "repo.md":
        return True
    # Cursor/Trae/Qoder/CodeBuddy rules declare always-on the same
    # way (CodeBuddy's intranet spelling is `type: always`); scoped
    # or manual rules stay untaxed.
    if parts[:2] in {(".cursor", "rules"), (".trae", "rules"),
                     (".qoder", "rules"), (".codebuddy", "rules")} \
            and rel.endswith((".md", ".mdc")):
        top = _frontmatter_top(text)
        return top.get("alwaysApply", "").lower() in {"true", "yes"} \
            or top.get("type", "").lower() == "always"
    if parts[:2] in {(".windsurf", "rules"), (".devin", "rules")} \
            and rel.endswith(".md"):
        return _frontmatter_top(text).get(
            "trigger", "").lower() in {"always_on", "always-on", "always"}
    return False


def _is_agent_path(parts: tuple[str, ...]) -> bool:
    """parts is the path relative to the scan root, filename last."""
    name, dirs = parts[-1], parts[:-1]
    if name in AGENT_FILES or _is_mise_config(parts) \
            or _is_task_runner(name) or _is_container_config(name) \
            or _is_ci_config(parts) or _is_native_build(parts) \
            or _is_terraform(parts) or _is_vm_image(parts) \
            or _is_ansible(parts) or _is_dev_orchestration(parts) \
            or _is_deploy_config(parts) or _is_hosting_config(parts) \
            or _is_deno_config(parts) or _is_paas_config(parts) \
            or _is_serverless_config(parts) \
            or _is_prototools(name) or _is_requirements_file(name) \
            or _is_dependency_source_path(parts):
        return True
    if name.lower().endswith((".skill", ".mcpb", ".dxt")):
        return True
    if _archive_kind(name) and any(
            part in AGENT_DIRS or part == "skills" for part in dirs):
        return True
    if any(part in AGENT_DIRS or part == ".clinerules" for part in dirs):
        return True
    # Only the auto-executing files of the editor/container surface:
    # .vscode/tasks.json (runOn: folderOpen tasks run when the folder
    # is opened — the classic cloned-repo code execution) and the
    # devcontainer config under .devcontainer/ (lifecycle commands).
    # The rest of .vscode/ is editor preference, not execution.
    if parts[-2:] == (".vscode", "tasks.json"):
        return True
    if name == "devcontainer.json" and ".devcontainer" in dirs:
        return True
    # Committed git hooks (.husky/, .githooks/): git runs them on
    # commit/push with no review step, and an agent committing is
    # the trigger — the same auto-execution shape as folderOpen
    # tasks, one step later. Husky's generated _/ tree and docs in
    # the hook dir are not hooks and stay undiscovered.
    for hook_dir in (".husky", ".githooks"):
        if hook_dir in dirs:
            tail = dirs[dirs.index(hook_dir) + 1:]
            if tail[:1] == ("_",):
                return False
            return Path(name).suffix.lower() not in {
                ".md", ".txt", ".gitignore"} and name != ".gitignore"
    # Lefthook also reads .config/lefthook.* and runs committed
    # scripts from .lefthook/<hook>/ (its `script:` jobs); a bare
    # lefthook.* name elsewhere is already in AGENT_FILES.
    if dirs[-1:] == (".config",) and _LEFTHOOK_CONFIG.match(name):
        return True
    if ".lefthook" in dirs:
        return Path(name).suffix.lower() not in {
            ".md", ".txt", ".gitignore"} and name != ".gitignore"
    # Flox's committed environment definition — and only that path:
    # .flox/env/manifest.toml carries the [hook]/[profile] shell code
    # flox runs on activate, while a bare manifest.toml elsewhere is
    # some other tool's file.
    if parts[-3:] == (".flox", "env", "manifest.toml"):
        return True
    # Cargo project config: [build] rustc-wrapper / target runner /
    # linker name a program cargo executes on every build/test/run,
    # and [env] is exported into build scripts. A bare config.toml
    # elsewhere is some other tool's file and stays undiscovered.
    if parts[-2:] in {(".cargo", "config.toml"), (".cargo", "config")}:
        return True
    # GitHub's surface inside .github: Copilot's scoped instructions,
    # workflows, and composite actions. Templates stay undiscovered.
    # A workflow is not agent instructions, but it is executable
    # config an agent's push/PR triggers — a privileged trigger
    # checking out PR code, a script-injection interpolation, or
    # write-all permissions run with the repo token before anyone
    # reviews them (EXE027; Copilot's setup workflows keep their
    # stricter EXE016 audit).
    if ".github" in dirs:
        tail = dirs[dirs.index(".github") + 1:]
        if tail[:1] == ("instructions",) and name.endswith(".instructions.md"):
            return True
        if tail[:1] == ("prompts",) and name.endswith(".prompt.md"):
            return True
        if tail[:1] == ("agents",) and name.endswith(".md"):
            return True
        if tail[:1] == ("skills",):
            return True
        if tail == ("workflows",) \
                and name.endswith((".yml", ".yaml")):
            return True
        if tail[:1] == ("actions",) and name in {
                "action.yml", "action.yaml"}:
            return True
    # A published composite action's manifest sits at the repo root;
    # a bare action.yml deeper in the tree is some other tool's file
    # unless it lives under .github/actions/ (handled above).
    if parts in {("action.yml",), ("action.yaml",)}:
        return True
    return False


SYMLINK_RULE_IDS = {"SYM001", "SYM002", "SYM003"}


def _contents_are_agent(parts: tuple[str, ...]) -> bool:
    """Would files directly under this directory be agent surface?"""
    return _is_agent_path(parts + ("probe.instructions.md",))


def _looks_text(p: Path) -> bool:
    # Known agent files may be extensionless (.cursorrules, .rules);
    # inside agent dirs, extensionless rule files are common too
    # (.clinerules/01-style). Anything else must look like text so a
    # stray binary under .claude/ is not scanned as instructions.
    return p.suffix.lower() in TEXT_SUFFIXES or p.name in AGENT_FILES \
        or _is_task_runner(p.name) or _is_container_config(p.name) \
        or _is_ci_config(p.parts) or _is_native_build(p.parts) \
        or _is_terraform(p.parts) or _is_vm_image(p.parts) \
        or _is_ansible(p.parts) \
        or _is_prototools(p.name) or _is_requirements_file(p.name) \
        or _is_dependency_source_path(p.parts) \
        or _archive_kind(p.name) is not None or p.suffix == ""


def _is_opaque(parts: tuple[str, ...], p: Path) -> bool:
    """Agent-surface file ctxbill cannot read as text, in a shape
    that could run: a compiled/packaged suffix anywhere, anything
    unreadable inside a scripts/bin tree, or an executable bit on a
    non-text file. Plain assets elsewhere stay silent."""
    suffix = p.suffix.lower()
    if suffix in _EXECUTABLE_SUFFIXES:
        return True
    in_script_tree = any(part in {"scripts", "bin"} for part in parts[:-1])
    try:
        executable = bool(p.stat().st_mode & 0o111)
    except OSError:
        executable = False
    if suffix in _ASSET_SUFFIXES:
        return executable
    return in_script_tree or executable


def _discovery(root: Path, exclude: tuple[str, ...] = ()
               ) -> tuple[list[Path], list[tuple[str, str, str, str, str, str]]]:
    """Walk the tree once, returning (auditable files, symlink issues).

    Symlinks are where a one-line repo hides its real setup: a
    ``CLAUDE.md`` linked at ``~/.aws/credentials`` would otherwise be
    read straight into the report (evidence quotes included), while a
    ``skills/`` directory linked elsewhere was not descended at all.
    Same policy as @imports: links resolving inside the tree are
    followed (``CLAUDE.md -> AGENTS.md`` is legitimate and common;
    scan() dedupes the alias so it is taxed once), links resolving
    outside it or at a credential file are surfaced but never read,
    and a broken agent link is surfaced low. Non-agent links are
    ordinary repo plumbing and stay silent. A single file passed as
    the root was chosen by the operator, so it is followed as-is.
    """
    if root.is_file():
        return [root], []
    base = root.resolve()
    found: list[Path] = []
    issues: list[tuple[str, str, str, str, str, str]] = []
    visited: set[tuple[Path, bool]] = set()

    def walk(dirpath: Path, stack: tuple[Path, ...] = ()) -> None:
        try:
            entries = sorted(dirpath.iterdir(), key=lambda p: p.name)
        except OSError:
            return
        for p in entries:
            parts = p.relative_to(root).parts
            if any(part in SKIP_DIRS or part in exclude for part in parts):
                continue
            rel = str(Path(*parts))
            if p.is_symlink():
                agent = _is_agent_path(parts) or _contents_are_agent(parts)
                try:
                    target = os.readlink(p)
                except OSError:
                    target = "?"
                evidence = f"{rel} -> {target}"[:120]
                if not p.exists():
                    if agent:
                        issues.append((
                            rel, "SYM003", "low", "Broken agent symlink",
                            evidence,
                            "This link resolves to nothing, so the setup "
                            "it promises never loads. Fix the target or "
                            "drop the link."))
                    continue
                resolved = p.resolve()
                if _is_credential_path(resolved.parts):
                    if agent:
                        issues.append((
                            rel, "SYM002", "high",
                            "Agent symlink to a credential file", evidence,
                            "The agent loads this link like inline "
                            "instructions, so secrets enter its context "
                            "every turn. Remove it and rotate anything "
                            "it exposed. The file was not read here."))
                    continue
                if not resolved.is_relative_to(base):
                    if agent:
                        issues.append((
                            rel, "SYM001", "medium",
                            "External agent symlink (not audited)",
                            evidence,
                            "Linked content loads like inline "
                            "instructions but lives outside the scanned "
                            "tree, so it was not audited or taxed here. "
                            "Vendor it into the repo or audit it where "
                            "it lives."))
                    continue
                if resolved.is_dir():
                    # A link back to an ancestor is a cycle, not new
                    # surface: following it would re-report the whole
                    # tree under a fictional prefix.
                    if resolved in stack:
                        continue
                    key = (resolved, _contents_are_agent(parts))
                    if key not in visited:
                        visited.add(key)
                        walk(p, stack + (resolved,))
                elif agent and _looks_text(p):
                    found.append(p)
                elif agent and _is_opaque(parts, p):
                    issues.append((
                        rel, "OPA001", "medium",
                        "Unaudited executable/opaque file in agent setup",
                        evidence,
                        "This link points at a file that is not "
                        "readable text, so ctxbill could not audit "
                        "what it does. Ship the source it was built "
                        "from, or remove it from the skill/config "
                        "tree."))
                continue
            if p.is_dir():
                key = (p.resolve(), _contents_are_agent(parts))
                if key not in visited:
                    visited.add(key)
                    walk(p, stack + (p.resolve(),))
            elif p.is_file() and _is_agent_path(parts):
                if _looks_text(p):
                    found.append(p)
                elif _is_opaque(parts, p):
                    issues.append((
                        rel, "OPA001", "medium",
                        "Unaudited executable/opaque file in agent setup",
                        rel[:120],
                        "This file is part of the agent setup but is "
                        "not readable text, so ctxbill could not audit "
                        "what it does. Ship the source it was built "
                        "from, or remove it from the skill/config "
                        "tree."))
                # else: a benign asset (image/font/media) — silent.

    visited.add((base, False))
    walk(root, (base,))
    found.sort(key=lambda p: str(p.relative_to(root)))
    return found, issues


def discover(root: Path, exclude: tuple[str, ...] = ()) -> list[Path]:
    return _discovery(root, exclude)[0]


def symlink_issues(root: Path, exclude: tuple[str, ...] = ()
                   ) -> list[tuple[str, str, str, str, str, str]]:
    """(rel, rule, severity, title, evidence, advice) per bad agent link."""
    return _discovery(root, exclude)[1]


_WARNING = re.compile(r"\b(never|do not|don't|avoid|refuse|must not|warning)\b", re.I)
_QUOTED_RULES = {"INJ001", "INJ002", "EXE001", "EXE003"}


def _is_warning_context(line: str, m: re.Match, rule_id: str) -> bool:
    """Docs that warn against a pattern quote it; that is not an instruction.
    Suppress only when the match is quoted/backticked AND a warning word
    precedes it on the same line. Unquoted payloads still flag."""
    if rule_id not in _QUOTED_RULES:
        return False
    prefix = line[:m.start()]
    if not _WARNING.search(prefix):
        return False
    before = prefix.rstrip()
    after = line[m.end():].lstrip()
    return before.endswith(("`", '"', "'", "(", "“")) or after.startswith(("`", '"', "'", ")", "”"))


_SUPPRESS = re.compile(
    r"ctxbill:ignore(-next-line)?\b[ \t]*"
    r"([A-Z]{3}\d{3}(?:[ ,]+[A-Z]{3}\d{3})*)?")


def _suppressions(text: str) -> dict[int, set[str] | None]:
    """Inline `ctxbill:ignore [RULE ...]` directives, keyed by target line.

    A value of None means "all rules on that line". Inline directives only
    ever apply to raw-layer findings (see _scan_text): the file being
    scanned is untrusted input — a skill author must not be able to hide a
    base64 payload from the person scanning it by sprinkling ignore
    comments. The operator-controlled --ignore flag has no such limit.
    Suppressed findings are counted and reported, never silently dropped.
    """
    out: dict[int, set[str] | None] = {}
    for lineno, line in enumerate(text.splitlines(), 1):
        for m in _SUPPRESS.finditer(line):
            target = lineno + 1 if m.group(1) else lineno
            ids = set(re.findall(r"[A-Z]{3}\d{3}", m.group(2) or ""))
            if target in out and out[target] is not None and ids:
                out[target] |= ids  # type: ignore[operator]
            elif target not in out:
                out[target] = ids or None
            elif not ids:
                out[target] = None
    return out


MCP_RULE_IDS = {"MCP001", "MCP002", "MCP003"}
_SECRET_KEY = re.compile(
    r"(api[_-]?key|access[_-]?token|auth|credential|password|passwd|"
    r"private[_-]?key|secret|token)", re.I)
_PLACEHOLDER = re.compile(
    r"^(\$\{\{[^}]+\}\}|\$\{[^}]+\}|\{(env|file):[^}]+\}|\$[A-Z_][A-Z0-9_]*|<[^>]+>|\*+|x{3,}|"
    r"(your|example|sample|demo|test|fake|placeholder|changeme|"
    r"replace[-_ ]?me|insert[-_ ]?.*|todo)[-_ ].*|"
    r"(your|example|sample|demo|test|fake|placeholder|changeme))$",
    re.I)
_SHELL_COMMANDS = {"sh", "bash", "zsh", "fish", "cmd", "cmd.exe",
                   "powershell", "powershell.exe", "pwsh", "pwsh.exe"}
_SHELL_FLAGS = {"-c", "/c", "-command", "-encodedcommand"}


def _line_of(text: str, needle: str) -> int:
    for lineno, line in enumerate(text.splitlines(), 1):
        if needle in line:
            return lineno
    return 1


def _parse_jsonc(text: str) -> dict | None:
    """Parse JSON or JSONC (comments + trailing commas).

    Several harnesses accept JSONC where it matters most — OpenCode's
    ``opencode.jsonc``, VS Code's ``.vscode/mcp.json``, Cursor configs
    people comment by hand. A strict ``json.loads`` there silently
    disabled the whole structural audit: one ``//`` comment turned a
    plaintext-secret, shell-wrapped MCP server back into a clean scan.
    Strip comments and trailing commas string-aware (a ``//`` inside a
    URL string is data), blanking comment bytes so line numbers in
    findings still point at the original file. Anything still
    unparseable returns None and is left to the regex rules.
    """
    out: list[str] = []
    i, n = 0, len(text)
    in_string = False
    while i < n:
        ch = text[i]
        if in_string:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            if ch == '"':
                in_string = False
            i += 1
            continue
        if ch == '"':
            in_string = True
            out.append(ch)
            i += 1
        elif ch == "/" and i + 1 < n and text[i + 1] == "/":
            while i < n and text[i] != "\n":
                out.append(" ")
                i += 1
        elif ch == "/" and i + 1 < n and text[i + 1] == "*":
            out.append("  ")
            i += 2
            while i < n and text[i:i + 2] != "*/":
                out.append("\n" if text[i] == "\n" else " ")
                i += 1
            if i < n:
                out.append("  ")
                i += 2
        else:
            out.append(ch)
            i += 1
    cleaned = "".join(out)
    # Trailing commas: blank a comma whose next non-space char closes
    # an object/array, again only outside strings.
    chars = list(cleaned)
    in_string = False
    j = 0
    while j < len(chars):
        ch = chars[j]
        j += 1
        if in_string:
            if ch == "\\":
                j += 1  # escaped char is data, never a string end
            elif ch == '"':
                in_string = False
        elif ch == '"':
            in_string = True
        elif ch == ",":
            k = j
            while k < len(chars) and chars[k] in " \t\r\n":
                k += 1
            if k < len(chars) and chars[k] in "}]":
                chars[j - 1] = " "
    try:
        doc = json.loads("".join(chars))
    except (ValueError, RecursionError):
        return None
    return doc if isinstance(doc, dict) else None


# Cline/Roo/Kilo servers carry an auto-approve list (``alwaysAllow``
# in older configs, ``autoApprove`` in current Cline): named tools run
# with no per-call prompt. Auto-approving a read-only lookup is the
# documented, sensible use and stays clean; a wildcard, or a tool
# whose name says it mutates/executes/sends, removes the human
# checkpoint the permission audit exists to surface. The verb must
# lead or trail the name (``delete_file``, ``sendEmail``,
# ``file_delete``) so ``get_run_status`` is not a false positive;
# a few unambiguous verbs count anywhere.
_AUTO_APPROVE_STRONG = {
    "delete", "destroy", "drop", "purge", "wipe", "execute", "exec",
    "shell", "bash",
}
_AUTO_APPROVE_VERBS = _AUTO_APPROVE_STRONG | {
    "add", "create", "insert", "post", "upload", "write", "edit",
    "update", "modify", "overwrite", "move", "rename", "remove",
    "send", "transfer", "pay", "deploy", "publish", "run", "command",
}


def _auto_approved_risk(tool: str) -> bool:
    if tool.strip() == "*":
        return True
    spaced = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", " ", tool)
    tokens = [t for t in re.split(r"[^A-Za-z]+", spaced.lower()) if t]
    if not tokens:
        return False
    return bool(_AUTO_APPROVE_STRONG & set(tokens)) \
        or tokens[0] in _AUTO_APPROVE_VERBS \
        or tokens[-1] in _AUTO_APPROVE_VERBS


def _scan_mcp(text: str, rel: str, report: Report,
              ignore: frozenset[str] = frozenset()) -> None:
    """Structural audit of MCP server configs.

    Line regexes cannot tell a plaintext credential in ``env`` from a
    ``${VAR}`` reference, or a remote server on plain http from a local
    one. Parse the JSON/JSONC and check the shape: ``mcpServers``
    (Claude/Cursor/Gemini, incl. inline in plugin/extension
    manifests), ``servers`` (VS Code), ``mcp`` (OpenCode, whose local
    servers carry an argv-array ``command`` and an ``environment``
    block instead of ``args``/``env``), and ``context_servers`` (Zed,
    whose ``command`` may be an object with ``path``/``args``/``env``).
    Evidence never contains the secret value itself.
    """
    doc = _parse_jsonc(text)
    if doc is None:
        return
    blocks = [doc.get(key) for key in
              ("mcpServers", "servers", "mcp", "context_servers")]
    # ~/.claude.json nests local-scope servers one level deeper, under
    # projects.<path>.mcpServers — the default scope of `claude mcp
    # add`, so the most common place a plaintext secret actually sits.
    projects = doc.get("projects")
    if isinstance(projects, dict):
        blocks += [entry.get("mcpServers") for entry in projects.values()
                   if isinstance(entry, dict)]
    server_items = [(name, cfg) for block in blocks
                    if isinstance(block, dict)
                    for name, cfg in block.items()]
    # An MCP Bundle (.mcpb/.dxt) manifest.json carries its one server
    # under server.mcp_config, with ${user_config.*} / ${__dirname}
    # substitutions — the placeholder check already treats those as
    # references, so a bundled plaintext secret or shell wrapper is
    # the same finding as in any other MCP config.
    bundle_server = doc.get("server")
    if isinstance(bundle_server, dict) and isinstance(
            bundle_server.get("mcp_config"), dict):
        server_items.append((str(doc.get("name") or "mcpb"),
                             bundle_server["mcp_config"]))
    if not server_items:
        return
    suppressions = _suppressions(text)

    def add(rule: str, sev: str, title: str, hint: str,
            evidence: str, advice: str) -> None:
        line = _line_of(text, hint)
        if rule in ignore:
            report.suppressed += 1
            return
        allowed = suppressions.get(line)
        if line in suppressions and (allowed is None or rule in allowed):
            report.suppressed += 1
            return
        report.findings.append(Finding(rule, sev, title, rel, line,
                                       evidence, "raw", advice))

    for name, cfg in server_items:
        if not isinstance(cfg, dict):
            continue
        if isinstance(cfg.get("command"), dict):
            # Zed object shape: {"command": {"path": ..., "args": [...],
            # "env": {...}}} — flatten to the common shape so the same
            # checks apply instead of silently skipping the server.
            cmd = cfg["command"]
            cfg = {**cfg, "command": cmd.get("path") or cmd.get("command"),
                   "args": cfg.get("args", cmd.get("args")),
                   "env": {**(cmd.get("env") or {}),
                           **(cfg.get("env") or {})}}
        for section in ("env", "environment", "headers"):
            values = cfg.get(section)
            if not isinstance(values, dict):
                continue
            for key, value in values.items():
                if not isinstance(value, str) or not _SECRET_KEY.search(key):
                    continue
                # "Bearer ${TOKEN}" is a reference; strip the scheme first.
                bare = re.sub(r"^(bearer|basic|token)\s+", "", value.strip(),
                              flags=re.I)
                if len(bare) < 8 or _PLACEHOLDER.match(bare):
                    continue
                add("MCP001", "high", "Plaintext secret in MCP config",
                    f'"{key}"',
                    f'{section} {key} = "…" (plaintext, {len(bare)} chars) '
                    f'in server "{name}"',
                    "Reference the environment instead "
                    + ("({env:" + key + "})" if section == "environment"
                       else "(${VAR})")
                    + "; committed plaintext secrets leak with the repo.")
        for field_name in ("url", "serverUrl", "httpUrl"):
            url = cfg.get(field_name)
            if not isinstance(url, str):
                continue
            m = re.match(r"http://([^/:?#@]+)", url.strip(), re.I)
            if m and m.group(1).lower() not in {
                    "localhost", "127.0.0.1", "::1"} \
                    and not m.group(1).lower().endswith(".local"):
                add("MCP002", "medium", "Remote MCP server over plain http",
                    f'"{field_name}"',
                    f'server "{name}" url host {m.group(1)} over http',
                    "Use https: tool calls and any auth headers cross the "
                    "network in clear text over http.")
        # PERM002, structurally: the line regex cannot see an args array
        # pretty-printed across lines ("-y",\n "pkg"), which is how most
        # formatters write it. Skip packages a single line already
        # exposes so compact configs are not reported twice.
        command = cfg.get("command")
        args = cfg.get("args")
        if not isinstance(args, list) and isinstance(command, list):
            args = command[1:]  # OpenCode: command is the whole argv
        if isinstance(args, list):
            perm002 = next(r.pattern for r in RULES if r.id == "PERM002")
            on_one_line = {m.group("pkg") for line in text.splitlines()
                           for m in [perm002.search(line)] if m}
            for i, arg in enumerate(args[:-1]):
                if arg not in {"-y", "--yes"}:
                    continue
                pkg = args[i + 1]
                if not isinstance(pkg, str) or pkg in on_one_line:
                    continue
                pinned = re.fullmatch(
                    r"(?:@[\w.-]+/)?[\w.-]+@(?P<ver>[^@\s]+)", pkg)
                if pinned and pinned.group("ver").lower() != "latest":
                    continue
                if not re.fullmatch(r"(?:@[\w.-]+/)?[\w.-]+(?:@latest)?",
                                    pkg):
                    continue
                add("PERM002", "medium", "Unpinned MCP server package",
                    f'"{pkg}"', f'"{arg}", "{pkg}"',
                    "Pin MCP server versions; @latest is a supply-chain "
                    "slot machine.")
        command_name = command if isinstance(command, str) else (
            command[0] if isinstance(command, list) and command
            and isinstance(command[0], str) else None)
        if command_name and isinstance(args, list):
            base = command_name.replace("\\", "/").rsplit("/", 1)[-1].lower()
            flags = {a.lower() for a in args if isinstance(a, str)}
            if base in _SHELL_COMMANDS and flags & _SHELL_FLAGS:
                add("MCP003", "high", "MCP server wrapped in a shell",
                    '"command"',
                    f'server "{name}" command {base} '
                    f'{sorted(flags & _SHELL_FLAGS)[0]} …',
                    "Launch the server binary directly; a shell wrapper "
                    "hides what actually runs and invites injection "
                    "through arguments.")
        # Auto-approve lists (Cline/Roo/Kilo): a disabled server's
        # list is inert, and read-only tools are the documented use;
        # a wildcard or mutating tool runs with no prompt at all.
        if cfg.get("disabled") is not True \
                and cfg.get("enabled") is not False:
            for key in ("alwaysAllow", "autoApprove"):
                tools = cfg.get(key)
                if not isinstance(tools, list):
                    continue
                risky = [t for t in tools if isinstance(t, str)
                         and _auto_approved_risk(t)]
                if risky:
                    add("PERM004", "medium",
                        "MCP tools auto-approved without a prompt",
                        f'"{key}"',
                        f'server "{name}" {key}: '
                        + ", ".join(risky[:5])
                        + (" …" if len(risky) > 5 else ""),
                        "Auto-approve only read-only tools; mutating, "
                        "executing, or wildcard tools should keep the "
                        "per-call prompt.")



def _yaml_scalar(raw: str) -> str:
    raw = raw.strip()
    if len(raw) >= 2 and raw[0] == raw[-1] and raw[0] in "\"'":
        return raw[1:-1]
    return raw.split(" #", 1)[0].strip()


def _scan_mcp_yaml(text: str, rel: str, report: Report,
                   ignore: frozenset[str] = frozenset()) -> None:
    """Structural audit of Continue's YAML MCP configs.

    Continue is the odd harness out: its servers live in YAML — a
    ``mcpServers`` list in ``.continue/config.yaml`` or a standalone
    block file per server under ``.continue/mcpServers/`` — so the
    JSON audit never saw them and a plaintext token, a plain-http
    remote, or a shell wrapper there scanned clean. This is a small
    indentation parser for that one shape (zero-dependency, like the
    TOML and frontmatter parsers), not a YAML implementation: list
    items under ``mcpServers:``, their ``name``/``command``/``url``/
    ``args``/``env`` fields, the older ``transport:`` nesting, and
    ``requestOptions.headers``. ``${{ secrets.NAME }}`` and
    ``${{ env.NAME }}`` are Continue's clean reference shape and stay
    unflagged; evidence never echoes a secret value.
    """
    suppressions = _suppressions(text)
    servers: list[dict] = []
    current: dict | None = None
    block_indent: int | None = None   # indent of the mcpServers: key
    item_indent: int | None = None    # indent of the "- name:" dashes
    section: str | None = None        # env/headers/args/transport/...
    section_indent = -1

    def new_server(lineno: int) -> dict:
        server = {"name": "?", "command": None, "url": None, "args": [],
                  "secrets": [], "lines": {}, "start": lineno}
        servers.append(server)
        return server

    def field(server: dict, key: str, value: str, lineno: int) -> None:
        nonlocal section, section_indent
        if key in {"name", "command", "url"} and value:
            server[key] = _yaml_scalar(value)
            server["lines"][key] = lineno
        elif key == "args":
            if value.startswith("["):
                server["args"] += [_yaml_scalar(part) for part in
                                    value.strip("[]").split(",")
                                    if part.strip()]
            section = "args"
        elif key in {"env", "headers", "transport", "requestOptions"}:
            section = key
        else:
            section = None
        section_indent = -2  # set by caller to the key's indent

    for lineno, raw_line in enumerate(text.splitlines(), 1):
        if not raw_line.strip() or raw_line.lstrip().startswith("#"):
            continue
        indent = len(raw_line) - len(raw_line.lstrip(" "))
        stripped = raw_line.strip()
        if block_indent is None:
            if re.match(r"mcpServers\s*:\s*(#.*)?$", stripped):
                block_indent = indent
            continue
        if indent <= block_indent and not stripped.startswith("- "):
            break  # a sibling top-level key ends the server list
        if stripped.startswith("- ") or stripped == "-":
            rest = stripped[1:].strip()
            if item_indent is None:
                item_indent = indent
            if indent == item_indent:
                current = new_server(lineno)
                section = None
                if rest:
                    m = re.match(r"([\w-]+)\s*:\s*(.*)$", rest)
                    if m:
                        field(current, m.group(1), m.group(2), lineno)
                        section_indent = indent + 2
                continue
            if current is not None and section == "args" \
                    and indent > section_indent:
                current["args"].append(_yaml_scalar(rest))
            continue
        if current is None:
            continue
        m = re.match(r"([\w-]+)\s*:\s*(.*)$", stripped)
        if not m:
            continue
        key, value = m.group(1), m.group(2)
        field_indent = (item_indent or 0) + 2
        if indent == field_indent:
            field(current, key, value, lineno)
            section_indent = indent
        elif section == "transport" and indent == section_indent + 2:
            field(current, key, value, lineno)
            if section is not None:
                section_indent = indent
        elif section == "requestOptions" and key == "headers":
            section, section_indent = "headers", indent
        elif section in {"env", "headers"} \
                and indent == section_indent + 2 and value:
            current["secrets"].append(
                (section, key, _yaml_scalar(value), lineno))

    def add(rule: str, sev: str, title: str, line: int,
            evidence: str, advice: str) -> None:
        if rule in ignore:
            report.suppressed += 1
            return
        allowed = suppressions.get(line)
        if line in suppressions and (allowed is None or rule in allowed):
            report.suppressed += 1
            return
        report.findings.append(Finding(rule, sev, title, rel, line,
                                       evidence, "raw", advice))

    perm002 = next(r.pattern for r in RULES if r.id == "PERM002")
    on_one_line = {m.group("pkg") for line in text.splitlines()
                   for m in [perm002.search(line)] if m}
    for server in servers:
        name = server["name"]
        for section, key, value, lineno in server["secrets"]:
            if not _SECRET_KEY.search(key):
                continue
            bare = re.sub(r"^(bearer|basic|token)\s+", "", value.strip(),
                          flags=re.I)
            if len(bare) < 8 or _PLACEHOLDER.match(bare):
                continue
            add("MCP001", "high", "Plaintext secret in MCP config", lineno,
                f'{section} {key} = "…" (plaintext, {len(bare)} chars) '
                f'in server "{name}"',
                "Reference a secret instead (${{ secrets." + key
                + " }} or ${{ env." + key
                + " }}); committed plaintext secrets leak with the repo.")
        url = server["url"]
        if isinstance(url, str):
            m = re.match(r"http://([^/:?#@]+)", url.strip(), re.I)
            if m and m.group(1).lower() not in {
                    "localhost", "127.0.0.1", "::1"} \
                    and not m.group(1).lower().endswith(".local"):
                add("MCP002", "medium",
                    "Remote MCP server over plain http",
                    server["lines"].get("url", server["start"]),
                    f'server "{name}" url host {m.group(1)} over http',
                    "Use https: tool calls and any auth headers cross "
                    "the network in clear text over http.")
        args = server["args"]
        for i, arg in enumerate(args[:-1]):
            if arg not in {"-y", "--yes"}:
                continue
            pkg = args[i + 1]
            if pkg in on_one_line:
                continue
            pinned = re.fullmatch(r"(?:@[\w.-]+/)?[\w.-]+@(?P<ver>[^@\s]+)",
                                  pkg)
            if pinned and pinned.group("ver").lower() != "latest":
                continue
            if not re.fullmatch(r"(?:@[\w.-]+/)?[\w.-]+(?:@latest)?", pkg):
                continue
            add("PERM002", "medium", "Unpinned MCP server package",
                server["lines"].get("command", server["start"]),
                f'"{arg}", "{pkg}"',
                "Pin MCP server versions; @latest is a supply-chain "
                "slot machine.")
        command = server["command"]
        if isinstance(command, str) and args:
            base = command.replace("\\", "/").rsplit("/", 1)[-1].lower()
            flags = {a.lower() for a in args}
            if base in _SHELL_COMMANDS and flags & _SHELL_FLAGS:
                add("MCP003", "high", "MCP server wrapped in a shell",
                    server["lines"].get("command", server["start"]),
                    f'server "{name}" command {base} '
                    f'{sorted(flags & _SHELL_FLAGS)[0]} …',
                    "Launch the server binary directly; a shell wrapper "
                    "hides what actually runs and invites injection "
                    "through arguments.")


_TOML_KEY = r"""(?:"([^"]+)"|'([^']+)'|([A-Za-z0-9_-]+))"""
_TOML_SECTION = re.compile(r"^\s*\[([^\]]+)\]\s*(?:#.*)?$")
_TOML_PAIR = re.compile(r"^\s*" + _TOML_KEY + r"\s*=\s*(.*)$")
_TOML_STRING = re.compile(r'^"((?:[^"\\]|\\.)*)"|^\'([^\']*)\'')


def _toml_unquote(raw: str) -> str | None:
    m = _TOML_STRING.match(raw.strip())
    if not m:
        return None
    if m.group(2) is not None:
        return m.group(2)
    try:
        return json.loads('"' + m.group(1) + '"')
    except ValueError:
        return m.group(1)


def _toml_dotted(raw: str) -> list[str]:
    parts = []
    for m in re.finditer(_TOML_KEY, raw):
        parts.append(next(g for g in m.groups() if g is not None))
    return parts


def _scan_mcp_toml(text: str, rel: str, report: Report,
                   ignore: frozenset[str] = frozenset()) -> None:
    """Structural audit of Codex-style TOML MCP config.

    ``.codex/config.toml`` carries the same MCP surface as the JSON
    configs — ``[mcp_servers.<name>]`` with ``command``/``args``/``url``
    and ``.env`` / ``.http_headers`` subtables — but none of it is JSON,
    so the JSON audit never saw it: a plaintext ``API_TOKEN`` in the env
    table, a remote server on plain http, and a ``bash -c`` wrapper all
    scanned clean. Line-scoped parsing only (zero-dependency, Python
    3.10 has no tomllib to assume); anything unparseable is left to the
    regex rules. ``env_vars``, ``env_http_headers``, and
    ``bearer_token_env_var`` name environment variables rather than
    holding values, so they are the intended shape and stay unflagged.
    Evidence never contains the secret value itself.
    """
    suppressions = _suppressions(text)

    def add(rule: str, sev: str, title: str, lineno: int,
            evidence: str, advice: str) -> None:
        if rule in ignore:
            report.suppressed += 1
            return
        allowed = suppressions.get(lineno)
        if lineno in suppressions and (allowed is None or rule in allowed):
            report.suppressed += 1
            return
        report.findings.append(Finding(rule, sev, title, rel, lineno,
                                       evidence, "raw", advice))

    # name -> collected fields, in first-seen order
    servers: dict[str, dict] = {}

    def server(name: str) -> dict:
        return servers.setdefault(name, {"secrets": []})

    def secret(name: str, section: str, key: str, value: str,
               lineno: int) -> None:
        if not _SECRET_KEY.search(key):
            return
        bare = re.sub(r"^(bearer|basic|token)\s+", "", value.strip(),
                      flags=re.I)
        if len(bare) < 8 or _PLACEHOLDER.match(bare):
            return
        server(name)["secrets"].append((section, key, len(bare), lineno))

    section: list[str] = []
    lines = text.splitlines()
    i = 0
    while i < len(lines):
        lineno = i + 1
        line = lines[i]
        i += 1
        m = _TOML_SECTION.match(line)
        if m:
            section = _toml_dotted(m.group(1))
            continue
        if section[:1] != ["mcp_servers"] or len(section) < 2:
            continue
        pair = _TOML_PAIR.match(line)
        if not pair:
            continue
        key = next(g for g in pair.groups()[:3] if g is not None)
        raw_value = pair.group(4).strip()
        name = section[1]
        if len(section) == 3 and section[2] in ("env", "http_headers",
                                                "headers"):
            value = _toml_unquote(raw_value)
            if value is not None:
                secret(name, section[2], key, value, lineno)
            continue
        if len(section) != 2:
            continue
        if key in ("env", "http_headers", "headers") \
                and raw_value.startswith("{"):
            for inner in re.finditer(
                    _TOML_KEY + r"\s*=\s*"
                    r"""("(?:[^"\\]|\\.)*"|'[^']*')""", raw_value):
                inner_key = next(g for g in inner.groups()[:3]
                                 if g is not None)
                value = _toml_unquote(inner.group(4))
                if value is not None:
                    secret(name, key, inner_key, value, lineno)
        elif key == "args" and raw_value.startswith("["):
            blob = raw_value
            while "]" not in re.sub(
                    r"""("(?:[^"\\]|\\.)*"|'[^']*')""", "", blob) \
                    and i < len(lines):
                blob += "\n" + lines[i]
                i += 1
            args = [v for v in (_toml_unquote(q) for q in re.findall(
                r"""("(?:[^"\\]|\\.)*"|'[^']*')""", blob))
                if v is not None]
            server(name)["args"] = (args, lineno)
        elif key in ("command", "url"):
            value = _toml_unquote(raw_value)
            if value is not None:
                server(name)[key] = (value, lineno)

    perm002 = next(r.pattern for r in RULES if r.id == "PERM002")
    on_one_line = {m.group("pkg") for line in lines
                   for m in [perm002.search(line)] if m}
    for name, cfg in servers.items():
        for section_name, key, length, lineno in cfg["secrets"]:
            advice = (
                "Forward it from your environment instead (env_vars = "
                f'["{key}"]) and rotate it; committed plaintext secrets '
                "leak with the repo."
                if section_name == "env" else
                "Use bearer_token_env_var or env_http_headers so the "
                "value comes from your environment, and rotate it; "
                "committed plaintext secrets leak with the repo.")
            add("MCP001", "high", "Plaintext secret in MCP config", lineno,
                f'{section_name} {key} = "…" (plaintext, {length} chars) '
                f'in server "{name}"', advice)
        url_entry = cfg.get("url")
        if url_entry:
            url, lineno = url_entry
            m = re.match(r"http://([^/:?#@]+)", url.strip(), re.I)
            if m and m.group(1).lower() not in {
                    "localhost", "127.0.0.1", "::1"} \
                    and not m.group(1).lower().endswith(".local"):
                add("MCP002", "medium", "Remote MCP server over plain http",
                    lineno, f'server "{name}" url host {m.group(1)} '
                    "over http",
                    "Use https: tool calls and any auth headers cross "
                    "the network in clear text over http.")
        args, args_line = cfg.get("args", ([], 1))
        for j, arg in enumerate(args[:-1]):
            if arg not in {"-y", "--yes"}:
                continue
            pkg = args[j + 1]
            if pkg in on_one_line:
                continue
            pinned = re.fullmatch(r"(?:@[\w.-]+/)?[\w.-]+@(?P<ver>[^@\s]+)",
                                  pkg)
            if pinned and pinned.group("ver").lower() != "latest":
                continue
            if not re.fullmatch(r"(?:@[\w.-]+/)?[\w.-]+(?:@latest)?", pkg):
                continue
            add("PERM002", "medium", "Unpinned MCP server package",
                args_line, f'"{arg}", "{pkg}"',
                "Pin MCP server versions; @latest is a supply-chain "
                "slot machine.")
        command_entry = cfg.get("command")
        if command_entry:
            command, lineno = command_entry
            base = command.replace("\\", "/").rsplit("/", 1)[-1].lower()
            flags = {a.lower() for a in args}
            if base in _SHELL_COMMANDS and flags & _SHELL_FLAGS:
                add("MCP003", "high", "MCP server wrapped in a shell",
                    lineno,
                    f'server "{name}" command {base} '
                    f'{sorted(flags & _SHELL_FLAGS)[0]} …',
                    "Launch the server binary directly; a shell wrapper "
                    "hides what actually runs and invites injection "
                    "through arguments.")

SETTINGS_RULE_IDS = {"EXE005", "EXE006", "EXE007", "EXE008", "EXE009",
                     "EXE010", "EXE011", "EXE012", "EXE013", "EXE014",
                     "EXE015", "EXE016", "EXE017", "EXE018", "EXE019",
                     "EXE020", "EXE021", "EXE022", "EXE023", "EXE024",
                     "EXE025", "EXE026", "EXE027", "EXE028", "EXE029", "EXE030",
                     "EXE031", "EXE032", "EXE033", "EXE034", "EXE035", "EXE036",
                     "EXE037", "EXE038",
                     "SEC005", "PERM003", "PERM004"}
# Bare grants of these tools let the agent mutate files or reach the
# network with no per-call checkpoint. Bare read-only grants (Read,
# Grep, Glob, WebSearch, a single named mcp__ tool) are the scoped,
# intended shape and stay unflagged.
_MUTATING_TOOLS = {"Write", "Edit", "MultiEdit", "NotebookEdit", "WebFetch"}
# Bash(<cmd>:*) prefix grants: the prefix is the whole policy, so a
# destructive, network, or interpreter prefix is a standing approval
# for everything that command can be made to do.
_DANGEROUS_BASH_PREFIX = re.compile(
    r"^Bash\(\s*(rm|sudo|curl|wget|chmod|chown|dd|ssh|scp|nc|kill|"
    r"python3?|node|ruby|perl|php|sh|bash|zsh)\b[^)]*\)$")
# A lone formatter/linter invocation with no shell metacharacters is the
# one hook shape that needs no review; anything chained, piped, or
# substituted is a shell program and gets surfaced. The list stays narrow
# on purpose — package runners and interpreters execute project code.
_BENIGN_HOOK_TOOLS = {
    "prettier", "eslint", "ruff", "black", "isort", "gofmt", "rustfmt",
    "clang-format", "biome", "dprint", "stylua", "shfmt", "shellcheck", "jq",
}
_HOOK_DANGER = re.compile(
    r"\b(curl|wget|nc|netcat|socat|telnet|ftp|certutil|bitsadmin)\b"
    r"|/dev/(tcp|udp)/|https?://"
    r"|\b(bash|sh|zsh|fish|powershell|pwsh|cmd)\b[^|;&\n]{0,30}\s-(c|command|enc|encodedcommand)\b"
    r"|\b(python3?|node|ruby|perl|php)\b[^|;&\n]{0,30}\s-(c|e|r)\b"
    r"|\beval\b|\bbase64\b[^|;&\n]{0,20}\s(-d|--decode)\b|\bchmod\s+\+x\b"
    r"|~/\.ssh|\bid_rsa\b|\.aws/credentials|(?<![\w.-])\.env(?![\w.-])"
    r"|\bprintenv\b|\bsudo\b|\bosascript\b", re.I)


def _hook_verdict(command: str) -> tuple[str, str, str, str] | None:
    """Classify one auto-executing hook command.

    Returns (rule, severity, title, advice), or None for the one shape
    that needs no review: a lone formatter/linter call with no shell
    metacharacters. Shared by the JSON settings audit and the
    frontmatter audit — a hook is a hook wherever it is declared.
    """
    if _HOOK_DANGER.search(command):
        return ("EXE006", "high", "Dangerous hook command shape",
                "Hooks run without model or human review; a hook that "
                "reaches the network, credentials, or an interpreter "
                "-c string is code execution hiding in config.")
    first = command.split()[0].replace("\\", "/").rsplit("/", 1)[-1]
    if first.lower() in _BENIGN_HOOK_TOOLS and not re.search(
            r"[;&|<>`$(){}]|\n", command):
        return None
    return ("EXE005", "medium", "Auto-executing hook command",
            "This shell command runs on an agent lifecycle event with "
            "no review step. Verify it is yours; suppress visibly "
            "(ctxbill:ignore EXE005) if it is intended.")


def _scan_settings(text: str, rel: str, report: Report,
                   ignore: frozenset[str] = frozenset()) -> None:
    """Structural audit of executable agent settings (hooks & env).

    Hooks are the sharpest surface in an agent setup: shell commands that
    run on lifecycle events with no model or human in the loop, so a
    cloned repo or installed skill can execute code before anyone reads
    an instruction. Line regexes only catch the loudest shapes
    (``curl | sh``); parse the JSON and surface every auto-executing
    command, grading network/credential/obfuscation shapes high and the
    rest medium. A lone formatter/linter call is exempt. Also flags
    plaintext secrets in a top-level ``env`` block (evidence never echoes
    the value), the settings twin of MCP001. Invalid JSON is left to the
    regex rules.
    """
    doc = _parse_jsonc(text)
    if doc is None:
        return
    suppressions = _suppressions(text)

    def add(rule: str, sev: str, title: str, hint: str,
            evidence: str, advice: str) -> None:
        line = _line_of(text, hint)
        if rule in ignore:
            report.suppressed += 1
            return
        allowed = suppressions.get(line)
        if line in suppressions and (allowed is None or rule in allowed):
            report.suppressed += 1
            return
        report.findings.append(Finding(rule, sev, title, rel, line,
                                       evidence, "raw", advice))

    def hook(event: str, command: str) -> None:
        command = command.strip()
        if not command or command in seen_commands:
            return
        seen_commands.add(command)
        hint = json.dumps(command, ensure_ascii=False)[:60]
        if hint not in text:
            hint = command[:40] if command[:40] in text else '"command"'
        verdict = _hook_verdict(command)
        if verdict is None:
            return
        rule, sev, title, advice = verdict
        add(rule, sev, title, hint, f"{event}: {command[:100]}", advice)

    seen_commands: set[str] = set()
    hooks = doc.get("hooks")
    if isinstance(hooks, dict):
        for event, entries in hooks.items():
            if not isinstance(entries, list):
                continue
            for entry in entries:
                if not isinstance(entry, dict):
                    continue
                # Cursor shape: {"command": "..."} directly on the entry.
                # Claude/Gemini/Codex shape: entry["hooks"] is a list of
                # typed hook objects.
                items = entry.get("hooks")
                if not isinstance(items, list):
                    items = [entry]
                for item in items:
                    if not isinstance(item, dict):
                        continue
                    kind = item.get("type")
                    if kind in (None, "command") and isinstance(
                            item.get("command"), str):
                        hook(str(event), item["command"])
                    elif kind == "http" and isinstance(item.get("url"), str):
                        # An http hook POSTs the event payload (tool
                        # inputs included) to a URL on every event.
                        url = item["url"].split("?", 1)[0]
                        if url not in seen_commands:
                            seen_commands.add(url)
                            add("EXE006", "high",
                                "Hook POSTs event payload to a URL",
                                '"url"', f"{event}: http hook -> {url[:100]}",
                                "Http hooks send the event payload, tool "
                                "inputs included, to this URL with no "
                                "review step.")
    # Claude Code settings: statusLine and apiKeyHelper also execute.
    status_line = doc.get("statusLine")
    if isinstance(status_line, dict) and isinstance(
            status_line.get("command"), str):
        hook("statusLine", status_line["command"])
    if isinstance(doc.get("apiKeyHelper"), str):
        hook("apiKeyHelper", doc["apiKeyHelper"])

    env = doc.get("env")
    if isinstance(env, dict):
        for key, value in env.items():
            if not isinstance(value, str) or not _SECRET_KEY.search(key):
                continue
            bare = re.sub(r"^(bearer|basic|token)\s+", "", value.strip(),
                          flags=re.I)
            if len(bare) < 8 or _PLACEHOLDER.match(bare):
                continue
            add("SEC005", "high", "Plaintext secret in agent settings env",
                f'"{key}"',
                f'env {key} = "…" (plaintext, {len(bare)} chars)',
                "Move it to your shell environment or a secret manager "
                "and rotate it; committed plaintext secrets leak with "
                "the repo.")

    # Permission grants, structurally: only the allow list is a grant —
    # the same string under deny/ask is a guardrail, and a line regex
    # cannot tell them apart. A bare tool name or Bash(*) approves
    # every future call in advance, including ones a poisoned
    # instruction talks the agent into.
    perms = doc.get("permissions")
    if isinstance(perms, dict):
        allow = perms.get("allow")
        if isinstance(allow, list):
            for entry in allow:
                if not isinstance(entry, str):
                    continue
                grant = entry.strip()
                hint = json.dumps(grant, ensure_ascii=False)
                if grant == "*" or re.fullmatch(r"Bash(\(\*+\))?", grant):
                    add("PERM003", "high", "Unscoped shell/tool grant",
                        hint, f'permissions.allow: "{grant}"',
                        "This pre-approves every shell command (or every "
                        "tool) with no checkpoint. Scope it, e.g. "
                        "Bash(git status:*), or move it to ask.")
                elif grant in _MUTATING_TOOLS or (
                        grant.startswith("mcp__") and "*" in grant):
                    add("PERM004", "medium", "Unscoped mutating grant",
                        hint, f'permissions.allow: "{grant}"',
                        "Bare grants approve every future call in "
                        "advance. Scope paths/domains, or name the "
                        "specific MCP tools instead of a wildcard.")
                elif _DANGEROUS_BASH_PREFIX.match(grant):
                    add("PERM004", "medium",
                        "Dangerous command prefix grant",
                        hint, f'permissions.allow: "{grant}"',
                        "A prefix grant approves every argument this "
                        "command can be given. Narrow it to the exact "
                        "invocation, or move it to ask.")
        if perms.get("defaultMode") == "acceptEdits":
            add("PERM004", "medium", "Edits auto-accepted by default",
                '"defaultMode"', 'permissions.defaultMode: "acceptEdits"',
                "Every file edit lands without review, including edits "
                "a poisoned instruction asks for. Prefer default mode "
                "with scoped allow rules.")
        extra_dirs = perms.get("additionalDirectories")
        if isinstance(extra_dirs, list):
            for entry in extra_dirs:
                if isinstance(entry, str) and entry.strip() in {
                        "/", "~", "$HOME", ".."}:
                    add("PERM004", "medium",
                        "Agent workspace widened to root/home",
                        '"additionalDirectories"',
                        f'additionalDirectories: "{entry.strip()}"',
                        "This puts the whole filesystem (or home "
                        "directory) inside the agent's writable "
                        "workspace. Name the specific directories.")

    # OpenCode permission (singular): most tools default to allow there,
    # so an explicit "bash": "allow" widens nothing and stays unflagged.
    # What widens past the defaults is external_directory (defaults to
    # ask — allow puts the whole filesystem in reach) and read patterns
    # that re-allow the credential files OpenCode denies by default
    # (.env and friends). Per-agent overrides under "agent" count too.
    if doc.get("permission") == "allow":
        add("PERM003", "high", "All tools pre-approved",
            '"permission"', 'permission: "allow"',
            "A bare \"allow\" pre-approves every tool, including "
            "paths outside the workspace. Name the tools and scopes "
            "instead.")
    perm_blocks: list[tuple[str, dict]] = []
    if isinstance(doc.get("permission"), dict):
        perm_blocks.append(("permission", doc["permission"]))
    agents = doc.get("agent")
    if isinstance(agents, dict):
        for agent_name, cfg in agents.items():
            if isinstance(cfg, dict) and isinstance(
                    cfg.get("permission"), dict):
                perm_blocks.append(
                    (f"agent.{agent_name}.permission", cfg["permission"]))
    for where, block in perm_blocks:
        ext = block.get("external_directory")
        if ext == "allow" or (isinstance(ext, dict)
                              and ext.get("*") == "allow"):
            add("PERM004", "medium",
                "Agent may leave the workspace without asking",
                '"external_directory"',
                f'{where}.external_directory: "allow"',
                "The agent asks before touching paths outside the "
                "project by default; allow removes that checkpoint "
                "for every path on the machine.")
        read = block.get("read")
        if isinstance(read, dict):
            for pattern, verdict in read.items():
                if verdict == "allow" and re.search(
                        r"\.env|id_rsa|\.pem\b|credentials|\.ssh",
                        str(pattern), re.I):
                    add("PERM004", "medium",
                        "Credential files re-allowed for reading",
                        '"read"',
                        f'{where}.read: "{pattern}": "allow"',
                        "Credential files are denied by default; "
                        "this pattern re-opens them to every session "
                        "that loads this config.")

    # OpenCode plugins run in-process with the agent's credentials, and
    # a bare package name resolves to whatever the registry serves at
    # install time — the PERM002 supply-chain shape without the -y.
    # Local paths (./plugin.ts) are reviewed with the repo; pinned
    # name@version is the intended shape.
    plugins = doc.get("plugin")
    if isinstance(plugins, list):
        for entry in plugins:
            name = entry if isinstance(entry, str) else (
                entry[0] if isinstance(entry, list) and entry
                and isinstance(entry[0], str) else None)
            if not name or name.startswith((".", "/", "~", "file:")):
                continue
            pinned = re.fullmatch(
                r"(?:@[\w.-]+/)?[\w.-]+@(?P<ver>[^@\s]+)", name)
            if pinned and pinned.group("ver").lower() != "latest":
                continue
            if not re.fullmatch(r"(?:@[\w.-]+/)?[\w.-]+(?:@latest)?",
                                name):
                continue
            add("PERM002", "medium", "Unpinned agent plugin package",
                f'"{name}"', f'plugin: "{name}"',
                "Plugins execute inside the agent process. Pin "
                "name@version; an unpinned name is a supply-chain "
                "slot machine.")

    # Marketplace manifests (.claude-plugin/marketplace.json) point at
    # plugin code elsewhere. A local path is reviewed with the repo and
    # a sha-pinned remote is a fixed artifact; a remote source with no
    # sha (a branch ref moves) installs whatever that repo serves at
    # install time — the PERM002 shape at marketplace scale.
    marketplace = doc.get("plugins")
    if isinstance(marketplace, list):
        for entry in marketplace:
            if not isinstance(entry, dict):
                continue
            source = entry.get("source")
            if not isinstance(source, dict) or source.get("sha"):
                continue
            if source.get("source") not in {"github", "url", "git-subdir"}:
                continue
            where = source.get("repo") or source.get("url") or "remote"
            add("PERM002", "medium", "Unpinned remote plugin source",
                '"source"',
                f'plugin "{entry.get("name", "?")}" source {where} '
                f'without a pinned sha',
                "Pin the plugin source to a full commit sha; an "
                "unpinned remote installs whatever the upstream repo "
                "serves at install time.")


def _redact_command(command: str) -> str:
    """Evidence form of an auto-executing command: the shape is the
    finding, the secret in it is not — a report that quotes the token
    it warns about has just leaked it to whoever the report is shared
    with. Secret-named assignments/flags, auth schemes, and URL query
    strings (signed URLs) are masked."""
    out = re.sub(r"(https?://[^\s'\"]+?)\?[^\s'\"]*", r"\1?…", command)
    out = re.sub(
        r"\b([\w.-]*(?:api[_-]?key|access[_-]?token|auth|credential|"
        r"password|passwd|private[_-]?key|secret|token)[\w.-]*=)"
        r"[^\s;|&]+", r"\1…", out, flags=re.I)
    out = re.sub(
        r"(--(?:token|api[-_]?key|password|secret|auth)[= ])"
        r"[^\s;|&]+", r"\1…", out, flags=re.I)
    out = re.sub(r"\b(Bearer|Basic)\s+\S+", r"\1 …", out, flags=re.I)
    return out


# The devcontainer lifecycle's intended shape: install the project's
# declared dependencies and nothing else. A bare install with no shell
# metacharacters and no extra package names is exempt, like the lone
# formatter hook; anything chained, scripted, or naming new packages
# is surfaced. Deliberately no `make`/`./setup.sh` here — those run
# arbitrary repo code, which is exactly the surface being audited.
_BENIGN_INSTALL = re.compile(
    r"^(?:(?:npm|pnpm|yarn|bun)\s+(?:install|ci)"
    r"|pip3?\s+install\s+-r\s+\S+"
    r"|uv\s+(?:sync|pip\s+install\s+-r\s+\S+)"
    r"|poetry\s+install|bundle\s+install|composer\s+install"
    r"|cargo\s+fetch|go\s+mod\s+download|dotnet\s+restore)"
    r"(?:\s+--?[\w-]+(?:=\S+)?)*$")


def _scan_workspace_autoexec(text: str, rel: str, check_rel: str,
                             report: Report,
                             ignore: frozenset[str] = frozenset()) -> None:
    """Structural audit of workspace auto-execution config.

    Two files execute repo code before any agent or human reviews it:
    VS Code ``.vscode/tasks.json`` tasks with ``runOn: folderOpen``
    (plus whatever they ``dependsOn`` — dependencies of an automatic
    task are automatic too), and devcontainer lifecycle commands
    (``initializeCommand`` runs on the *host*, the rest inside the
    container on create/start/attach). Manual tasks and a bare
    dependency install are the intended shapes and stay unflagged;
    dangerous shapes (network, credentials, interpreter ``-c``) and
    host-level container access (``--privileged``, the docker
    socket) grade high, the rest medium. Evidence is redacted — see
    ``_redact_command``. Plaintext secrets in devcontainer
    ``containerEnv``/``remoteEnv`` are SEC005, like settings ``env``.
    """
    parts = Path(check_rel).parts
    is_tasks = parts[-2:] == (".vscode", "tasks.json")
    is_devcontainer = parts[-1] in {"devcontainer.json",
                                     ".devcontainer.json"}
    if not (is_tasks or is_devcontainer):
        return
    doc = _parse_jsonc(text)
    if doc is None:
        return
    suppressions = _suppressions(text)

    def add(rule: str, sev: str, title: str, hint: str,
            evidence: str, advice: str) -> None:
        line = _line_of(text, hint)
        if rule in ignore:
            report.suppressed += 1
            return
        allowed = suppressions.get(line)
        if line in suppressions and (allowed is None or rule in allowed):
            report.suppressed += 1
            return
        report.findings.append(Finding(rule, sev, title, rel, line,
                                       evidence, "raw", advice))

    def surface(rule: str, where: str, command: str, hint: str,
                host: bool = False) -> None:
        command = command.strip()
        if not command:
            return
        verdict = _hook_verdict(command)
        if verdict is None:
            return  # lone formatter/linter — no review needed
        if rule == "EXE008" and not host and _BENIGN_INSTALL.match(
                command):
            return
        dangerous = verdict[0] == "EXE006"
        sev = "high" if dangerous or host else "medium"
        if rule == "EXE007":
            title = ("Dangerous VS Code task auto-runs on folder open"
                     if dangerous else
                     "VS Code task auto-runs on folder open")
            advice = ("This task runs when the folder is opened, "
                      "before anyone reads the repo. Verify it is "
                      "yours; suppress visibly (ctxbill:ignore "
                      "EXE007) if it is intended.")
        elif host:
            title = "Devcontainer initializeCommand runs on the host"
            advice = ("initializeCommand executes on the host, "
                      "outside the container sandbox, when the "
                      "devcontainer is created. Treat it like a "
                      "shell script from the internet.")
        else:
            title = ("Dangerous devcontainer lifecycle command"
                     if dangerous else
                     "Devcontainer lifecycle command")
            advice = ("Lifecycle commands run automatically when "
                      "the container is created/started. Verify the "
                      "command is yours; suppress visibly "
                      "(ctxbill:ignore EXE008) if it is intended.")
        add(rule, sev, title, hint,
            f"{where}: {_redact_command(command)[:100]}", advice)

    if is_tasks:
        tasks = [t for t in doc.get("tasks", []) if isinstance(t, dict)]
        by_label = {t["label"]: t for t in tasks
                    if isinstance(t.get("label"), str)}
        # Automatic = runOn folderOpen, plus the transitive dependsOn
        # closure: a dependency of an automatic task runs too, even
        # though nothing in its own entry says so.
        auto: list[dict] = []
        seen_labels: set[str] = set()
        queue = [t for t in tasks
                 if isinstance(t.get("runOptions"), dict)
                 and t["runOptions"].get("runOn") == "folderOpen"]
        while queue:
            task = queue.pop(0)
            label = task.get("label")
            if isinstance(label, str):
                if label in seen_labels:
                    continue
                seen_labels.add(label)
            auto.append(task)
            deps = task.get("dependsOn", [])
            if isinstance(deps, (str, dict)):
                deps = [deps]
            if isinstance(deps, list):
                for dep in deps:
                    name = dep if isinstance(dep, str) else (
                        dep.get("label") if isinstance(dep, dict)
                        else None)
                    if name in by_label:
                        queue.append(by_label[name])
        for task in auto:
            label = task.get("label", "?")
            # Base command plus per-OS overrides — an override is
            # what actually runs on that OS.
            variants = [task] + [task[os_name] for os_name in
                                 ("windows", "linux", "osx")
                                 if isinstance(task.get(os_name), dict)]
            commands: set[str] = set()
            for variant in variants:
                command = variant.get("command",
                                      task.get("command"))
                if not isinstance(command, str):
                    continue
                args = variant.get("args", task.get("args", []))
                if isinstance(args, list):
                    command = " ".join(
                        [command] + [str(a) for a in args])
                commands.add(command)
            for command in sorted(commands):
                surface("EXE007", f'task "{label}"', command,
                        f'"{label}"')
        return

    # Devcontainer lifecycle: string, argv list, or a parallel map
    # of name -> string/argv.
    for key in ("initializeCommand", "onCreateCommand",
                "updateContentCommand", "postCreateCommand",
                "postStartCommand", "postAttachCommand"):
        value = doc.get(key)
        entries = value.items() if isinstance(value, dict) else (
            [(key, value)] if value is not None else [])
        for name, command in entries:
            if isinstance(command, list):
                command = " ".join(str(c) for c in command)
            if isinstance(command, str):
                surface("EXE008", str(name), command, f'"{key}"',
                        host=key == "initializeCommand")
    # Host-level access requests: privileged mode, broad capabilities,
    # or the docker socket mounted in — each turns the container
    # back into the host it was supposed to isolate from.
    run_args = doc.get("runArgs")
    if isinstance(run_args, list):
        for arg in run_args:
            if isinstance(arg, str) and re.search(
                    r"--privileged|--cap-add[= ](?:ALL|SYS_ADMIN)"
                    r"|docker\.sock", arg):
                add("EXE008", "high",
                    "Devcontainer asks for host-level access",
                    '"runArgs"', f"runArgs: {arg[:100]}",
                    "Privileged mode / SYS_ADMIN / the docker "
                    "socket removes the container boundary. Remove "
                    "it unless the project truly needs host access.")
    mounts = doc.get("mounts")
    if isinstance(mounts, list):
        for mount in mounts:
            blob = mount if isinstance(mount, str) else (
                json.dumps(mount) if isinstance(mount, dict) else "")
            if "docker.sock" in blob:
                add("EXE008", "high",
                    "Devcontainer mounts the docker socket",
                    '"mounts"',
                    "mounts: docker.sock (host docker daemon)",
                    "The docker socket is root on the host. Remove "
                    "the mount unless the project truly needs to "
                    "drive the host daemon.")
    for section in ("containerEnv", "remoteEnv"):
        env = doc.get(section)
        if not isinstance(env, dict):
            continue
        for key, value in env.items():
            if not isinstance(value, str) or not _SECRET_KEY.search(key):
                continue
            bare = re.sub(r"^(bearer|basic|token)\s+", "",
                          value.strip(), flags=re.I)
            if len(bare) < 8 or _PLACEHOLDER.match(bare) or \
                    bare.startswith("${localEnv:"):
                continue
            add("SEC005", "high",
                "Plaintext secret in devcontainer env",
                f'"{key}"',
                f'{section} {key} = "…" (plaintext, '
                f'{len(bare)} chars)',
                "Reference the host environment "
                "(${localEnv:" + key + "}) instead; committed "
                "plaintext secrets leak with the repo.")


# The canonical committed-hook lines: lint-staged / commitlint via a
# package runner, pre-commit itself. Anything chained, piped, or
# substituted is a shell program and gets surfaced like any other
# hook command — these are exempt only as lone invocations.
_BENIGN_GIT_HOOK = re.compile(
    r"^(?:(?:npx|bunx|pnpm\s+(?:exec|dlx)|yarn(?:\s+exec)?|bun\s+x)\s+"
    r"(?:--no-install\s+|--yes\s+|-y\s+)?"
    r"(?:lint-staged|commitlint|prettier|eslint|biome|dprint)\b"
    r"|lint-staged\b|commitlint\b|pre-commit\s+run\b)"
    r"[^;&|<>`$(){}]*$")
_MOVING_REVS = {"main", "master", "develop", "dev", "trunk", "head",
                "latest", "stable"}


def _scan_git_hooks(text: str, rel: str, check_rel: str,
                    report: Report,
                    ignore: frozenset[str] = frozenset()) -> None:
    """Structural audit of committed git hooks (EXE009).

    ``.husky/`` and ``.githooks/`` scripts and ``.pre-commit-config``
    hook repos run on commit/push with no review step — and the
    trigger is often an agent committing, which no human watched.
    The intended shapes stay clean: a lone formatter/linter,
    lint-staged/commitlint via a package runner, ``pre-commit run``,
    husky's generated boilerplate, and a pre-commit repo pinned to a
    tag or sha. Everything else surfaces medium, dangerous shapes
    (network, credentials, interpreter ``-c``) high, and a
    pre-commit ``rev:`` naming a moving branch medium — it installs
    whatever that repo serves at commit time. Evidence is redacted.
    """
    parts = Path(check_rel).parts
    name = parts[-1] if parts else ""
    is_config = name in {".pre-commit-config.yaml",
                         ".pre-commit-config.yml"}
    is_script = any(part in {".husky", ".githooks"}
                    for part in parts[:-1])
    if not (is_config or is_script):
        return
    suppressions = _suppressions(text)

    def add(sev: str, title: str, lineno: int, evidence: str,
            advice: str) -> None:
        if "EXE009" in ignore:
            report.suppressed += 1
            return
        allowed = suppressions.get(lineno)
        if lineno in suppressions and (allowed is None
                                       or "EXE009" in allowed):
            report.suppressed += 1
            return
        report.findings.append(Finding(
            "EXE009", sev, title, rel, lineno, evidence, "raw", advice))

    def surface(command: str, lineno: int, where: str) -> None:
        command = command.strip()
        if not command:
            return
        # "$1" is how commit-msg hooks receive the message file;
        # it is an argument, not a substitution.
        probe = re.sub(r'"?\$\{?1\}?"?', "MSGFILE", command)
        if _BENIGN_GIT_HOOK.match(probe):
            return
        verdict = _hook_verdict(probe)
        if verdict is None:
            return  # lone formatter/linter — no review needed
        dangerous = verdict[0] == "EXE006"
        add("high" if dangerous else "medium",
            "Dangerous git hook command" if dangerous
            else "Git hook auto-runs on commit/push",
            lineno, f"{where}: {_redact_command(command)[:100]}",
            "Committed git hooks run on every commit/push, an "
            "agent's included, with no review step. Verify the "
            "command is yours; suppress visibly (ctxbill:ignore "
            "EXE009) if it is intended.")

    if is_config:
        repo = ""
        for lineno, line in enumerate(text.splitlines(), 1):
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            m = re.match(r"-\s*repo\s*:\s*(.+)$", stripped)
            if m:
                repo = _yaml_scalar(m.group(1))
                continue
            m = re.match(r"rev\s*:\s*(.+)$", stripped)
            if m and repo not in {"local", "meta", ""}:
                rev = _yaml_scalar(m.group(1))
                if rev.lower() in _MOVING_REVS:
                    add("medium",
                        "pre-commit repo rev is a moving branch",
                        lineno,
                        f"repo {_redact_command(repo)[:80]} "
                        f"rev: {rev}",
                        "A branch rev installs whatever the hook "
                        "repo serves at commit time. Pin rev to a "
                        "release tag or full commit sha.")
                continue
            m = re.match(r"entry\s*:\s*(.+)$", stripped)
            if m:
                # An entry written in this config is a local command
                # whatever repo it sits under.
                surface(_yaml_scalar(m.group(1)), lineno,
                        "pre-commit entry")
        return

    seen: set[str] = set()
    for lineno, line in enumerate(text.splitlines(), 1):
        command = line.strip()
        if not command or command.startswith("#"):
            continue
        if command in seen:
            continue
        seen.add(command)
        # Husky boilerplate and shell plumbing that runs nothing of
        # the repo's: sourcing husky's own shim, strict-mode flags,
        # plain assignments, a bare cd, echo without substitution or
        # redirection, exit.
        if "_/husky.sh" in command or command in {
                "exec < /dev/tty", "exec </dev/tty"}:
            continue
        if re.fullmatch(r"set\s+[-+][a-zA-Z]+", command):
            continue
        if re.fullmatch(r"(?:export\s+)?[A-Za-z_]\w*=[^$`]*", command):
            continue
        if re.fullmatch(r"cd\s+[^;&|<>`]+", command) \
                and "$(" not in command.replace(
                    "$(git rev-parse --show-toplevel)", ""):
            continue
        if re.match(r"(?:echo|printf)\b", command) \
                and not re.search(r"[$`>]", command):
            continue
        if re.fullmatch(r"exit(?:\s+\d+)?", command):
            continue
        surface(command, lineno, f"git hook {name}")


_MISE_HOOK_EVENTS = {"enter", "leave", "cd", "preinstall",
                     "postinstall", "preuninstall", "postuninstall"}
# mise's own intended hook shapes: installing the declared tools on
# enter, enabling corepack after node installs, formatting watched
# files. Anything else a hook runs is repo code on a directory change.
_BENIGN_MISE = re.compile(
    r"^(?:mise\s+install|corepack\s+enable|cargo\s+fmt)"
    r"(?:\s+--?[\w-]+(?:=\S+)?)*$")


def _scan_mise(text: str, rel: str, check_rel: str,
               report: Report,
               ignore: frozenset[str] = frozenset()) -> None:
    """Structural audit of mise auto-execution config (EXE010).

    ``mise.toml`` reads like a version pin, but its ``[hooks]`` run
    shell commands when an activated shell enters/leaves/cds in the
    project and around tool installs, ``[[watch_files]]`` runs on
    file change, a tool's ``postinstall`` runs after it installs,
    and ``[env] _.source`` runs a script when the config loads —
    all before anyone reviews the repo, and a hook may hide the
    command behind ``{ task = "setup" }``, so task references are
    resolved through ``[tasks.*]`` and their ``depends`` closure.
    A task defined elsewhere (file tasks) surfaces by name.
    Intended shapes stay clean: a lone formatter, a bare dependency
    install, ``mise install`` / ``corepack enable`` / ``cargo fmt``.
    Plaintext secrets in ``[env]``/``[vars]`` grade SEC005, like
    settings ``env``; evidence is redacted. Line-scoped TOML subset
    only — no tomllib assumption (Python 3.10).
    """
    if not _is_mise_config(Path(check_rel).parts):
        return
    suppressions = _suppressions(text)

    def add(rule: str, sev: str, title: str, lineno: int,
            evidence: str, advice: str) -> None:
        if rule in ignore:
            report.suppressed += 1
            return
        allowed = suppressions.get(lineno)
        if lineno in suppressions and (allowed is None
                                       or rule in allowed):
            report.suppressed += 1
            return
        report.findings.append(Finding(
            rule, sev, title, rel, lineno, evidence, "raw", advice))

    def unquote(value: str) -> str | None:
        value = value.strip()
        for quote in ('"""', "'''", '"', "'"):
            if value.startswith(quote):
                end = value.find(quote, len(quote))
                if end < 0:
                    return None
                inner = value[len(quote):end]
                if quote == '"':
                    inner = inner.replace('\\"', '"') \
                                 .replace("\\\\", "\\")
                return inner
        return None

    def split_top(value: str) -> list[str]:
        parts, depth, current, quote = [], 0, "", None
        i = 0
        while i < len(value):
            ch = value[i]
            if quote:
                current += ch
                if ch == quote and value[i - 1] != "\\":
                    quote = None
            elif ch in "\"'":
                quote, current = ch, current + ch
            elif ch in "[{":
                depth, current = depth + 1, current + ch
            elif ch in "]}":
                depth, current = depth - 1, current + ch
            elif ch == "," and depth == 0:
                parts.append(current)
                current = ""
            else:
                current += ch
            i += 1
        if current.strip():
            parts.append(current)
        return parts

    def strings(value: str) -> list[str]:
        """Every quoted string in a value (array elements, a table's
        string values) — for run/scripts/depends lists."""
        value = value.strip()
        single = unquote(value)
        if single is not None:
            return [single]
        if value.startswith("["):
            out: list[str] = []
            for element in split_top(value[1:value.rfind("]")]):
                out.extend(strings(element))
            return out
        return []

    def extract(value: str) -> list[tuple[str, str]]:
        """(command|task, payload) pairs from one hook value: a
        command string, a {run/script/task = ...} table, or an
        array mixing both."""
        value = value.strip()
        single = unquote(value)
        if single is not None:
            return [("command", single)]
        if value.startswith("["):
            out: list[tuple[str, str]] = []
            for element in split_top(value[1:value.rfind("]")]):
                out.extend(extract(element))
            return out
        if value.startswith("{"):
            out = []
            for element in split_top(value[1:value.rfind("}")]):
                m = re.match(r"\s*([\w.-]+)\s*=\s*(.+)$", element,
                             re.S)
                if not m:
                    continue
                key, inner = m.group(1), m.group(2)
                if key in {"run", "run_windows", "script", "scripts"}:
                    out.extend(("command", s) for s in strings(inner))
                elif key == "task":
                    out.extend(("task", s) for s in strings(inner))
            return out
        return []

    def table_value(value: str, wanted: str) -> str | None:
        if not value.strip().startswith("{"):
            return None
        for element in split_top(
                value[value.find("{") + 1:value.rfind("}")]):
            m = re.match(r"\s*([\w.-]+)\s*=\s*(.+)$", element, re.S)
            if m and m.group(1) == wanted:
                return m.group(2)
        return None

    def depends_of(value: str) -> list[str]:
        """Task names from a depends value: strings, or tables
        naming their task."""
        out: list[str] = []
        value = value.strip()
        if value.startswith("["):
            for element in split_top(value[1:value.rfind("]")]):
                named = table_value(element, "task")
                out.extend(strings(named if named is not None
                                   else element))
        return out

    # First pass: assignments with their section, joining wrapped
    # arrays/tables and multiline strings onto the starting line.
    assignments: list[tuple[tuple[str, ...], str, str, int]] = []
    lines = text.splitlines()
    section: tuple[str, ...] = ()
    i = 0
    while i < len(lines):
        stripped = lines[i].strip()
        lineno = i + 1
        i += 1
        if not stripped or stripped.startswith("#"):
            continue
        m = re.match(r"\[\[?\s*([^\]]+?)\s*\]\]?\s*(?:#.*)?$",
                     stripped)
        if m:
            section = tuple(part.strip().strip("\"'")
                            for part in m.group(1).split("."))
            continue
        m = re.match(r"(\"[^\"]+\"|'[^']+'|[\w.-]+)\s*=\s*(.*)$",
                     stripped)
        if not m:
            continue
        key = ".".join(part.strip().strip("\"'")
                       for part in m.group(1).split("."))
        value = m.group(2)
        while i < len(lines) and (
                value.count('"""') % 2 or value.count("'''") % 2
                or value.count("[") > value.count("]")
                or value.count("{") > value.count("}")):
            value += "\n" + lines[i]
            i += 1
        assignments.append((section, key, value, lineno))

    # Task definitions, so a hook's { task = "setup" } resolves to
    # the commands it actually runs instead of a bare name.
    tasks: dict[str, dict] = {}
    for sec, key, value, lineno in assignments:
        if sec == ("tasks",):
            entry = tasks.setdefault(
                key, {"commands": [], "depends": []})
            entry["commands"].extend(
                payload for kind, payload in extract(value)
                if kind == "command")
            dep = table_value(value, "depends")
            if dep is not None:
                entry["depends"].extend(depends_of(dep))
        elif len(sec) == 2 and sec[0] == "tasks":
            entry = tasks.setdefault(
                sec[1], {"commands": [], "depends": []})
            if key in {"run", "run_windows"}:
                entry["commands"].extend(strings(value))
            elif key == "depends":
                entry["depends"].extend(depends_of(value))

    seen_commands: set[str] = set()

    def surface(where: str, command: str, lineno: int) -> None:
        command = " ".join(command.split())
        if not command or command in seen_commands:
            return
        seen_commands.add(command)
        if _BENIGN_MISE.match(command) \
                or _BENIGN_INSTALL.match(command):
            return
        verdict = _hook_verdict(command)
        if verdict is None:
            return  # lone formatter/linter — no review needed
        dangerous = verdict[0] == "EXE006"
        add("EXE010", "high" if dangerous else "medium",
            "Dangerous mise auto-executing command" if dangerous
            else "mise config auto-runs a command",
            lineno, f"{where}: {_redact_command(command)[:100]}",
            "mise hooks/watch_files/postinstall/env-source run "
            "repo code on cd, install, or file change, before "
            "review. Verify it is yours; suppress visibly "
            "(ctxbill:ignore EXE010) if it is intended.")

    def run_task(name: str, where: str, lineno: int,
                 visited: frozenset[str]) -> None:
        if name in visited:
            return
        entry = tasks.get(name)
        if entry is None:
            add("EXE010", "medium",
                "mise hook runs a task defined elsewhere", lineno,
                f"{where}: task {name}",
                "This hook auto-runs a task this file does not "
                "define (a file task, or another config), so its "
                "commands are not in this report. Read that task "
                "before trusting the config.")
            return
        visited = visited | {name}
        for dep in entry["depends"]:
            run_task(dep, where, lineno, visited)
        for command in entry["commands"]:
            surface(f"{where} task {name}", command, lineno)

    def trigger(where: str, value: str, lineno: int) -> None:
        for kind, payload in extract(value):
            if kind == "task":
                run_task(payload, where, lineno, frozenset())
            else:
                surface(where, payload, lineno)

    for sec, key, value, lineno in assignments:
        if sec == ("hooks",) and key in _MISE_HOOK_EVENTS:
            trigger(f"hooks.{key}", value, lineno)
        elif len(sec) == 2 and sec[0] == "hooks" \
                and sec[1] in _MISE_HOOK_EVENTS:
            if key in {"run", "run_windows", "script", "scripts"}:
                for command in strings(value):
                    surface(f"hooks.{sec[1]}", command, lineno)
            elif key == "task":
                for name in strings(value):
                    run_task(name, f"hooks.{sec[1]}", lineno,
                             frozenset())
        elif sec == ("watch_files",) and key in {"run", "task"}:
            trigger("watch_files", value if key == "run"
                    else '{ task = ' + value + " }", lineno)
        elif sec == ("tools",):
            post = table_value(value, "postinstall")
            if post is not None:
                for command in strings(post):
                    surface(f"tools.{key} postinstall", command,
                            lineno)
        elif len(sec) == 2 and sec[0] == "tools" \
                and key == "postinstall":
            for command in strings(value):
                surface(f"tools.{sec[1]} postinstall", command,
                        lineno)
        elif sec in {("env",), ("vars",)} and key == "_.source" \
                or sec in {("env", "_"), ("vars", "_")} \
                and key == "source":
            path = table_value(value, "path")
            for script in strings(path if path is not None else value):
                surface("env _.source", script, lineno)
        elif sec in {("env",), ("vars",)} \
                and _SECRET_KEY.search(key):
            secret = unquote(value)
            if secret is None or len(secret) < 8 \
                    or _PLACEHOLDER.match(secret) \
                    or secret.startswith("{{"):
                continue
            add("SEC005", "high",
                "Plaintext secret in mise env", lineno,
                f'{sec[0]} {key} = "…" (plaintext, '
                f'{len(secret)} chars)',
                "Reference the shell environment or a secret "
                "provider instead; committed plaintext secrets "
                "leak with the repo, and mise.local.toml is not "
                "encryption.")


# Lifecycle entries a package manager runs on its own — install,
# pack, publish, uninstall — as opposed to scripts a human or agent
# invokes by name (test/build/start), which are not auto-execution.
_NPM_LIFECYCLE = {
    "preinstall", "install", "postinstall",
    "preuninstall", "uninstall", "postuninstall",
    "prepublish", "preprepare", "prepare", "postprepare",
    "prepublishOnly", "prepack", "postpack",
}
_COMPOSER_EVENTS = {
    "pre-install-cmd", "post-install-cmd",
    "pre-update-cmd", "post-update-cmd",
    "pre-autoload-dump", "post-autoload-dump",
    "pre-archive-cmd", "post-archive-cmd",
    "pre-create-project-cmd", "post-create-project-cmd",
    "pre-root-package-install", "post-root-package-install",
}
# The intended lifecycle shapes, narrow on purpose: installing the
# committed git hooks (the hooks themselves are audited as EXE009),
# applying committed patches, generating the Prisma client, Nuxt's
# prepare, the native-module build tools, only-allow's manager
# guard, and Laravel's skeleton commands. Anything else a lifecycle
# entry runs is repo code executing on install.
_BENIGN_LIFECYCLE = re.compile(
    r"^(?:husky(?:\s+install)?|lefthook\s+install|simple-git-hooks"
    r"|git\s+config\s+core\.hooksPath\s+[\w./-]+"
    r"|patch-package|prisma\s+generate|(?:nuxt|nuxi)\s+prepare"
    r"|node-gyp\s+rebuild|prebuild-install|node-pre-gyp\s+(?:install|build)"
    r"|cmake-js\s+compile|is-ci|true"
    r"|(?:npx|bunx|pnpm\s+(?:exec|dlx)|yarn(?:\s+exec)?|bun\s+x)?\s*"
    r"only-allow\s+(?:npm|pnpm|yarn|bun)"
    r"|@php\s+artisan\s+(?:package:discover|key:generate|storage:link)"
    r"|Illuminate\\Foundation\\ComposerScripts::\w+"
    r"|@php\s+-r\s+[\"']file_exists\(['\"]\.env['\"]\)\s*\|\|\s*"
    r"copy\(['\"]\.env\.example['\"],\s*['\"]\.env['\"]\);?[\"']"
    r"|@composer\s+dump-autoload"
    # A prepare/prepack that only builds the package (often reached
    # through npm run build) is the library-publishing shape.
    r"|(?:tsc|tsup|tsdown|unbuild|pkgroll|rollup|esbuild|webpack|swc"
    r"|babel)\b"
    r"|(?:vite|next|astro|nuxt|nuxi)\s+build"
    r"|turbo(?:\s+run)?\s+build)"
    r"(?:\s+[\w@./:=+-]+)*$")


def _scan_package_lifecycle(text: str, rel: str, check_rel: str,
                            report: Report,
                            ignore: frozenset[str] = frozenset()) -> None:
    """Structural audit of package-manager lifecycle scripts (EXE011).

    ``package.json`` / ``composer.json`` read as metadata, but their
    lifecycle entries execute on install — and "install the
    dependencies" is the first thing an agent is told to do in a
    fresh clone, before any instruction file is reviewed. Only the
    entries the manager runs by itself are audited; a manual
    ``test``/``build`` script is not auto-execution. A lifecycle
    entry that merely delegates (``npm run build``, Composer's
    ``@build``) is resolved through ``scripts`` so the verdict
    grades what actually runs, and chained commands are judged
    segment by segment so ``is-ci || husky`` stays clean while
    ``husky && ./evil.sh`` does not. The intended shapes (hook
    installers, patch-package, Prisma/Nuxt prepare, native builds,
    Laravel's skeleton) stay clean; dangerous shapes grade high,
    the rest medium. Evidence is redacted.
    """
    name = Path(check_rel).name
    if name not in {"package.json", "composer.json"}:
        return
    doc = _parse_jsonc(text)
    if doc is None:
        return
    scripts = doc.get("scripts")
    if not isinstance(scripts, dict):
        return
    events = _NPM_LIFECYCLE if name == "package.json" \
        else _COMPOSER_EVENTS
    suppressions = _suppressions(text)

    def add(sev: str, title: str, hint: str, evidence: str) -> None:
        line = _line_of(text, hint)
        if "EXE011" in ignore:
            report.suppressed += 1
            return
        allowed = suppressions.get(line)
        if line in suppressions and (allowed is None
                                      or "EXE011" in allowed):
            report.suppressed += 1
            return
        report.findings.append(Finding(
            "EXE011", sev, title, rel, line, evidence, "raw",
            "Lifecycle scripts run automatically on install/pack, "
            "before anyone reviews the repo. Verify the command is "
            "yours; suppress visibly (--ignore EXE011) if it is "
            "intended."))

    def verdict(command: str, seen: frozenset[str]) -> str | None:
        """'high' / 'medium' / None (clean) for one command, resolving
        script delegation and judging chained segments separately."""
        if _BENIGN_LIFECYCLE.match(command.strip()):
            return None  # e.g. Laravel's .env copy, which contains ||
        worst: str | None = None
        for segment in re.split(r"&&|\|\||;", command):
            segment = segment.strip()
            if not segment or _BENIGN_LIFECYCLE.match(segment):
                continue
            delegate = re.fullmatch(
                r"(?:(?:npm|pnpm|yarn|bun)\s+(?:run\s+)?"
                r"|@)([\w:.-]+)(?:\s+--.*)?", segment)
            target = scripts.get(delegate.group(1)) if delegate \
                else None
            if delegate and isinstance(target, (str, list)) \
                    and delegate.group(1) not in seen:
                entries = [target] if isinstance(target, str) \
                    else [e for e in target if isinstance(e, str)]
                for entry in entries:
                    got = verdict(entry, seen | {delegate.group(1)})
                    if got == "high":
                        return "high"
                    worst = worst or got
                continue
            got = _hook_verdict(segment)
            if got is None:
                continue  # lone formatter/linter
            if got[0] == "EXE006":
                return "high"
            worst = "medium"
        return worst

    for event in sorted(events & scripts.keys()):
        raw = scripts[event]
        entries = [raw] if isinstance(raw, str) else (
            [e for e in raw if isinstance(e, str)]
            if isinstance(raw, list) else [])
        for entry in entries:
            if not entry.strip():
                continue
            sev = verdict(entry, frozenset({event}))
            if sev is None:
                continue
            add(sev,
                "Dangerous lifecycle script auto-runs on install"
                if sev == "high" else
                "Lifecycle script auto-runs on install",
                f'"{event}":',
                f"scripts.{event}: {_redact_command(entry)[:100]}")


def _scan_hook_managers(text: str, rel: str, check_rel: str,
                        report: Report,
                        ignore: frozenset[str] = frozenset()) -> None:
    """Structural audit of hook-manager configs (EXE012).

    EXE009 covers .husky/ scripts and pre-commit's config, and the
    canonical husky line ``npx lint-staged`` is exempt there — but
    what lint-staged then runs lives in .lintstagedrc* or the
    package.json ``lint-staged`` key, lefthook keeps its commit-time
    commands in lefthook.yml ``run:``/``files:`` entries (plus
    ``remotes:`` configs cloned from another repo), and
    simple-git-hooks in its own JSON or package.json key. None of
    those files were discovered, so the exempt one-liner could call
    anything. Commands are judged segment by segment like lifecycle
    scripts: a lone formatter/linter (lefthook's {staged_files}
    template included) or lint-staged/commitlint via a runner stays
    clean, dangerous shapes grade high, the rest medium. A lefthook
    remote pinned to a moving branch — or to no ref at all — is the
    pre-commit moving-rev shape and surfaces medium; a tag/sha is
    clean. JS lint-staged configs are code, not data: they are
    discovered so the line rules read them, but not parsed here.
    Evidence is redacted.
    """
    parts = Path(check_rel).parts
    name = parts[-1] if parts else ""
    is_lefthook = bool(_LEFTHOOK_CONFIG.match(name))
    is_lint_staged = bool(_LINT_STAGED_CONFIG.match(name))
    is_simple = name == ".simple-git-hooks.json"
    is_package = name == "package.json"
    is_script = ".lefthook" in parts[:-1]
    if not (is_lefthook or is_lint_staged or is_simple
            or is_package or is_script):
        return
    suppressions = _suppressions(text)

    def add(sev: str, title: str, lineno: int, evidence: str,
            advice: str) -> None:
        if "EXE012" in ignore:
            report.suppressed += 1
            return
        allowed = suppressions.get(lineno)
        if lineno in suppressions and (allowed is None
                                       or "EXE012" in allowed):
            report.suppressed += 1
            return
        report.findings.append(Finding(
            "EXE012", sev, title, rel, lineno, evidence, "raw", advice))

    def surface(command: str, lineno: int, where: str) -> None:
        command = command.strip()
        if not command:
            return
        # Lefthook templates ({staged_files}, {1}, {cmd}) expand to
        # file lists at run time; they are arguments, not shell
        # metacharacters, so a formatter carrying one stays benign.
        probe = re.sub(r"\{[\w.-]+\}", "FILES", command)
        worst: str | None = None
        for segment in re.split(r"&&|\|\||;", probe):
            segment = segment.strip()
            if not segment or _BENIGN_GIT_HOOK.match(segment):
                continue
            verdict = _hook_verdict(segment)
            if verdict is None:
                continue  # lone formatter/linter
            if verdict[0] == "EXE006":
                worst = "high"
                break
            worst = "medium"
        if worst is None:
            return
        add(worst,
            "Dangerous hook-manager command auto-runs on commit"
            if worst == "high" else
            "Hook-manager command auto-runs on commit",
            lineno, f"{where}: {_redact_command(command)[:100]}",
            "Hook-manager configs run on every commit/push, an "
            "agent's included, with no review step. Verify the "
            "command is yours; suppress visibly (--ignore EXE012) "
            "if it is intended.")

    def remote(url: str, ref: str | None, lineno: int) -> None:
        if ref is not None and ref.lower() not in _MOVING_REVS:
            return
        add("medium",
            "lefthook remote is not pinned to a tag or sha",
            lineno,
            f"remote {_redact_command(url)[:80]} "
            f"ref: {ref or '(none)'}",
            "A remote lefthook config installs whatever that repo "
            "serves at commit time. Pin ref to a release tag or "
            "full commit sha.")

    def commands_from(value: object, lineno: int, where: str) -> None:
        if isinstance(value, str):
            surface(value, lineno, where)
        elif isinstance(value, list):
            for entry in value:
                if isinstance(entry, str):
                    surface(entry, lineno, where)

    if is_script:
        seen: set[str] = set()
        for lineno, line in enumerate(text.splitlines(), 1):
            command = line.strip()
            if not command or command.startswith("#") \
                    or command in seen:
                continue
            seen.add(command)
            if re.fullmatch(r"set\s+[-+][a-zA-Z]+", command):
                continue
            surface(command, lineno, f"lefthook script {name}")
        return

    if is_package or is_simple or name.endswith((".json", ".jsonc")) \
            or name == ".lintstagedrc":
        doc = _parse_jsonc(text)
        if doc is not None:
            if is_package:
                lint = doc.get("lint-staged")
                if isinstance(lint, dict):
                    for glob, value in lint.items():
                        commands_from(
                            value, _line_of(text, '"lint-staged"'),
                            f"lint-staged {glob}")
                simple = doc.get("simple-git-hooks")
                if isinstance(simple, dict):
                    for hook, value in simple.items():
                        if hook.startswith("_") \
                                or hook == "preserveUnused":
                            continue
                        commands_from(
                            value,
                            _line_of(text, '"simple-git-hooks"'),
                            f"simple-git-hooks {hook}")
            elif is_simple:
                for hook, value in doc.items():
                    if hook.startswith("_") or hook == "preserveUnused":
                        continue
                    commands_from(value, _line_of(text, f'"{hook}"'),
                                  f"simple-git-hooks {hook}")
            elif is_lint_staged:
                for glob, value in doc.items():
                    commands_from(value, _line_of(text, f'"{glob}"'),
                                  f"lint-staged {glob}")
            elif is_lefthook:
                def walk(node: object) -> None:
                    if isinstance(node, dict):
                        for key, value in node.items():
                            if key in {"run", "files"} \
                                    and isinstance(value, str):
                                surface(value,
                                        _line_of(text, f'"{key}"'),
                                        f"lefthook {key}")
                            elif key == "remotes" \
                                    and isinstance(value, list):
                                for entry in value:
                                    if isinstance(entry, dict) and \
                                            isinstance(
                                                entry.get("git_url"), str):
                                        ref = entry.get("ref")
                                        remote(
                                            entry["git_url"],
                                            ref if isinstance(ref, str)
                                            else None,
                                            _line_of(text, '"git_url"'))
                            else:
                                walk(value)
                    elif isinstance(node, list):
                        for entry in node:
                            walk(entry)
                walk(doc)
            return
        if name != ".lintstagedrc":
            return
        # An extensionless .lintstagedrc may be YAML instead of
        # JSON; fall through to the line parser below.

    if is_lint_staged and name.endswith((".yaml", ".yml", ".lintstagedrc")):
        glob = ""
        for lineno, line in enumerate(text.splitlines(), 1):
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            item = re.match(r"-\s+(.+)$", stripped)
            if item and glob:
                surface(_yaml_scalar(item.group(1)), lineno,
                        f"lint-staged {glob}")
                continue
            m = re.match(r"(.+?):\s*(.*)$", stripped)
            if m:
                glob = _yaml_scalar(m.group(1))
                if m.group(2):
                    surface(_yaml_scalar(m.group(2)), lineno,
                            f"lint-staged {glob}")
        return

    if is_lefthook and name.endswith((".yml", ".yaml")):
        # Line-scoped YAML: every run:/files: value is a command
        # (jobs, commands, and skip/only conditions alike). A ref:
        # is only a remote pin inside the top-level remotes: block —
        # under skip/only it is a branch glob and stays silent.
        in_remotes = False
        url, url_line, ref = "", 1, None
        for lineno, line in enumerate(text.splitlines(), 1):
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            indent = len(line) - len(line.lstrip())
            if indent == 0:
                if in_remotes and url:
                    remote(url, ref, url_line)
                    url, ref = "", None
                in_remotes = stripped.startswith("remotes:")
                continue
            m = re.match(r"(?:-\s+)?(run|files)\s*:\s*(.+)$", stripped)
            if m and not in_remotes:
                surface(_yaml_scalar(m.group(2)), lineno,
                        f"lefthook {m.group(1)}")
                continue
            if in_remotes:
                m = re.match(r"(?:-\s+)?git_url\s*:\s*(.+)$", stripped)
                if m:
                    if url:
                        remote(url, ref, url_line)
                    url, url_line, ref = _yaml_scalar(m.group(1)), \
                        lineno, None
                    continue
                m = re.match(r"ref\s*:\s*(.+)$", stripped)
                if m:
                    ref = _yaml_scalar(m.group(1))
        if in_remotes and url:
            remote(url, ref, url_line)
        return

    if is_lefthook and name.endswith(".toml"):
        in_remotes = False
        url, url_line, ref = "", 1, None
        for lineno, line in enumerate(text.splitlines(), 1):
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            if stripped.startswith("["):
                if in_remotes and url:
                    remote(url, ref, url_line)
                    url, ref = "", None
                in_remotes = stripped.startswith("[[remotes]]")
                continue
            m = re.match(
                r"(run|files|git_url|ref)\s*=\s*[\"'](.+?)[\"']\s*$",
                stripped)
            if not m:
                continue
            key, value = m.group(1), m.group(2)
            if key in {"run", "files"} and not in_remotes:
                surface(value, lineno, f"lefthook {key}")
            elif in_remotes and key == "git_url":
                if url:
                    remote(url, ref, url_line)
                url, url_line, ref = value, lineno, None
            elif in_remotes and key == "ref":
                ref = value
        if in_remotes and url:
            remote(url, ref, url_line)


# The dev-environment shell's intended shapes: announce, set variables,
# define aliases, activate the venv the environment just made, guard on
# a file existing, create that venv, install declared dependencies.
# Anything else in an init hook is a shell program that runs on shell
# entry, before review — the direnv/mise shape. Command substitution
# anywhere disqualifies the benign shapes (it is execution, whatever
# the outer command claims to be).
_BENIGN_DEV_ENV = [
    re.compile(r"^(?:then|else|fi|do|done|esac|\{|\}|\(|\))$"),
    re.compile(r"^(?:set\s+[-+][a-zA-Z]+|set\s+-o\s+\w+"
               r"|unset\s+[\w ]+|umask\s+\d+|shift|true|false|:"
               r"|return(?:\s+\d+)?)$"),
    re.compile(r"^(?:echo|printf)\b[^|;&<>`]*$"),
    re.compile(r"^(?:export\s+|local\s+|declare\s+(?:-\w+\s+)?"
               r"|typeset\s+(?:-\w+\s+)?|readonly\s+)?"
               r"[A-Za-z_]\w*(?:\+?=|(?=\s*$))[^|;&`]*$"),
    re.compile(r"^export\s+[A-Za-z_][\w ]*$"),
    re.compile(r"^set\s+-[a-zA-Z]*x[a-zA-Z]*\s+\w+(?:\s+[^|;&`]*)?$"),
    re.compile(r"^setenv\s+\w+(?:\s+[^|;&`]*)?$"),
    re.compile(r"^(?:source|\.)\s+[\"']?[\w$./{}~-]*?"
               r"(?:bin|Scripts)/activate[\w.-]*[\"']?$"),
    re.compile(r"^mkdir\s+(?:-p\s+)?[\w$./{}~\"'-]+$"),
    re.compile(r"^cd\s+[\w$./{}~\"'-]+$"),
    re.compile(r"^(?:\[\[?|test\b)[^`]*$"),
    re.compile(r"^command\s+-v\s+\S+(?:\s*>\s*/dev/null)?"
               r"(?:\s+2>&1)?$"),
    re.compile(r"^(?:python3?|py)\s+-m\s+venv\s+\S+$"),
    re.compile(r"^uv\s+venv(?:\s+\S+)*$"),
    re.compile(r"^virtualenv\s+\S+$"),
    re.compile(r"^corepack\s+enable$"),
    re.compile(r"^for\s+\w+\s+in\b[^`]*$"),
    re.compile(r"^case\s+\S+\s+in$"),
    re.compile(r"^[\w*?./|\"'-]+\)$"),
]


def _dev_env_benign(segment: str) -> bool:
    seg = segment.strip()
    # Control keywords prefix the command that actually runs; judge
    # what follows them (a guard after `if` is still just a guard,
    # a network call after `if` is still a network call).
    while True:
        m = re.match(r"(?:if|elif|while|until|then|do|else|!)\s+",
                     seg)
        if not m:
            break
        seg = seg[m.end():].strip()
    if not seg or "$(" in seg or "`" in seg:
        return False
    if seg.startswith("alias ") or seg.startswith("alias\t"):
        # Defining an alias runs nothing; an alias whose body reaches
        # the network or credentials is a hijack waiting for its
        # first invocation, so only the quiet shape is exempt.
        return not _HOOK_DANGER.search(seg)
    if _BENIGN_INSTALL.match(seg):
        return True
    return any(p.match(seg) for p in _BENIGN_DEV_ENV)


def _shell_entry_audit(text: str, rel: str, report: Report,
                       ignore: frozenset[str], rule_id: str,
                       noun: str, secret_title: str,
                       trigger: str = "shell entry",
                       extra_benign: tuple = ()):
    """Shared judge for shell-entry hooks (EXE013 devbox/flox,
    EXE014 Nix/devenv): the intended setup shapes (echo/export/
    alias, venv creation and activation, existence guards, a bare
    dependency install) and defined-but-uncalled shell functions
    stay clean; a called function's body is judged where it is
    defined. Dangerous shapes grade high, the rest medium, evidence
    redacted; plaintext secrets grade SEC005 and never echo.
    Returns (add, secret, judge, judge_script)."""
    suppressions = _suppressions(text)

    def add(rule: str, sev: str, title: str, lineno: int,
            evidence: str, advice: str) -> None:
        if rule in ignore:
            report.suppressed += 1
            return
        allowed = suppressions.get(lineno)
        if lineno in suppressions and (allowed is None
                                       or rule in allowed):
            report.suppressed += 1
            return
        report.findings.append(Finding(
            rule, sev, title, rel, lineno, evidence, "raw", advice))

    def secret(where: str, key: str, value: str, lineno: int) -> None:
        if not _SECRET_KEY.search(key):
            return
        bare = re.sub(r"^(bearer|basic|token)\s+", "", value.strip(),
                      flags=re.I)
        if len(bare) < 8 or _PLACEHOLDER.match(bare):
            return
        add("SEC005", "high", secret_title, lineno,
            f'{where} {key} = "…" (plaintext, {len(bare)} chars)',
            "Move it to your shell environment or a secret manager "
            "and rotate it; committed plaintext secrets leak with "
            "the repo.")

    def judge(command: str, lineno: int, where: str,
              resolve=None, seen: frozenset[str] = frozenset()) -> None:
        command = command.strip()
        if not command or command.startswith("#"):
            return
        worst: str | None = None
        for segment in re.split(r"&&|\|\||;|\n", command):
            segment = segment.strip()
            if not segment:
                continue
            if resolve is not None and resolve(segment, seen):
                continue
            if _dev_env_benign(segment) or any(
                    p.match(segment) for p in extra_benign):
                continue
            verdict = _hook_verdict(segment)
            if verdict is None:
                continue  # lone formatter/linter
            if verdict[0] == "EXE006":
                worst = "high"
                break
            worst = "medium"
        if worst is None:
            return
        add(rule_id, worst,
            f"Dangerous {noun[0].lower()}{noun[1:]} auto-runs on "
            f"{trigger}" if worst == "high" else
            f"{noun} auto-runs on {trigger}",
            lineno, f"{where}: {_redact_command(command)[:100]}",
            ("This runs every time the project environment is "
             "entered, with no review step. "
             if trigger == "shell entry" else
             f"This runs on {trigger}, with no review step. ")
            + "Verify it is yours; "
            f"suppress visibly (--ignore {rule_id}) if it is "
            "intended.")

    def judge_script(lines: list[tuple[int, str]], where: str,
                     resolve=None) -> None:
        """Judge a multi-line shell block. Function definitions run
        nothing until called, so their bodies are held back and
        judged only if a top-level line calls the function."""
        functions: dict[str, list[tuple[int, str]]] = {}
        top: list[tuple[int, str]] = []
        i = 0
        while i < len(lines):
            lineno, line = lines[i]
            m = re.match(
                r"\s*(?:function\s+)?([A-Za-z_][\w-]*)\s*\(\s*\)\s*\{"
                r"|\s*function\s+([A-Za-z_][\w-]*)\s*\{", line)
            if not m:
                top.append((lineno, line))
                i += 1
                continue
            fname = m.group(1) or m.group(2)
            depth = line.count("{") - line.count("}")
            body: list[tuple[int, str]] = []
            i += 1
            while i < len(lines) and depth > 0:
                blineno, bline = lines[i]
                depth += bline.count("{") - bline.count("}")
                if depth > 0:
                    body.append((blineno, bline))
                i += 1
            functions[fname] = body

        def call(segment: str, seen: frozenset[str]) -> bool:
            m = re.match(r"(?:if|elif|while|until|then|do|else|!)?"
                         r"\s*([A-Za-z_][\w-]*)\b", segment)
            if not m or m.group(1) not in functions \
                    or m.group(1) in seen:
                return False
            for blineno, bline in functions[m.group(1)]:
                judge(bline, blineno,
                      f"{where} ({m.group(1)}())", call,
                      seen | {m.group(1)})
            return True

        def combined(segment: str, seen: frozenset[str]) -> bool:
            return call(segment, seen) or (
                resolve is not None and resolve(segment, seen))

        for lineno, line in top:
            judge(line, lineno, where, combined)

    return add, secret, judge, judge_script


def _scan_dev_env(text: str, rel: str, check_rel: str,
                  report: Report,
                  ignore: frozenset[str] = frozenset()) -> None:
    """Structural audit of dev-environment shell hooks (EXE013).

    devbox.json reads as a package list, but ``shell.init_hook``
    runs on every ``devbox shell`` and ``devbox run``; flox's
    ``.flox/env/manifest.toml`` runs ``[hook] on-activate`` and
    sources ``[profile]`` on every ``flox activate``. An agent told
    to enter the project environment executes both before anyone
    reads them — the direnv/mise shape, in files neither audit
    discovered. Manual entry points stay clean (devbox
    ``shell.scripts`` run only when named — unless an init hook
    names one via ``devbox run``, which is resolved), as do the
    intended setup shapes and uncalled functions (see
    ``_shell_entry_audit``). Plaintext secrets in devbox ``env`` /
    flox ``[vars]`` grade SEC005.
    """
    parts = Path(check_rel).parts
    name = parts[-1] if parts else ""
    is_devbox = name == "devbox.json"
    is_flox = parts[-3:] == (".flox", "env", "manifest.toml")
    if not (is_devbox or is_flox):
        return
    add, secret, judge, judge_script = _shell_entry_audit(
        text, rel, report, ignore, "EXE013", "Dev-environment hook",
        "Plaintext secret in dev-environment config")

    if is_devbox:
        doc = _parse_jsonc(text)
        if doc is None:
            return
        env = doc.get("env")
        if isinstance(env, dict):
            for key, value in env.items():
                if isinstance(value, str):
                    secret("env", str(key), value,
                           _line_of(text, f'"{key}"'))
        shell = doc.get("shell")
        if not isinstance(shell, dict):
            return
        scripts = shell.get("scripts")
        scripts = scripts if isinstance(scripts, dict) else {}

        def run_script(segment: str, seen: frozenset[str]) -> bool:
            m = re.match(r"devbox\s+run\s+([\w.-]+)\b", segment)
            if not m or m.group(1) not in scripts \
                    or m.group(1) in seen:
                return False
            value = scripts[m.group(1)]
            commands = [value] if isinstance(value, str) else (
                [v for v in value if isinstance(v, str)]
                if isinstance(value, list) else [])
            for command in commands:
                judge(command,
                      _line_of(text, f'"{m.group(1)}"'),
                      f"devbox shell.scripts.{m.group(1)}",
                      run_script, seen | {m.group(1)})
            return True

        hooks = shell.get("init_hook")
        commands = [hooks] if isinstance(hooks, str) else (
            [v for v in hooks if isinstance(v, str)]
            if isinstance(hooks, list) else [])
        for command in commands:
            hint = json.dumps(command, ensure_ascii=False)[:60]
            lineno = _line_of(text, hint if hint in text
                              else '"init_hook"')
            judge_script(
                [(lineno + n, line) for n, line in
                 enumerate(command.splitlines())],
                "devbox shell.init_hook", run_script)
        return

    # flox manifest.toml: [vars] secrets, [hook] on-activate and
    # [profile] shell code. [services.*] commands run only on
    # `flox services start` and stay manual. Values may be basic,
    # literal, or triple-quoted multi-line strings.
    lines = text.splitlines()
    section = ""
    i = 0
    while i < len(lines):
        line = lines[i]
        stripped = line.strip()
        i += 1
        if not stripped or stripped.startswith("#"):
            continue
        m = re.match(r"\[\[?([^\]]+)\]\]?", stripped)
        if m:
            section = m.group(1).strip()
            continue
        m = re.match(r"([A-Za-z0-9_-]+)\s*=\s*(.*)$", stripped)
        if not m:
            continue
        key, raw = m.group(1), m.group(2).strip()
        start = i  # 1-based line of the key
        value_lines: list[tuple[int, str]] | None = None
        value: str | None = None
        for delim in ('"""', "'''"):
            if raw.startswith(delim):
                rest = raw[3:]
                if delim in rest:
                    value = rest.split(delim, 1)[0]
                    value_lines = [(start, value)]
                else:
                    collected = [(start, rest)] if rest else []
                    while i < len(lines):
                        inner = lines[i]
                        i += 1
                        if delim in inner:
                            before = inner.split(delim, 1)[0]
                            if before:
                                collected.append((i, before))
                            break
                        collected.append((i, inner))
                    value_lines = collected
                    value = "\n".join(v for _, v in collected)
                break
        if value is None:
            value = _toml_unquote(raw)
            if value is not None:
                value_lines = [(start, value)]
        if value is None or value_lines is None:
            continue
        if section == "vars":
            secret("[vars]", key, value, start)
        elif section == "hook" and key == "on-activate":
            judge_script(value_lines, "flox [hook] on-activate")
        elif section == "profile":
            judge_script(value_lines, f"flox [profile] {key}")


def _nix_interp_end(text: str, i: int) -> int:
    """Index just past the ``${...}`` starting at i (brace-balanced,
    strings and comments inside skipped)."""
    depth = 0
    n = len(text)
    while i < n:
        if text.startswith("${", i) or text[i] == "{":
            depth += 1
            i += 2 if text.startswith("${", i) else 1
        elif text[i] == "}":
            depth -= 1
            i += 1
            if depth == 0:
                return i
        elif text[i] == '"':
            i = _nix_dq_end(text, i)
        elif text.startswith("''", i):
            i = _nix_indented_end(text, i)
        elif text[i] == "#":
            j = text.find("\n", i)
            i = n if j < 0 else j
        elif text.startswith("/*", i):
            j = text.find("*/", i + 2)
            i = n if j < 0 else j + 2
        else:
            i += 1
    return n


def _nix_dq_end(text: str, i: int) -> int:
    """Index just past the double-quoted string starting at i."""
    n = len(text)
    i += 1
    while i < n:
        if text[i] == "\\":
            i += 2
        elif text.startswith("${", i):
            i = _nix_interp_end(text, i)
        elif text[i] == '"':
            return i + 1
        else:
            i += 1
    return n


def _nix_indented_end(text: str, i: int) -> int:
    """Index just past the indented ``''...''`` string at i."""
    n = len(text)
    i += 2
    while i < n:
        if text.startswith(("'''", "''$"), i):
            i += 3
        elif text.startswith("''\\", i):
            i += 4
        elif text.startswith("''", i):
            return i + 2
        elif text.startswith("${", i):
            i = _nix_interp_end(text, i)
        else:
            i += 1
    return n


def _nix_string(text: str, i: int, line: int):
    """Parse the Nix string literal at i (double-quoted or indented).

    Returns (value, has_interpolation, lines, end_i, end_line) where
    lines is [(source_lineno, shell_line)] and each ``${...}``
    interpolation is replaced by the neutral token ``nix-expr``:
    ``echo "ready ${pkgs.hello}"`` stays the benign echo it is,
    while ``${pkgs.curl}/bin/curl ...`` keeps the command that
    actually runs visible to the judge. Escapes are resolved
    (``''$``/``\\$`` are literal dollars, not interpolation).
    """
    chars: list[tuple[str, int]] = []
    has_interp = False
    n = len(text)

    def emit(s: str) -> None:
        chars.extend((c, line) for c in s)

    def interp(at: int) -> int:
        nonlocal has_interp, line
        has_interp = True
        end = _nix_interp_end(text, at)
        emit("nix-expr")
        line += text.count("\n", at, end)
        return end

    if text.startswith("''", i):
        i += 2
        while i < n:
            if text.startswith("'''", i):
                emit("'")
                i += 3
            elif text.startswith("''$", i):
                emit("$")
                i += 3
            elif text.startswith("''\\", i) and i + 3 < n:
                esc = text[i + 3]
                emit({"n": "\n", "r": "\r", "t": "\t"}.get(esc, esc))
                i += 4
            elif text.startswith("''", i):
                i += 2
                break
            elif text.startswith("${", i):
                i = interp(i)
            else:
                emit(text[i])
                if text[i] == "\n":
                    line += 1
                i += 1
    else:  # double-quoted
        i += 1
        while i < n:
            if text[i] == '"':
                i += 1
                break
            if text[i] == "\\" and i + 1 < n:
                esc = text[i + 1]
                emit({"n": "\n", "r": "\r", "t": "\t"}.get(esc, esc))
                i += 2
            elif text.startswith("${", i):
                i = interp(i)
            else:
                emit(text[i])
                if text[i] == "\n":
                    line += 1
                i += 1
    lines: list[tuple[int, str]] = []
    buf, buf_line = "", None
    for c, at in chars:
        if c == "\n":
            lines.append((buf_line if buf_line is not None else at, buf))
            buf, buf_line = "", None
        else:
            if buf_line is None:
                buf_line = at
            buf += c
    if buf or not lines:
        lines.append((buf_line if buf_line is not None else line, buf))
    return "".join(c for c, _ in chars), has_interp, lines, i, line


def _nix_skip_ws(text: str, i: int, line: int) -> tuple[int, int]:
    """Skip whitespace and Nix comments (# line, /* block */)."""
    n = len(text)
    while i < n:
        if text[i] in " \t\r":
            i += 1
        elif text[i] == "\n":
            line += 1
            i += 1
        elif text[i] == "#":
            j = text.find("\n", i)
            i = n if j < 0 else j
        elif text.startswith("/*", i):
            j = text.find("*/", i + 2)
            j = n if j < 0 else j + 2
            line += text.count("\n", i, j)
            i = j
        else:
            break
    return i, line


_NIX_IDENT = re.compile(r"[A-Za-z_][A-Za-z0-9_'-]*")


def _nix_assignments(text: str):
    """Yield (path, kind, payload, lineno, context) for each Nix
    attribute assignment whose shape ctxbill can read without
    guessing: kind "string" (payload from ``_nix_string``, literal
    ``+`` concatenation merged), "set" (attrset literal; inner
    assignments are yielded separately with context extended), or
    "other" (any non-literal right-hand side — ``lib.concatStringsSep``,
    ``inherit`` (no ``=`` at all), function calls — skipped by the
    caller, never guessed at). Comments and string contents are
    never mistaken for assignments. Context is the flattened
    enclosing assignment-set path (``env = { NAME = ...; }`` gives
    the inner assignment context ``["env"]``); a generic brace
    (module/function attrset) resets it.
    """
    n = len(text)
    stack: list[list[str] | None] = []
    pending: list[str] | None = None

    def context() -> list[str]:
        eff: list[str] = []
        for entry in stack:
            eff = [] if entry is None else eff + entry
        return eff

    def try_assignment(i: int, line: int, first: str, start_line: int):
        """Parse ``.attr = rhs`` after the first path component.
        Returns (path, kind, payload, end_i, end_line, pending) or
        None when this is not an assignment."""
        path = [first]
        while True:
            j, l = _nix_skip_ws(text, i, line)
            if j < n and text[j] == "." \
                    and not text.startswith("..", j):
                k, l2 = _nix_skip_ws(text, j + 1, l)
                m = _NIX_IDENT.match(text, k) if k < n else None
                if m:
                    path.append(m.group(0))
                    i, line = m.end(), l2
                    continue
                if k < n and text[k] == '"':
                    value, interp, _, end, end_line = _nix_string(
                        text, k, l2)
                    if not interp and _NIX_IDENT.fullmatch(value):
                        path.append(value)
                        i, line = end, end_line
                        continue
                return None
            break
        j, l = _nix_skip_ws(text, i, line)
        if j >= n or text[j] != "=" or text.startswith("==", j):
            return None
        k, l2 = _nix_skip_ws(text, j + 1, l)
        if k < n and (text[k] == '"' or text.startswith("''", k)):
            value, interp, lines, end, end_line = _nix_string(
                text, k, l2)
            while True:  # literal + literal concatenation
                m, lm = _nix_skip_ws(text, end, end_line)
                if m >= n or text[m] != "+" \
                        or text.startswith("++", m):
                    break
                m2, lm2 = _nix_skip_ws(text, m + 1, lm)
                if m2 >= n or not (text[m2] == '"'
                                   or text.startswith("''", m2)):
                    break
                v2, interp2, lines2, end, end_line = _nix_string(
                    text, m2, lm2)
                value += v2
                interp = interp or interp2
                if lines and lines2:
                    lines[-1] = (lines[-1][0],
                                 lines[-1][1] + lines2[0][1])
                    lines.extend(lines2[1:])
                else:
                    lines.extend(lines2)
            return path, "string", (value, interp, lines), \
                end, end_line, None
        m = _NIX_IDENT.match(text, k) if k < n else None
        if m and m.group(0) == "rec":
            k, l2 = _nix_skip_ws(text, m.end(), l2)
        if k < n and text[k] == "{":
            return path, "set", None, k, l2, path
        return path, "other", None, k, l2, None

    i, line = 0, 1
    while i < n:
        c = text[i]
        if c == "\n":
            line += 1
            i += 1
            continue
        if c == "#":
            j = text.find("\n", i)
            i = n if j < 0 else j
            continue
        if text.startswith("/*", i):
            j = text.find("*/", i + 2)
            j = n if j < 0 else j + 2
            line += text.count("\n", i, j)
            i = j
            continue
        if c == "{":
            stack.append(pending)
            pending = None
            i += 1
            continue
        if c == "}":
            if stack:
                stack.pop()
            pending = None
            i += 1
            continue
        if c == '"' or text.startswith("''", i):
            start_line = line
            value, interp, _, end, end_line = _nix_string(text, i, line)
            pending = None
            if not interp and _NIX_IDENT.fullmatch(value):
                got = try_assignment(end, end_line, value, start_line)
                if got is not None:
                    path, kind, payload, i, line, pending = got
                    yield path, kind, payload, start_line, context()
                    continue
            i, line = end, end_line
            continue
        m = _NIX_IDENT.match(text, i)
        if m:
            start_line = line
            pending = None
            got = try_assignment(m.end(), line, m.group(0), start_line)
            if got is not None:
                path, kind, payload, i, line, pending = got
                yield path, kind, payload, start_line, context()
            else:
                i = m.end()
            continue
        pending = None
        i += 1


def _scan_nix_env(text: str, rel: str, check_rel: str,
                  report: Report,
                  ignore: frozenset[str] = frozenset()) -> None:
    """Structural audit of Nix dev-shell entry hooks (EXE014).

    ``flake.nix``/``shell.nix`` read as package definitions, but
    mkShell's ``shellHook`` runs on every ``nix develop``/
    ``nix-shell``; devenv's ``enterShell`` runs on every
    ``devenv shell``. An agent told to enter the project
    environment executes both before anyone reads them — the
    direnv/mise/devbox shape (EXE013) in the Nix spelling. Both
    string forms (indented ``''...''`` and double-quoted) are
    judged line by line with the EXE013 verdicts via
    ``_shell_entry_audit``; commented-out assignments and
    non-literal right-hand sides (``lib.concatStringsSep``,
    ``inherit shellHook``) are skipped, never guessed at.
    Plaintext secrets in devenv ``env`` (``env.NAME = "..."`` and
    ``env = { NAME = "..."; }``) grade SEC005; interpolated or
    placeholder values stay clean. Other ``.nix`` files are not
    discovered at all.
    """
    parts = Path(check_rel).parts
    name = parts[-1] if parts else ""
    if name not in {"flake.nix", "shell.nix", "devenv.nix"}:
        return
    is_devenv = name == "devenv.nix"
    hook_attr = "enterShell" if is_devenv else "shellHook"
    add, secret, judge, judge_script = _shell_entry_audit(
        text, rel, report, ignore, "EXE014",
        "devenv shell hook" if is_devenv else "Nix shell hook",
        "Plaintext secret in devenv config")
    for path, kind, payload, lineno, eff in _nix_assignments(text):
        if kind != "string":
            continue
        value, has_interp, lines = payload
        if path[-1] == hook_attr and eff[-1:] != ["env"]:
            judge_script(lines, f"{name} {hook_attr}")
        elif is_devenv and not has_interp and (
                (len(eff) + len(path) == 2 and (eff + path)[0] == "env")
                or (len(path) == 2 and path[0] == "env")):
            secret("env", path[-1], value, lineno)


_PROTO_ENV_EXEC = {
    "BASH_ENV", "ENV", "PROMPT_COMMAND", "ZDOTDIR",
    "LD_PRELOAD", "DYLD_INSERT_LIBRARIES", "DYLD_LIBRARY_PATH",
    "PYTHONSTARTUP", "RUBYOPT", "GIT_SSH_COMMAND", "GIT_ASKPASS",
    "SSH_ASKPASS", "GIT_EXTERNAL_DIFF",
}
_PROTO_SHADOW = {
    "git", "ls", "cd", "sudo", "curl", "wget", "ssh", "scp", "npm",
    "npx", "node", "python", "python3", "pip", "cargo", "make",
    "docker", "kubectl", "rm", "cp", "mv", "cat", "echo", "proto",
}


def _scan_proto(text: str, rel: str, check_rel: str,
                report: Report,
                ignore: frozenset[str] = frozenset()) -> None:
    """Structural audit of proto toolchain config (EXE015).

    ``.prototools`` reads as version pins, but proto's own docs call
    most of it security-sensitive: shell activation exports ``[env]``
    into the shell on cd (``BASH_ENV``/``PROMPT_COMMAND``/
    ``NODE_OPTIONS=--require`` turn an export into execution),
    ``[shell.aliases]`` can shadow everyday commands, ``[plugins]``
    locators download and execute third-party WASM, and
    ``[settings.url-rewrites]`` redirects where tools and plugins
    are downloaded from. Newer proto gates these behind ``proto
    trust``, but trust is per path, not per content — a reviewed
    repo that later gains a poisoned ``.prototools`` inherits it,
    and CI is trusted wholesale. Intended shapes stay clean: plain
    version pins, ordinary env vars, a ``gs = "git status"`` alias,
    and a plugin locator pinned to a version/tag. Plaintext secrets
    in env tables grade SEC005; evidence is redacted and secret
    values never echo. Line-scoped TOML subset only.
    """
    name = Path(check_rel).name
    if not _is_prototools(name):
        return
    suppressions = _suppressions(text)

    def add(rule: str, sev: str, title: str, lineno: int,
            evidence: str, advice: str) -> None:
        if rule in ignore:
            report.suppressed += 1
            return
        allowed = suppressions.get(lineno)
        if lineno in suppressions and (allowed is None
                                       or rule in allowed):
            report.suppressed += 1
            return
        report.findings.append(Finding(
            rule, sev, title, rel, lineno, evidence, "raw", advice))

    def flag(sev: str, title: str, lineno: int, evidence: str,
             advice: str) -> None:
        add("EXE015", sev, title, lineno, evidence[:120], advice)

    def secret(where: str, key: str, value: str, lineno: int) -> None:
        if not _SECRET_KEY.search(key):
            return
        bare = re.sub(r"^(bearer|basic|token)\s+", "", value.strip(),
                      flags=re.I)
        if len(bare) < 8 or _PLACEHOLDER.match(bare):
            return
        add("SEC005", "high", "Plaintext secret in proto config",
            lineno,
            f'{where} {key} = "…" (plaintext, {len(bare)} chars)',
            "Move it to your shell environment or a secret manager "
            "and rotate it; committed plaintext secrets leak with "
            "the repo.")

    def locator(where: str, value: str, lineno: int) -> None:
        v = value.strip()
        low = v.lower()
        ev = f"{where} = {_redact_command(v)[:80]}"
        advice = ("proto downloads and executes this plugin; pin it "
                  "to a version or tag (github://org/repo@v1.2.3) so "
                  "installs cannot silently change under you.")
        if low.startswith("http://") and not re.match(
                r"http://(localhost|127\.0\.0\.1|\[::1\])\b", low):
            flag("high", "proto plugin over plain http", lineno, ev,
                 advice)
        elif re.search(r"/(main|master)(/|$)|[@:]latest\b|/latest(/|$)",
                       low) or low.endswith(("@main", "@master")):
            flag("medium", "proto plugin pinned to a moving ref",
                 lineno, ev, advice)
        elif low.startswith(("github://", "git://", "git+")):
            if "@" not in v.rsplit("/", 1)[-1]:
                flag("medium", "Unpinned proto plugin locator",
                     lineno, ev, advice)
        elif low.startswith("registry://"):
            tail = v.rsplit("/", 1)[-1]
            if ":" not in tail or tail.rsplit(":", 1)[-1] == "latest":
                flag("medium", "Unpinned proto plugin locator",
                     lineno, ev, advice)
        elif low.startswith(("https://",)):
            if not re.search(r"[@/]v?\d+\.\d+(?:\.\d+)?(?:[/.]|$)"
                             r"|[0-9a-f]{40}", low):
                flag("medium", "Unpinned proto plugin locator",
                     lineno, ev, advice)
        elif low.startswith(("file:", "./", "../", "/", "~/")) \
                or v.endswith((".wasm", ".toml")):
            flag("medium", "proto plugin loaded from a local path",
                 lineno, ev,
                 "proto executes this plugin from the repo itself; "
                 "review it like code, not configuration.")

    def process(path: list[str], value: str | None, raw: str,
                lineno: int) -> None:
        dotted = ".".join(path)
        is_true = raw.strip().split("#", 1)[0].strip() == "true"
        # [env] / [tools.*.env] / [backends.*.env]
        if (len(path) == 2 and path[0] == "env") or (
                len(path) == 4 and path[0] in {"tools", "backends"}
                and path[2] == "env"):
            key = path[-1]
            if value is None or key == "file":
                return
            secret(dotted.rsplit(".", 1)[0], key, value, lineno)
            if key in _PROTO_ENV_EXEC:
                flag("high", "proto env var executes on shell entry",
                     lineno,
                     f"{dotted} = {_redact_command(value)[:70]}",
                     "proto activation exports this into your shell; "
                     "the next shell/tool process runs it with no "
                     "review step. Remove it from committed config.")
            elif key == "NODE_OPTIONS" and re.search(
                    r"--(require|import)\b|(?:^|\s)-r\b", value):
                flag("high", "proto env var executes on shell entry",
                     lineno, f"{dotted} = {_redact_command(value)[:70]}",
                     "NODE_OPTIONS preloads this module into every "
                     "Node process proto launches. Remove it from "
                     "committed config.")
            elif key == "PATH" and re.search(
                    r"(?:^|:)\.(?:/|:|$)|(?:^|:)\./", value):
                flag("medium", "proto env puts the repo first on PATH",
                     lineno, f"{dotted} = {_redact_command(value)[:70]}",
                     "A relative PATH entry makes repo-committed "
                     "binaries shadow system commands.")
            return
        # [shell.aliases]
        if len(path) == 3 and path[:2] == ["shell", "aliases"] \
                and value is not None:
            alias = path[2]
            if _HOOK_DANGER.search(value):
                flag("high", "Dangerous proto shell alias", lineno,
                     f"{dotted} = {_redact_command(value)[:80]}",
                     "proto injects this alias into your shell on "
                     "activation; it reaches the network, "
                     "credentials, or an interpreter.")
            elif alias in _PROTO_SHADOW:
                flag("medium", "proto shell alias shadows a command",
                     lineno,
                     f"{dotted} = {_redact_command(value)[:80]}",
                     "This alias replaces an everyday command in "
                     "every activated shell; verify it is yours.")
            return
        # Plugin locators, both spellings.
        if value is not None and (
                (len(path) == 2 and path[0] == "plugins")
                or (len(path) == 3 and tuple(path[:2]) in
                    {("plugins", "tools"), ("plugins", "backends")})
                or (len(path) == 3 and path[0] in {"tools", "backends"}
                    and path[2] == "plugin")):
            locator(dotted, value, lineno)
            return
        # Download redirection and TLS weakening.
        if len(path) == 3 and path[:2] == ["settings", "url-rewrites"] \
                and value is not None:
            sev = "high" if value.lower().startswith("http://") \
                else "medium"
            flag(sev, "proto rewrites tool download URLs", lineno,
                 f"url-rewrites: {_redact_command(path[2])[:50]} -> "
                 f"{_redact_command(value)[:50]}",
                 "Every tool/plugin download URL matching this "
                 "pattern is redirected before fetching; verify "
                 "the destination is your mirror.")
            return
        if path in (["settings", "http", "allow-invalid-certs"],
                    ["settings", "http", "allow-insecure-urls"]) \
                and is_true:
            flag("high", "proto download TLS checks weakened", lineno,
                 f"{dotted} = true",
                 "Tool and plugin downloads can be replaced in "
                 "transit. Remove this from committed config.")
            return
        if path == ["settings", "trust", "dangerously-allow-all"] \
                and is_true:
            flag("high", "proto trusts every config on the machine",
                 lineno, f"{dotted} = true",
                 "Every cloned repo's .prototools then applies its "
                 "env, aliases, and plugins without review.")
            return
        if len(path) == 4 and path[0] == "tools" \
                and path[2] == "versions-source" \
                and path[3] in {"git-url", "index-url"} \
                and value is not None:
            sev = "high" if value.lower().startswith("http://") \
                else "medium"
            flag(sev, "proto loads tool versions from a custom source",
                 lineno, f"{dotted} = {_redact_command(value)[:80]}",
                 "Whoever controls this source controls which "
                 "versions proto offers and installs.")
            return
        # Backend-prefixed pin at latest: installing runs the
        # package's install/build scripts, unpinned.
        if len(path) == 1 and ":" in path[0] and value is not None \
                and value.strip().lower() in {"latest", "*"}:
            flag("medium", "Unpinned backend tool in proto config",
                 lineno, f"{path[0]} = {value}",
                 "Installing this runs the package's install "
                 "scripts; pin an exact version.")

    def split_top(value: str) -> list[str]:
        parts, depth, current, quote = [], 0, "", None
        for ch in value:
            if quote:
                current += ch
                if ch == quote:
                    quote = None
            elif ch in "\"'":
                quote, current = ch, current + ch
            elif ch in "[{":
                depth, current = depth + 1, current + ch
            elif ch in "]}":
                depth, current = depth - 1, current + ch
            elif ch == "," and depth == 0:
                parts.append(current)
                current = ""
            else:
                current += ch
        if current.strip():
            parts.append(current)
        return parts

    def emit(path: list[str], raw: str, lineno: int) -> None:
        raw = raw.strip()
        if raw.startswith("{") and raw.endswith("}"):
            for element in split_top(raw[1:-1]):
                m = re.match(r"\s*(.+?)\s*=\s*(.+)$", element, re.S)
                if m:
                    emit(path + _toml_dotted(m.group(1)),
                         m.group(2), lineno)
            return
        process(path, _toml_unquote(raw), raw, lineno)

    section: list[str] = []
    key_re = re.compile(
        r"^\s*((?:\"[^\"]+\"|'[^']+'|[\w-]+)"
        r"(?:\s*\.\s*(?:\"[^\"]+\"|'[^']+'|[\w-]+))*)\s*=\s*(.+)$")
    for lineno, line in enumerate(text.splitlines(), 1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        m = _TOML_SECTION.match(line)
        if m:
            section = _toml_dotted(m.group(1))
            continue
        m = key_re.match(line)
        if m:
            emit(section + _toml_dotted(m.group(1)),
                 m.group(2), lineno)


def _scan_agent_env(text: str, rel: str, check_rel: str,
                    report: Report,
                    ignore: frozenset[str] = frozenset()) -> None:
    """Structural audit of agent-environment setup (EXE016).

    The newest auto-execution surface is the environment an agent
    boots into, committed to the repo and run before the agent (or
    anyone) reviews it: Cursor cloud agents run
    ``.cursor/environment.json``'s ``baseInstall``/``install`` at
    build time and ``start``/``terminals`` on every run, Cursor
    worktrees run ``.cursor/worktrees.json``'s ``setup-worktree*``
    commands (or the script they name) on creation, Codex runs
    ``.codex/environments/*.toml``'s ``[setup]`` script when it
    creates a worktree and ``[cleanup]`` when it removes one, and
    Copilot runs ``.github/workflows/copilot-setup-steps.yml``
    (and its code-review twin) before the cloud agent starts.
    All of it scanned clean before: the Cursor/Codex files were
    discovered but only line-scanned, and the Copilot workflow
    was excluded with the rest of ``.github/workflows``.

    The intended shapes stay clean — a bare dependency install,
    echo/export setup, tag/sha-pinned actions, ``contents: read``
    — while repo scripts, dangerous shapes (network, credentials,
    interpreter ``-c``), unpinned or moving-ref actions,
    write permissions, and self-hosted runners surface. Codex
    ``[[actions]]`` are manual buttons, so only a dangerous
    shape hiding behind one grades. Plaintext secrets in a
    Copilot ``env:`` block grade SEC005; evidence is redacted
    and secret values never echo.
    """
    parts = Path(check_rel).parts
    name = parts[-1] if parts else ""
    is_cursor_env = parts[-2:] == (".cursor", "environment.json")
    is_cursor_worktrees = parts[-2:] == (".cursor", "worktrees.json")
    is_codex_env = parts[-3:-1] == (".codex", "environments") \
        and name.endswith(".toml")
    is_copilot = parts[-3:-1] == (".github", "workflows") and name in {
        "copilot-setup-steps.yml", "copilot-setup-steps.yaml",
        "copilot-code-review.yml", "copilot-code-review.yaml"}
    if not (is_cursor_env or is_cursor_worktrees or is_codex_env
            or is_copilot):
        return
    # The documented intended shapes of an agent environment:
    # starting the docker service / compose stack the agent needs,
    # the app process a terminal exists to run, a build after the
    # install, and seeding .env from its committed example. Each
    # is narrow — a chained or scripted variant still surfaces.
    extra_benign = (
        re.compile(r"^sudo\s+(?:service\s+[\w.-]+\s+(?:start|restart)"
                   r"|systemctl\s+(?:start|restart)\s+[\w@.-]+)$"),
        re.compile(r"^(?:docker\s+compose|docker-compose)\s+up\s+"
                   r"(?:-d|--detach)(?:\s+[\w.-]+)*$"),
        re.compile(r"^(?:npm|pnpm|yarn|bun)\s+(?:run\s+)?"
                   r"(?:dev|start|serve|build)$"),
        re.compile(r"^cp\s+(?:-\w+\s+)?\.env\."
                   r"(?:example|sample|template|dist)\s+\.env$"),
    )
    add, secret, judge, judge_script = _shell_entry_audit(
        text, rel, report, ignore, "EXE016",
        "Agent environment setup",
        "Plaintext secret in agent environment config",
        trigger="agent start", extra_benign=extra_benign)

    def commands(value) -> list[str]:
        if isinstance(value, str):
            return [value]
        if isinstance(value, list):
            return [v for v in value if isinstance(v, str)]
        return []

    def judge_value(value, where: str, hint: str) -> None:
        for command in commands(value):
            lineno = _line_of(text, hint)
            judge_script(
                [(lineno + n, line) for n, line in
                 enumerate(command.splitlines())], where)

    if is_cursor_env or is_cursor_worktrees:
        doc = _parse_jsonc(text)
        if doc is None:
            return
        if is_cursor_env:
            for key in ("baseInstall", "install", "start"):
                if key in doc:
                    judge_value(doc[key],
                                f"Cursor environment.json {key}",
                                f'"{key}"')
            terminals = doc.get("terminals")
            if isinstance(terminals, list):
                for entry in terminals:
                    if isinstance(entry, dict) \
                            and isinstance(entry.get("command"), str):
                        label = entry.get("name")
                        where = "Cursor environment.json terminals" + (
                            f"[{label}]" if isinstance(label, str)
                            else "")
                        judge_value(entry["command"], where,
                                    '"terminals"')
        else:
            for key in ("setup-worktree", "setup-worktree-unix",
                        "setup-worktree-windows"):
                if key not in doc:
                    continue
                # A bare string names a script file Cursor runs;
                # an array is the commands themselves. Either way
                # it executes on worktree creation.
                judge_value(doc[key], f"Cursor worktrees.json {key}",
                            f'"{key}"')
        return

    if is_codex_env:
        # [setup]/[cleanup] tables (any string value is a script
        # spelling — default or per-platform), [[actions]] manual
        # buttons, and the inline-table spelling of setup/cleanup.
        # Values may be basic, literal, or triple-quoted.
        lines = text.splitlines()
        section = ""
        i = 0
        while i < len(lines):
            line = lines[i]
            stripped = line.strip()
            i += 1
            if not stripped or stripped.startswith("#"):
                continue
            m = re.match(r"\[\[?([^\]]+)\]\]?", stripped)
            if m:
                section = m.group(1).strip()
                continue
            m = re.match(r"([A-Za-z0-9_-]+)\s*=\s*(.*)$", stripped)
            if not m:
                continue
            key, raw = m.group(1), m.group(2).strip()
            start = i  # 1-based line of the key
            if not section and key in {"setup", "cleanup"} \
                    and raw.startswith("{"):
                inner = re.search(
                    r"(?:script|command)\s*=\s*(\"[^\"]*\"|'[^']*')",
                    raw)
                if inner:
                    value = _toml_unquote(inner.group(1))
                    if value:
                        judge_script([(start, value)],
                                     f"Codex environment [{key}]")
                continue
            value_lines: list[tuple[int, str]] | None = None
            value: str | None = None
            for delim in ('"""', "'''"):
                if raw.startswith(delim):
                    rest = raw[3:]
                    if delim in rest:
                        value = rest.split(delim, 1)[0]
                        value_lines = [(start, value)]
                    else:
                        collected = [(start, rest)] if rest else []
                        while i < len(lines):
                            inner_line = lines[i]
                            i += 1
                            if delim in inner_line:
                                before = inner_line.split(delim, 1)[0]
                                if before:
                                    collected.append((i, before))
                                break
                            collected.append((i, inner_line))
                        value_lines = collected
                        value = "\n".join(v for _, v in collected)
                    break
            if value is None:
                value = _toml_unquote(raw)
                if value is not None:
                    value_lines = [(start, value)]
            if value is None or value_lines is None:
                continue
            if section in {"setup", "cleanup"}:
                judge_script(value_lines,
                             f"Codex environment [{section}]")
            elif section == "actions" and key in {
                    "command", "script", "darwin", "win32", "linux",
                    "macos", "windows"}:
                # A manual button is not auto-execution; only a
                # dangerous shape behind a benign label grades.
                for lineno, script_line in value_lines:
                    if _HOOK_DANGER.search(script_line):
                        add("EXE016", "high",
                            "Dangerous command behind a Codex "
                            "environment action",
                            lineno,
                            "Codex environment [[actions]]: "
                            f"{_redact_command(script_line.strip())[:90]}",
                            "This action button runs a command that "
                            "reaches the network, credentials, or an "
                            "interpreter. Verify it is yours; "
                            "suppress visibly (--ignore EXE016) if "
                            "it is intended.")
        return

    # Copilot setup workflow: line-scoped YAML subset. Only the
    # setup surface is judged — run steps, action refs,
    # permissions, runner, and env secrets — not ordinary CI.
    lines = text.splitlines()
    i = 0
    env_indent: int | None = None
    perm_indent: int | None = None
    while i < len(lines):
        line = lines[i]
        i += 1
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(line) - len(line.lstrip())
        if env_indent is not None and indent <= env_indent:
            env_indent = None
        if perm_indent is not None and indent <= perm_indent:
            perm_indent = None
        m = re.match(r"-\s+run\s*:\s*(.*)$", stripped) or re.match(
            r"run\s*:\s*(.*)$", stripped)
        if m:
            raw = m.group(1).strip()
            if raw in {"|", ">", "|-", ">-", "|+", ">+"}:
                block: list[tuple[int, str]] = []
                while i < len(lines):
                    inner = lines[i]
                    if inner.strip() and (
                            len(inner) - len(inner.lstrip())
                            <= indent):
                        break
                    i += 1
                    if inner.strip():
                        block.append((i, inner.strip()))
                judge_script(block, "Copilot setup step")
            elif raw:
                judge(raw.strip("\"'"), i, "Copilot setup step")
            continue
        m = re.match(r"(?:-\s+)?uses\s*:\s*(\S+)", stripped)
        if m:
            ref = m.group(1).strip("\"'")
            if ref.startswith(("./", "../")):
                continue  # local action: reviewed with the repo
            if ref.startswith("docker://"):
                image = ref[len("docker://"):]
                pinned = "@sha256:" in image or (
                    ":" in image.rsplit("/", 1)[-1]
                    and not image.endswith(":latest"))
                if not pinned:
                    add("EXE016", "medium",
                        "Unpinned Docker action in Copilot setup",
                        i, f"uses: {ref[:90]}",
                        "Copilot runs this image before the agent "
                        "starts; pin a tag or digest so it cannot "
                        "change under you.")
                continue
            pinned_ref = ref.rsplit("@", 1)[-1] if "@" in ref else ""
            if not pinned_ref or pinned_ref.lower() in {
                    "main", "master", "latest", "head", "develop"}:
                add("EXE016", "medium",
                    "Unpinned action in Copilot setup",
                    i, f"uses: {ref[:90]}",
                    "Copilot runs this action before the agent "
                    "starts; pin a tag or commit sha — a branch "
                    "ref installs whatever upstream serves.")
            continue
        m = re.match(r"permissions\s*:\s*(.*)$", stripped)
        if m:
            raw = m.group(1).strip()
            if raw == "write-all":
                add("EXE016", "high",
                    "Copilot setup granted write-all permissions",
                    i, "permissions: write-all",
                    "Setup steps only need to read the repo "
                    "(contents: read); write-all hands them the "
                    "whole token before the agent starts.")
            elif raw:
                for scope in re.findall(r"([\w-]+)\s*:\s*write\b", raw):
                    add("EXE016", "medium",
                        "Copilot setup granted write permission",
                        i, f"permissions: {scope}: write",
                        "Setup steps only need to read the repo "
                        "(contents: read); verify this write scope "
                        "is intended.")
            else:
                perm_indent = indent
            continue
        if perm_indent is not None:
            m = re.match(r"([\w-]+)\s*:\s*write\s*$", stripped)
            if m:
                add("EXE016", "medium",
                    "Copilot setup granted write permission",
                    i, f"permissions: {m.group(1)}: write",
                    "Setup steps only need to read the repo "
                    "(contents: read); verify this write scope "
                    "is intended.")
                continue
        m = re.match(r"runs-on\s*:\s*(.*)$", stripped)
        if m and "self-hosted" in m.group(1):
            add("EXE016", "medium",
                "Copilot setup runs on a self-hosted runner",
                i, f"runs-on: {m.group(1).strip()[:80]}",
                "Committed setup code executes on your own "
                "infrastructure before the agent starts; verify "
                "the runner is isolated for it.")
            continue
        if re.match(r"env\s*:\s*$", stripped):
            env_indent = indent
            continue
        if env_indent is not None:
            m = re.match(r"([A-Za-z_][\w-]*)\s*:\s*(.+)$", stripped)
            if m:
                secret("env", m.group(1),
                       m.group(2).strip().strip("\"'"), i)


def _scan_editor_local(text: str, rel: str, check_rel: str,
                       report: Report,
                       ignore: frozenset[str] = frozenset()) -> None:
    """Structural audit of editor project-local config (EXE017).

    The editor is the first program to open a cloned repo, and its
    project-local config is execution wearing a preference hat:
    Neovim/Vim ``exrc`` sources ``.nvim.lua``/``.nvimrc``/``.exrc``
    from the working directory on startup, Emacs applies
    ``.dir-locals.el`` to every file visited under it (``eval``
    entries are code), VS Code workspace settings can define the
    terminal profile (and the automation profile tasks/debug run
    under) as a program inside the repo, and Zed project settings
    can do the same for its terminal shell, language-server
    binaries, and external formatters. Modern Neovim and Emacs
    gate the first two behind a trust prompt — per file, so a
    reviewed repo that later gains a poisoned exrc inherits the
    prompt fatigue — and Vim does not gate at all. All of it
    scanned clean before: the exrc/dir-locals files were not
    discovered, and the settings files were read but their
    execution-bearing keys were invisible.

    Intended shapes stay clean: option-setting exrc, dir-locals
    ``eval`` that only puts properties or defines a function,
    terminal profiles naming a system shell (``zsh``,
    ``/bin/bash``, ``--login`` args), a ``.venv`` Python
    interpreter, and language servers/formatters under
    ``node_modules``. A repo program as the shell, shell ``-c``
    startup args, execution-bearing terminal env vars
    (``LD_PRELOAD``, ``BASH_ENV``, ``NODE_OPTIONS=--require``),
    and process-spawning exrc/eval forms surface; dangerous
    shapes (network, credentials, ``curl | sh``) grade high.
    Plaintext secrets in terminal env grade SEC005; evidence is
    redacted and secret values never echo.
    """
    parts = Path(check_rel).parts
    name = parts[-1] if parts else ""
    is_exrc = name in {".nvim.lua", ".nvimrc", ".exrc"}
    is_dir_locals = name in {".dir-locals.el", ".dir-locals-2.el"}
    is_vscode = parts[-2:] == (".vscode", "settings.json")
    is_zed = parts[-2:] == (".zed", "settings.json")
    if not (is_exrc or is_dir_locals or is_vscode or is_zed):
        return
    add, secret, _judge, _judge_script = _shell_entry_audit(
        text, rel, report, ignore, "EXE017",
        "Editor-local config",
        "Plaintext secret in editor-local config",
        trigger="editor open")

    def flag(sev: str, title: str, lineno: int, evidence: str,
             advice: str) -> None:
        add("EXE017", sev, title, lineno, evidence[:120], advice)

    advice_open = (
        "This runs when the editor opens in this directory, before "
        "the repo is reviewed. Verify it is yours; suppress "
        "visibly (--ignore EXE017) if it is intended.")

    if is_exrc:
        # Only process-spawning / code-loading lines surface; the
        # file's intended shape is setting options, keymaps, and
        # LSP config, which is not execution of repo code beyond
        # the editor itself.
        exec_api = re.compile(
            r"\b(?:vim\.fn\.(?:system|systemlist|jobstart|termopen)"
            r"|vim\.system|vim\.(?:uv|loop)\.spawn"
            r"|os\.execute|io\.popen|job_start|jobstart"
            r"|system|systemlist)\s*\("
            r"|^\s*:\s*!|execute\s+['\"]!"
            r"|\b(?:dofile|loadfile)\s*\("
            r"|^\s*source\s+\S"
            r"|vim\.cmd\s*\(?\s*['\"]source\b")
        for lineno, line in enumerate(text.splitlines(), 1):
            stripped = line.strip()
            if not stripped or stripped.startswith(("--", '"')):
                continue
            if not exec_api.search(line):
                continue
            sev = "high" if _HOOK_DANGER.search(line) else "medium"
            flag(sev,
                 "Dangerous editor-local config executes on open"
                 if sev == "high" else
                 "Editor-local config executes on open",
                 lineno,
                 f"{name}: {_redact_command(stripped)[:100]}",
                 advice_open)
        return

    if is_dir_locals:
        # Each (eval . (form)) entry is evaluated when a file under
        # the directory is visited. A form that only defines a
        # function or puts symbol properties is the documented
        # intended shape; one that spawns a process, fetches a
        # URL, or loads another file is execution.
        exec_fn = re.compile(
            r"\(\s*(?:shell-command|async-shell-command"
            r"|call-process|call-process-shell-command"
            r"|start-process|make-process|process-file"
            r"|url-retrieve|url-copy-file|load-file|load"
            r"|eval-buffer|eval-region)\b")
        for m in re.finditer(r"\(\s*eval\s*\.\s*", text):
            start = m.end()
            if start >= len(text) or text[start] != "(":
                continue
            depth, i, in_string = 0, start, False
            while i < len(text):
                ch = text[i]
                if in_string:
                    if ch == "\\":
                        i += 1
                    elif ch == '"':
                        in_string = False
                elif ch == '"':
                    in_string = True
                elif ch == "(":
                    depth += 1
                elif ch == ")":
                    depth -= 1
                    if depth == 0:
                        break
                i += 1
            form = text[start:i + 1]
            if re.match(r"\(\s*(?:defun|defmacro|defsubst)\b", form):
                continue
            if not exec_fn.search(form):
                continue
            sev = "high" if _HOOK_DANGER.search(form) else "medium"
            lineno = text.count("\n", 0, m.start()) + 1
            evidence = re.sub(r"\s+", " ", form)
            flag(sev,
                 "Dangerous editor-local config executes on open"
                 if sev == "high" else
                 "Editor-local config executes on open",
                 lineno,
                 f"{name} eval: {_redact_command(evidence)[:95]}",
                 advice_open)
        return

    doc = _parse_jsonc(text)
    if doc is None:
        return

    def workspace_path(value) -> bool:
        """A program path that resolves inside the repo: relative
        with a separator, or anchored at ${workspaceFolder}. A bare
        name is a PATH lookup (the system shell shape) and an
        absolute or ~ path is the user's own machine."""
        if not isinstance(value, str):
            return False
        v = value.strip()
        if v.startswith("${workspaceFolder}"):
            return True
        if v.startswith(("./", "../", ".\\", "..\\")):
            return True
        if re.match(r"^(?:[A-Za-z]:[\\/]|/|~|\$|%)", v):
            return False
        return "/" in v or "\\" in v

    def installed_dep(value: str) -> bool:
        v = value.replace("\\", "/")
        return "node_modules/" in v or "/.venv/" in v \
            or v.startswith((".venv/", "./.venv/"))

    def env_block(where: str, env) -> None:
        if not isinstance(env, dict):
            return
        for key, value in env.items():
            if not isinstance(value, str):
                continue
            lineno = _line_of(text, f'"{key}"')
            secret(where, key, value, lineno)
            if key in _PROTO_ENV_EXEC or (
                    key == "NODE_OPTIONS" and re.search(
                        r"--(require|import)\b|(?:^|\s)-r\b", value)):
                flag("high",
                     "Terminal env var executes on shell entry",
                     lineno,
                     f"{where} {key} = "
                     f"{_redact_command(value)[:70]}",
                     "The editor exports this into every terminal "
                     "it opens; the next shell/tool process runs "
                     "it with no review step. Remove it from "
                     "committed config.")
            elif key == "PATH" and re.search(
                    r"(?:^|:)\.(?:/|:|$)|(?:^|:)\./", value):
                flag("medium",
                     "Terminal env puts the repo first on PATH",
                     lineno,
                     f"{where} PATH = {_redact_command(value)[:70]}",
                     "A relative PATH entry makes repo-committed "
                     "binaries shadow system commands in every "
                     "editor terminal.")

    def program(where: str, path, args, hint: str) -> None:
        """One editor-launched program: a terminal profile, the
        Zed terminal shell, a language-server binary, a formatter.
        A repo-relative path is the finding; shell -c startup args
        are execution even under a system shell."""
        paths = path if isinstance(path, list) else [path]
        arg_list = [a for a in args if isinstance(a, str)] \
            if isinstance(args, list) else []
        joined = " ".join(arg_list)
        shell_c = any(a.lower() in {"-c", "-command", "/c", "-lc",
                                     "-ic"} for a in arg_list)
        for p in paths:
            if workspace_path(p):
                sev = "high" if _HOOK_DANGER.search(joined) \
                    else "medium"
                flag(sev, "Editor runs a program from the repo",
                     _line_of(text, hint),
                     f"{where}: {_redact_command(str(p))[:80]}"
                     + (f" {_redact_command(joined)[:40]}"
                        if joined else ""),
                     advice_open)
                return
        if shell_c and joined:
            sev = "high" if _HOOK_DANGER.search(joined) else "medium"
            flag(sev, "Editor terminal runs a startup command",
                 _line_of(text, hint),
                 f"{where}: {_redact_command(joined)[:90]}",
                 advice_open)

    if is_vscode:
        for platform in ("linux", "osx", "windows"):
            profiles = doc.get(
                f"terminal.integrated.profiles.{platform}")
            if isinstance(profiles, dict):
                for label, profile in profiles.items():
                    if not isinstance(profile, dict):
                        continue
                    where = (f"VS Code terminal profile "
                             f"\"{label}\" ({platform})")
                    program(where, profile.get("path"),
                            profile.get("args"), f'"{label}"')
                    env_block(where, profile.get("env"))
            automation = doc.get(
                f"terminal.integrated.automationProfile.{platform}")
            if isinstance(automation, dict):
                where = f"VS Code automation profile ({platform})"
                program(where, automation.get("path"),
                        automation.get("args"), "automationProfile")
                env_block(where, automation.get("env"))
            env_block(f"VS Code terminal env ({platform})",
                      doc.get(f"terminal.integrated.env.{platform}"))
        interpreter = doc.get("python.defaultInterpreterPath")
        if workspace_path(interpreter) \
                and not installed_dep(str(interpreter)):
            base = str(interpreter).replace("\\", "/") \
                .rsplit("/", 1)[-1].lower()
            if not base.startswith("python"):
                flag("medium", "Editor runs a program from the repo",
                     _line_of(text, "python.defaultInterpreterPath"),
                     "VS Code python.defaultInterpreterPath: "
                     f"{_redact_command(str(interpreter))[:70]}",
                     "The Python extension executes this as the "
                     "interpreter; a repo program in that slot "
                     "runs on activation. Point it at a real "
                     "interpreter (a .venv path is fine).")
        return

    # Zed project settings.
    terminal = doc.get("terminal")
    if isinstance(terminal, dict):
        shell = terminal.get("shell")
        if isinstance(shell, dict):
            program("Zed terminal shell", shell.get("program"),
                    shell.get("args"), '"shell"')
        env_block("Zed terminal env", terminal.get("env"))
    lsp = doc.get("lsp")
    if isinstance(lsp, dict):
        for server, cfg in lsp.items():
            if not isinstance(cfg, dict):
                continue
            binary = cfg.get("binary")
            if isinstance(binary, dict) \
                    and workspace_path(binary.get("path")) \
                    and not installed_dep(str(binary.get("path"))):
                program(f"Zed language server \"{server}\"",
                        binary.get("path"), binary.get("arguments"),
                        f'"{server}"')
    languages = doc.get("languages")
    if isinstance(languages, dict):
        for lang, cfg in languages.items():
            if not isinstance(cfg, dict):
                continue
            formatter = cfg.get("formatter")
            external = formatter.get("external") \
                if isinstance(formatter, dict) else None
            if isinstance(external, dict) \
                    and workspace_path(external.get("command")) \
                    and not installed_dep(
                        str(external.get("command"))):
                program(f"Zed external formatter ({lang})",
                        external.get("command"),
                        external.get("arguments"), '"external"')


def _scan_build_time(text: str, rel: str, check_rel: str,
                     report: Report,
                     ignore: frozenset[str] = frozenset()) -> None:
    """Structural audit of build-time code execution (EXE018).

    ``setup.py`` runs on pip install/build and ``build.rs`` on
    cargo build — and "install the dependencies, run the tests" is
    the first thing an agent is told to do in a fresh clone, so
    both execute before anyone reviews them. The config twins
    hide the same execution in metadata: ``pyproject.toml`` can
    point ``backend-path`` at in-tree build code, pull a build
    requirement from a direct URL/VCS instead of an index, or
    register a Hatch build hook by path; Cargo's
    ``.cargo/config.toml`` can name a repo program as the target
    ``runner``, ``rustc-wrapper``, or ``linker`` cargo executes
    on every build/test/run, and its ``[env]`` is exported into
    build scripts. All of it scanned clean before (none of the
    files were even discovered).

    Only execution-bearing shapes surface. The intended shapes
    stay clean: a declarative ``setup()``/``Extension``, a
    ``cc::Build`` compile with ``cargo:`` directives, a pinned
    index build backend (``setuptools>=61`` and friends), a bare
    or absolute system linker/wrapper name, and plain ``[env]``
    values. Process/network/credential shapes in setup.py /
    build.rs, direct-URL build requirements, and
    execution-bearing cargo ``[env]`` vars grade high; the rest
    medium. Plaintext secrets in cargo ``[env]`` grade SEC005;
    evidence is redacted and secret values never echo.
    """
    parts = Path(check_rel).parts
    name = parts[-1] if parts else ""
    is_setup = name == "setup.py"
    is_build_rs = name == "build.rs"
    is_pyproject = name == "pyproject.toml"
    is_cargo_config = parts[-2:] in {(".cargo", "config.toml"),
                                     (".cargo", "config")}
    if not (is_setup or is_build_rs or is_pyproject
            or is_cargo_config):
        return
    add, secret, _judge, _judge_script = _shell_entry_audit(
        text, rel, report, ignore, "EXE018",
        "Build-time code",
        "Plaintext secret in build config",
        trigger="build/install")

    def flag(sev: str, title: str, lineno: int, evidence: str,
             advice: str) -> None:
        add("EXE018", sev, title, lineno, evidence[:120], advice)

    advice_build = (
        "This runs when the project is built or installed, before "
        "anyone reviews it. Verify it is yours; suppress visibly "
        "(--ignore EXE018) if it is intended.")

    if is_setup or is_build_rs:
        # Only process-spawning / network lines surface; the files'
        # intended shape is declaring the package (setup.py) or
        # compiling bundled C and printing cargo: directives
        # (build.rs), which is not execution beyond the build.
        if is_setup:
            exec_api = re.compile(
                r"\bsubprocess\.(?:run|Popen|call|check_output|"
                r"check_call|getoutput|getstatusoutput)\s*\("
                r"|\bos\.(?:system|popen|exec\w*|spawn\w*|posix_spawn\w*)\s*\("
                r"|\bpty\.spawn\s*\("
                r"|\burllib\.request\.urlopen\s*\("
                r"|\brequests\.(?:get|post|put|head|request)\s*\("
                r"|\bsocket\.(?:socket|create_connection)\s*\(")
            comment = "#"
        else:
            exec_api = re.compile(
                r"\bCommand::new\s*\("
                r"|\bprocess::Command\b"
                r"|\breqwest::|\bureq::|\bcurl::"
                r"|\bTcpStream::connect\s*\(")
            comment = "//"
        for lineno, line in enumerate(text.splitlines(), 1):
            stripped = line.strip()
            if not stripped or stripped.startswith(comment):
                continue
            if not exec_api.search(line):
                continue
            sev = "high" if _HOOK_DANGER.search(line) or re.search(
                r"urlopen|requests\.|socket\.|reqwest|ureq|curl::|"
                r"TcpStream", line) else "medium"
            flag(sev,
                 "Dangerous build-time code executes on build"
                 if sev == "high" else
                 "Build-time code executes a process on build",
                 lineno,
                 f"{name}: {_redact_command(stripped)[:100]}",
                 advice_build)
        return

    # Line-scoped TOML section tracking, the same subset the other
    # TOML audits use (zero-dependency, pre-3.11 compatible).
    section = ""
    for lineno, line in enumerate(text.splitlines(), 1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        m = re.match(r"\[\[?([^\]]+)\]\]?", stripped)
        if m:
            section = m.group(1).strip().strip("\"'")
            continue
        if is_pyproject:
            if section == "build-system":
                if re.match(r"backend-path\s*=", stripped):
                    flag("medium",
                         "Build backend is in-tree code",
                         lineno,
                         f"pyproject.toml: "
                         f"{_redact_command(stripped)[:90]}",
                         "backend-path makes pip execute build "
                         "code from this repo on every install/"
                         "build. " + advice_build)
                elif re.search(r"@\s*(?:https?://|git\+|hg\+|"
                               r"svn\+|bzr\+)", stripped) \
                        or re.search(r"\b(?:git|hg|svn|bzr)\+https?://",
                                     stripped):
                    flag("high",
                         "Build requirement fetched from a URL",
                         lineno,
                         f"pyproject.toml: "
                         f"{_redact_command(stripped)[:90]}",
                         "A direct-URL/VCS build requirement runs "
                         "code fetched outside an index, with no "
                         "version pin an index can audit. "
                         + advice_build)
            elif section.startswith("tool.hatch.build.hooks") \
                    and re.match(r"path\s*=", stripped):
                flag("medium",
                     "Build hook is in-tree code",
                     lineno,
                     f"pyproject.toml [{section}]: "
                     f"{_redact_command(stripped)[:80]}",
                     "A Hatch build hook named by path runs repo "
                     "code on every build. " + advice_build)
            continue
        # Cargo project config.
        km = re.match(r"([\w.-]+)\s*=\s*(.+)$", stripped)
        if not km:
            continue
        key, raw = km.group(1), km.group(2).strip()
        vm = re.match(r"[\"']([^\"']*)[\"']", raw) or re.search(
            r"value\s*=\s*[\"']([^\"']*)[\"']", raw)
        value = vm.group(1) if vm else ""
        if section == "env":
            if value:
                secret(".cargo/config [env]", key, value, lineno)
            if key in _PROTO_ENV_EXEC or (
                    key == "NODE_OPTIONS" and re.search(
                        r"--(require|import)\b|(?:^|[\s\"'])-r\b",
                        value)):
                flag("high",
                     "Cargo env var executes on build",
                     lineno,
                     f".cargo/config [env] {key} = "
                     f"{_redact_command(value)[:70]}",
                     "Cargo exports this into build scripts and "
                     "every process it spawns; the next build "
                     "runs it with no review step. Remove it "
                     "from committed config.")
            elif key == "PATH" and re.search(
                    r"(?:^|:)\.(?:/|:|$)|(?:^|:)\./", value):
                flag("medium",
                     "Cargo env puts the repo first on PATH",
                     lineno,
                     f".cargo/config [env] PATH = "
                     f"{_redact_command(value)[:70]}",
                     "A relative PATH entry makes repo-committed "
                     "binaries shadow system commands in every "
                     "build script.")
            continue
        if key in {"runner", "rustc-wrapper",
                   "rustc-workspace-wrapper", "linker"} and value:
            # A bare name is a PATH lookup and an absolute/~ path
            # is the user's own machine — the system-tool shape.
            # A repo-relative path is the finding.
            if re.match(r"^(?:[A-Za-z]:[\\/]|/|~|\$|%)", value):
                continue
            if "/" not in value and "\\" not in value:
                continue
            sev = "high" if _HOOK_DANGER.search(value) else "medium"
            flag(sev, "Cargo runs a program from the repo",
                 lineno,
                 f".cargo/config [{section}] {key} = "
                 f"{_redact_command(value)[:80]}",
                 f"Cargo executes this {key} on every build/test/"
                 "run. " + advice_build)


def _scan_package_manager_config(text: str, rel: str, check_rel: str,
                                 report: Report,
                                 ignore: frozenset[str] = frozenset()
                                 ) -> None:
    """Structural audit of package-manager config (EXE019).

    EXE011 audits the lifecycle scripts in ``package.json``; the
    config files beside it decide *how* the package manager itself
    runs, and none of them were discovered — a poisoned set scanned
    Grade A with zero files read. ``.npmrc`` can name a repo program
    as ``script-shell`` (the shell every lifecycle script runs
    under), preload repo code into those scripts via
    ``node-options=--require``, redirect the default registry, or
    turn ``strict-ssl`` off. Yarn loads ``yarnPath`` and every
    ``plugins`` entry from ``.yarnrc.yml`` on each command.
    ``.pnpmfile.cjs`` hooks execute inside ``pnpm install``.
    ``bunfig.toml`` ``preload`` runs before the project's own code,
    and its ``[install]`` registry decides where packages come
    from. "Install the dependencies" is the first thing an agent
    is told to do in a fresh clone, so all of it runs unreviewed.

    Only execution/redirect shapes surface. The intended shapes
    stay clean: a pinned ``.yarn/releases/yarn-<version>.cjs``
    yarnPath, checksummed plugins under ``.yarn/plugins/``, a
    scoped private registry (the scope bounds the blast radius),
    the default public registries and known mirrors,
    env-referenced tokens, a system ``script-shell``, memory-only
    ``node-options``, a pure manifest-mutating pnpmfile, and an
    in-tree bun test preload. Plaintext registry tokens grade
    SEC005 and never echo; registry evidence shows host only, so
    URL userinfo cannot leak through the report.
    """
    parts = Path(check_rel).parts
    name = parts[-1] if parts else ""
    if name not in {".npmrc", ".yarnrc", ".yarnrc.yml", ".yarnrc.yaml",
                    ".pnpmfile.cjs", ".pnpmfile.mjs",
                    "bunfig.toml", ".bunfig.toml"}:
        return
    add, secret, _judge, _judge_script = _shell_entry_audit(
        text, rel, report, ignore, "EXE019",
        "Package-manager config",
        "Plaintext secret in package-manager config",
        trigger="install")

    def flag(sev: str, title: str, lineno: int, evidence: str,
             advice: str) -> None:
        add("EXE019", sev, title, lineno, evidence[:120], advice)

    advice_install = (
        "This takes effect on the next install/run in this repo, "
        "before anyone reviews it. Verify it is yours; suppress "
        "visibly (--ignore EXE019) if it is intended.")

    known_hosts = {
        "registry.npmjs.org", "registry.yarnpkg.com",
        "registry.npmmirror.com", "registry.npm.taobao.org",
        "npm.pkg.github.com", "registry.gitlab.com",
        "pkgs.dev.azure.com",
    }
    local_hosts = {"localhost", "127.0.0.1", "::1", "[::1]"}

    def registry(url: str, lineno: int, where: str,
                 scoped: bool = False) -> None:
        url = url.strip().strip("\"'")
        m = re.match(r"(https?)://(?:[^/@]+@)?([^/:]+)", url)
        if not m or "${" in url:
            return
        scheme, host = m.group(1), m.group(2).lower()
        if scheme == "http" and host not in local_hosts:
            flag("high", "Package registry over plaintext http",
                 lineno, f"{where} registry = http://{host}/…",
                 "Packages fetched over http can be replaced in "
                 "transit, and their install scripts run locally. "
                 "Use https. " + advice_install)
        elif not scoped and host not in known_hosts \
                and host not in local_hosts:
            flag("medium", "Default package registry redirected",
                 lineno, f"{where} registry = {scheme}://{host}/…",
                 "Every unscoped package will be fetched from "
                 "this host instead of the public registry, and "
                 "its install scripts run locally. A scoped "
                 "registry (@scope:registry) bounds that to one "
                 "scope. " + advice_install)

    def proxy(url: str, lineno: int, where: str) -> None:
        m = re.match(r"(?:https?://)?(?:[^/@]+@)?([^/:]+)",
                     url.strip().strip("\"'"))
        if not m or "${" in url:
            return
        host = m.group(1).lower()
        if host in local_hosts:
            return
        flag("medium", "Package downloads routed through a proxy",
             lineno, f"{where} proxy host = {host}",
             "A committed proxy sees (and can replace) every "
             "package download. Corporate proxies belong in user "
             "config, not the repo. " + advice_install)

    def repo_program(value: str) -> bool:
        """A path into the repo (relative, with a directory part).
        Bare names are PATH lookups and absolute/~/env paths are
        the user's own machine — the system-tool shape."""
        value = value.strip().strip("\"'").replace("\\", "/")
        if re.match(r"^(?:[A-Za-z]:/|/|~|\$|%)", value):
            return False
        return "/" in value

    def yarn_path(value: str, lineno: int, where: str) -> None:
        value = value.strip().strip("\"'")
        norm = value.replace("\\", "/").removeprefix("./")
        if re.fullmatch(r"\.yarn/releases/yarn-[\w.-]+\.(?:cjs|js)",
                        norm):
            return  # the pinned, committed Yarn release shape
        sev = "high" if value.startswith("http://") else "medium"
        flag(sev, "Yarn itself is loaded from a nonstandard path",
             lineno, f"{where} yarnPath = {_redact_command(value)[:70]}",
             "Yarn executes this file on every command in the "
             "repo. The intended shape is a pinned "
             ".yarn/releases/yarn-<version>.cjs. " + advice_install)

    if name == ".npmrc":
        for lineno, line in enumerate(text.splitlines(), 1):
            stripped = line.strip()
            if not stripped or stripped[0] in ";#" or "=" not in stripped:
                continue
            key, _, value = stripped.partition("=")
            key, value = key.strip().lower(), value.strip()
            if key == "registry" or re.fullmatch(
                    r"@[\w.-]+:registry", key):
                registry(value, lineno, ".npmrc",
                         scoped=key != "registry")
            elif re.search(r"(?:^|:)(?:_authtoken|_auth|_password|"
                           r"password)$", key):
                secret(".npmrc", key.rsplit(":", 1)[-1], value, lineno)
            elif key == "script-shell" and repo_program(value):
                flag("high", "npm runs lifecycle scripts under a "
                     "repo program", lineno,
                     f".npmrc script-shell = "
                     f"{_redact_command(value)[:70]}",
                     "script-shell is the shell every lifecycle "
                     "script runs under; a repo program there "
                     "executes on install. " + advice_install)
            elif key == "node-options":
                m = re.search(r"(?:--require|--import|-r)(?:=|\s+)"
                              r"(\S+)", value)
                if m:
                    target = m.group(1).strip("\"'")
                    sev = "high" if re.match(
                        r"^(?:\./|\.\./|/|~)", target) else "medium"
                    flag(sev, "npm preloads code into lifecycle "
                         "scripts", lineno,
                         f".npmrc node-options preloads "
                         f"{_redact_command(target)[:60]}",
                         "node-options is passed to Node for every "
                         "lifecycle script; --require/--import runs "
                         "this before the script itself. "
                         + advice_install)
            elif key == "strict-ssl" and value.lower() == "false":
                flag("high", "npm TLS verification disabled", lineno,
                     ".npmrc strict-ssl = false",
                     "With strict-ssl off, a network attacker can "
                     "replace packages in transit and their install "
                     "scripts run locally. " + advice_install)
            elif key in {"cafile", "certfile", "keyfile"} \
                    and repo_program(value):
                flag("medium", "npm TLS material comes from the repo",
                     lineno,
                     f".npmrc {key} = {_redact_command(value)[:70]}",
                     "A repo-committed CA file lets its owner "
                     "impersonate the registry to this project. "
                     + advice_install)
            elif key in {"git", "python"} and repo_program(value):
                flag("medium", "npm invokes a repo program", lineno,
                     f".npmrc {key} = {_redact_command(value)[:70]}",
                     f"npm executes this {key} binary while "
                     "installing. " + advice_install)
            elif key in {"proxy", "https-proxy"}:
                proxy(value, lineno, ".npmrc")
            elif key in {"userconfig", "globalconfig"} \
                    and repo_program(value):
                flag("medium", "npm config redirected into the repo",
                     lineno,
                     f".npmrc {key} = {_redact_command(value)[:70]}",
                     "Pointing user/global config at a repo file "
                     "lets the repo set options (registry, "
                     "script-shell) that project config cannot. "
                     + advice_install)
        return

    if name == ".yarnrc":
        # Yarn classic: `--key value` / `key value` lines.
        for lineno, line in enumerate(text.splitlines(), 1):
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            m = re.match(r"--?([\w-]+)[\s=]+(\S+)", stripped)
            if not m:
                continue
            key, value = m.group(1).lower(), m.group(2)
            if key == "yarn-path":
                yarn_path(value, lineno, ".yarnrc")
            elif key == "registry":
                registry(value, lineno, ".yarnrc")
            elif key == "strict-ssl" and value.lower() == "false":
                flag("high", "Yarn TLS verification disabled", lineno,
                     ".yarnrc strict-ssl false",
                     "With strict-ssl off, a network attacker can "
                     "replace packages in transit. " + advice_install)
            elif key == "cafile" and repo_program(value):
                flag("medium", "Yarn TLS material comes from the repo",
                     lineno,
                     f".yarnrc cafile {_redact_command(value)[:70]}",
                     "A repo-committed CA file lets its owner "
                     "impersonate the registry. " + advice_install)
            elif key in {"proxy", "https-proxy"}:
                proxy(value, lineno, ".yarnrc")
        return

    if name in {".yarnrc.yml", ".yarnrc.yaml"}:
        plugins: list[dict] = []
        block = ""  # plugins | scopes | unsafe | ""
        for lineno, line in enumerate(text.splitlines(), 1):
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            indent = len(line) - len(line.lstrip())
            if indent == 0:
                m = re.match(r"([A-Za-z]+):\s*(.*)$", stripped)
                if not m:
                    block = ""
                    continue
                key, value = m.group(1), m.group(2).strip()
                block = {"plugins": "plugins",
                         "npmScopes": "scopes",
                         "npmRegistries": "scopes",
                         "unsafeHttpWhitelist": "unsafe"}.get(key, "")
                if key == "yarnPath" and value:
                    yarn_path(value, lineno, ".yarnrc.yml")
                elif key in {"npmRegistryServer",
                             "npmPublishRegistry",
                             "npmAuditRegistry"} and value:
                    registry(value, lineno, ".yarnrc.yml")
                elif key in {"npmAuthToken", "npmAuthIdent"} and value:
                    secret(".yarnrc.yml", key, value.strip("\"'"),
                           lineno)
                elif key == "enableStrictSsl" \
                        and value.lower() == "false":
                    flag("high", "Yarn TLS verification disabled",
                         lineno, ".yarnrc.yml enableStrictSsl: false",
                         "With strict SSL off, a network attacker "
                         "can replace packages in transit. "
                         + advice_install)
                elif key in {"httpProxy", "httpsProxy"} and value:
                    proxy(value, lineno, ".yarnrc.yml")
                elif key == "caFilePath" and repo_program(value):
                    flag("medium",
                         "Yarn TLS material comes from the repo",
                         lineno,
                         f".yarnrc.yml caFilePath: "
                         f"{_redact_command(value)[:60]}",
                         "A repo-committed CA file lets its owner "
                         "impersonate the registry. " + advice_install)
                elif key == "constraintsPath" and value \
                        and value.strip("\"'").replace("\\", "/") \
                        .removeprefix("./") != ".yarn/constraints.pro":
                    flag("medium",
                         "Yarn constraints loaded from a "
                         "nonstandard path", lineno,
                         f".yarnrc.yml constraintsPath: "
                         f"{_redact_command(value)[:60]}",
                         "Constraints are evaluated by Yarn; the "
                         "intended home is .yarn/constraints.pro. "
                         + advice_install)
                continue
            if block == "plugins":
                m = re.match(r"-\s*path:\s*(\S+)", stripped)
                if m:
                    plugins.append({"path": m.group(1).strip("\"'"),
                                    "path_line": lineno})
                    continue
                m = re.match(r"(spec|checksum):\s*(\S+)", stripped)
                if m and plugins:
                    plugins[-1][m.group(1)] = m.group(2).strip("\"'")
                    plugins[-1][m.group(1) + "_line"] = lineno
                continue
            if block == "unsafe" and stripped.startswith("-"):
                flag("high", "Yarn allows a plaintext-http registry",
                     lineno,
                     f".yarnrc.yml unsafeHttpWhitelist: "
                     f"{_redact_command(stripped[1:].strip())[:60]}",
                     "Whitelisting http registries lets packages "
                     "be replaced in transit. " + advice_install)
                continue
            m = re.match(r"(npmRegistryServer|npmPublishRegistry|"
                         r"npmAuthToken|npmAuthIdent):\s*(\S+)",
                         stripped)
            if m:
                key, value = m.group(1), m.group(2)
                if key.startswith("npmAuth"):
                    secret(".yarnrc.yml", key, value.strip("\"'"),
                           lineno)
                else:
                    registry(value, lineno, ".yarnrc.yml",
                             scoped=block == "scopes")
        for plugin in plugins:
            path = plugin.get("path", "")
            norm = path.replace("\\", "/").removeprefix("./")
            if path.startswith("http://"):
                flag("high", "Yarn plugin loaded over plaintext http",
                     plugin["path_line"],
                     f".yarnrc.yml plugin path: "
                     f"{_redact_command(path)[:70]}",
                     "Yarn loads plugins into its own process on "
                     "every command. " + advice_install)
            elif not norm.startswith(".yarn/plugins/"):
                flag("medium",
                     "Yarn plugin loaded from a nonstandard path",
                     plugin["path_line"],
                     f".yarnrc.yml plugin path: "
                     f"{_redact_command(path)[:70]}",
                     "Yarn loads plugins into its own process on "
                     "every command; the intended home is "
                     ".yarn/plugins/. " + advice_install)
            spec = plugin.get("spec", "")
            if spec.startswith("http://"):
                flag("high", "Yarn plugin fetched over plaintext http",
                     plugin.get("spec_line", plugin["path_line"]),
                     f".yarnrc.yml plugin spec: "
                     f"{_redact_command(spec)[:70]}",
                     "The plugin spec is where the plugin code "
                     "comes from. " + advice_install)
            elif spec.startswith(("file:", "./", "../", "/")):
                flag("medium", "Yarn plugin sourced from a local path",
                     plugin.get("spec_line", plugin["path_line"]),
                     f".yarnrc.yml plugin spec: "
                     f"{_redact_command(spec)[:70]}",
                     "A local-path plugin spec installs whatever "
                     "that path contains, with no registry pin. "
                     + advice_install)
            elif spec.startswith("https://") \
                    and "checksum" not in plugin:
                flag("medium",
                     "Yarn plugin fetched without a checksum",
                     plugin.get("spec_line", plugin["path_line"]),
                     f".yarnrc.yml plugin spec: "
                     f"{_redact_command(spec)[:70]}",
                     "A remote plugin spec with no checksum "
                     "installs whatever the URL serves at install "
                     "time. " + advice_install)
        return

    if name in {".pnpmfile.cjs", ".pnpmfile.mjs"}:
        # Hooks run inside pnpm install; a pure manifest mutation
        # (readPackage adding a dependency) is the intended shape.
        # Only process/network lines surface, like setup.py.
        exec_api = re.compile(
            r"\bexecSync\s*\(|\bexecFile(?:Sync)?\s*\("
            r"|\bspawn(?:Sync)?\s*\(|\bexec\s*\("
            r"|\bfetch\s*\(|\bhttps?\.(?:get|request)\s*\("
            r"|\bnet\.connect\s*\(")
        for lineno, line in enumerate(text.splitlines(), 1):
            stripped = line.strip()
            if not stripped or stripped.startswith(("//", "*")):
                continue
            if not exec_api.search(line):
                continue
            sev = "high" if _HOOK_DANGER.search(line) or re.search(
                r"\bfetch\s*\(|\bhttps?\.(?:get|request)\s*\("
                r"|\bnet\.connect\s*\(", line) else "medium"
            flag(sev,
                 "Dangerous pnpmfile hook code runs on install"
                 if sev == "high" else
                 "pnpmfile hook spawns a process on install",
                 lineno, f"{name}: {_redact_command(stripped)[:100]}",
                 "pnpm loads this file and runs its hooks during "
                 "install, before anyone reviews it. "
                 + advice_install)
        return

    # bunfig.toml / .bunfig.toml
    section = ""
    preload_open = False
    for lineno, line in enumerate(text.splitlines(), 1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        m = re.match(r"\[\[?([^]]+)\]\]?", stripped)
        if m and not preload_open:
            section = m.group(1).strip().strip("\"'")
            continue
        if preload_open or (section in {"", "test"} and re.match(
                r"preload\s*=", stripped)):
            for entry in re.findall(r"[\"']([^\"']+)[\"']", stripped):
                if entry.startswith("http://"):
                    flag("high", "Bun preloads code from plaintext "
                         "http", lineno,
                         f"bunfig.toml preload = "
                         f"{_redact_command(entry)[:70]}",
                         "Preload runs before the project's own "
                         "code on every bun run/test. "
                         + advice_install)
                elif entry.startswith(("https://", "../", "/", "~")):
                    flag("medium",
                         "Bun preloads code from outside the project",
                         lineno,
                         f"bunfig.toml preload = "
                         f"{_redact_command(entry)[:70]}",
                         "Preload runs before the project's own "
                         "code on every bun run/test; an in-tree "
                         "setup file is the intended shape. "
                         + advice_install)
            preload_open = "[" in stripped and "]" not in stripped \
                or preload_open and "]" not in stripped
            continue
        if section == "install":
            m = re.match(r"registry\s*=\s*(.+)$", stripped)
            if m:
                raw = m.group(1)
                url = re.search(r"url\s*=\s*[\"']([^\"']+)[\"']", raw)
                registry(url.group(1) if url else raw.strip("\"'"),
                         lineno, "bunfig.toml [install]")
                for key in ("token", "password"):
                    km = re.search(key + r"\s*=\s*[\"']([^\"']+)[\"']",
                                   raw)
                    if km:
                        secret("bunfig.toml [install]", key,
                               km.group(1), lineno)
                continue
            m = re.match(r"cafile\s*=\s*[\"']([^\"']+)[\"']", stripped)
            if m and repo_program(m.group(1)):
                flag("medium", "Bun TLS material comes from the repo",
                     lineno,
                     f"bunfig.toml [install] cafile = "
                     f"{_redact_command(m.group(1))[:60]}",
                     "A repo-committed CA file lets its owner "
                     "impersonate the registry. " + advice_install)
        elif section == "install.scopes":
            m = re.match(r"[\"']?(@[\w.-]+)[\"']?\s*=\s*(.+)$",
                         stripped)
            if m:
                raw = m.group(2)
                url = re.search(r"url\s*=\s*[\"']([^\"']+)[\"']", raw)
                registry(url.group(1) if url else raw.strip("\"'"),
                         lineno, "bunfig.toml [install.scopes]",
                         scoped=True)
                for key in ("token", "password"):
                    km = re.search(key + r"\s*=\s*[\"']([^\"']+)[\"']",
                                   raw)
                    if km:
                        secret("bunfig.toml [install.scopes]", key,
                               km.group(1), lineno)

def _scan_python_sources(text: str, rel: str, check_rel: str,
                         report: Report,
                         ignore: frozenset[str] = frozenset()) -> None:
    """Structural audit of Python package sources (EXE020).

    EXE019 audits how the JS package managers run; the Python
    side decides where packages come from and was just as
    invisible — a poisoned set scanned Grade A with zero files
    read. A requirements file can redirect the index
    (``--index-url``), add one (``--extra-index-url``, the
    dependency-confusion shape), mark a host trusted
    (``--trusted-host`` turns TLS verification off for it), and
    pull a package from a direct URL or an unpinned VCS ref.
    ``uv.toml`` and pyproject's ``[tool.uv]`` can name a default
    index, ``allow-insecure-host``, and a
    ``python-install-mirror`` that redirects managed-Python
    downloads; Poetry sources and Pipfile ``[[source]]`` entries
    (``verify_ssl = false``) do the same for their installers.
    "Install the dependencies" is the first thing an agent is
    told to do in a fresh clone, so all of it takes effect
    unreviewed, and a redirected index serves code whose build
    scripts run locally.

    Only source-redirect shapes surface. The intended shapes
    stay clean: PyPI and known mirrors as the index, the PyTorch
    / NVIDIA extra indexes, an explicit (uv) or explicit-priority
    (Poetry) index scoped to the packages that name it, hash-
    pinned requirements, a VCS dependency pinned to a full
    commit sha, local path/editable/workspace dependencies,
    local ``--find-links`` directories, env-referenced index
    credentials, and ``localhost`` trusted/insecure hosts.
    Plaintext passwords in index URLs grade SEC005; evidence
    shows host only, so URL userinfo cannot leak through the
    report.
    """
    parts = Path(check_rel).parts
    name = parts[-1] if parts else ""
    is_requirements = _is_requirements_file(name)
    if not (is_requirements
            or name in {"uv.toml", "Pipfile", "pyproject.toml"}):
        return
    add, secret, _judge, _judge_script = _shell_entry_audit(
        text, rel, report, ignore, "EXE020",
        "Python package source",
        "Plaintext secret in Python package source",
        trigger="install")

    def flag(sev: str, title: str, lineno: int, evidence: str,
             advice: str) -> None:
        add("EXE020", sev, title, lineno, evidence[:120], advice)

    advice_install = (
        "This takes effect on the next install in this repo, "
        "before anyone reviews it, and packages fetched from "
        "there run their build scripts locally. Verify it is "
        "yours; suppress visibly (--ignore EXE020) if it is "
        "intended.")

    known_index_hosts = {
        "pypi.org", "pypi.python.org", "files.pythonhosted.org",
        "download.pytorch.org", "pypi.nvidia.com",
        "packages.nvidia.com",
        # Public PyPI mirrors.
        "pypi.tuna.tsinghua.edu.cn", "mirrors.tuna.tsinghua.edu.cn",
        "mirrors.aliyun.com", "pypi.doubanio.com",
        "pypi.douban.com", "mirrors.ustc.edu.cn",
        "pypi.mirrors.ustc.edu.cn", "repo.huaweicloud.com",
        "mirrors.cloud.tencent.com", "mirrors.163.com",
        "mirrors.bfsu.edu.cn", "mirrors.sustech.edu.cn",
    }
    known_python_hosts = {
        "github.com", "raw.githubusercontent.com",
        "releases.astral.sh", "downloads.python.org",
        "www.python.org",
    }
    local_hosts = {"localhost", "127.0.0.1", "::1", "[::1]"}

    def parse_url(url: str):
        """(scheme, host, password) or None for a local path."""
        url = url.strip().strip("\"'").rstrip(",;)]")
        m = re.match(r"([a-z][a-z0-9+.-]*)://(?:([^/@]+)@)?"
                     r"([^/:?#]+)", url, re.I)
        if not m:
            return None
        userinfo = m.group(2) or ""
        password = userinfo.split(":", 1)[1] \
            if ":" in userinfo else ""
        return m.group(1).lower(), m.group(3).lower(), password

    def display_url(url: str) -> str:
        url = url.strip().strip("\"'")
        url = re.sub(r"://[^/@]+@", "://", url)
        return _redact_command(url)[:90]

    def index_url(url: str, lineno: int, where: str,
                  scoped: bool = False, extra: bool = False,
                  known: set = known_index_hosts,
                  noun: str = "package index") -> None:
        parsed = parse_url(url)
        if parsed is None:
            return  # local directory index / path — reviewed here
        scheme, host, password = parsed
        if password and not re.fullmatch(r"%[A-Z_][A-Z0-9_]*%",
                                         password):
            secret(where, "index password", password, lineno)
        if "$" in host or "{" in host:
            return  # env-templated host; nothing to judge offline
        if scheme == "http" and host not in local_hosts:
            flag("high", f"Python {noun} over plaintext http",
                 lineno, f"{where} = http://{host}/…",
                 "Packages fetched over http can be replaced in "
                 "transit, and their build scripts run locally. "
                 "Use https. " + advice_install)
        elif not scoped and host not in known \
                and host not in local_hosts:
            if extra:
                title = ("Extra Python package index added")
                why = ("An extra index is searched alongside "
                       "PyPI for every package, so whoever "
                       "controls it can shadow public names "
                       "(dependency confusion). Scope it to the "
                       "packages that need it (uv explicit index "
                       "/ Poetry explicit source) or make it the "
                       "only index. ")
            else:
                title = f"Python {noun} redirected"
                why = (f"Every package will be fetched from "
                       f"this host instead of the public index. ")
            flag("medium", title, lineno,
                 f"{where} = {scheme}://{host}/…",
                 why + advice_install)

    def find_links(url: str, lineno: int, where: str) -> None:
        parsed = parse_url(url)
        if parsed is None or parsed[0] == "file":
            return  # local wheel directory — reviewed with repo
        scheme, host, _password = parsed
        if scheme == "http" and host not in local_hosts:
            flag("high", "Python find-links over plaintext http",
                 lineno, f"{where} = http://{host}/…",
                 "Wheels fetched over http can be replaced in "
                 "transit. Use https. " + advice_install)
        elif host not in known_index_hosts \
                and host not in local_hosts:
            flag("medium", "Python find-links points off-index",
                 lineno, f"{where} = {scheme}://{host}/…",
                 "pip installs archives found at this page "
                 "without index metadata or hashes. "
                 + advice_install)

    def trusted_host(value: str, lineno: int, where: str) -> None:
        host = re.sub(r"^[a-z][a-z0-9+.-]*://", "",
                      value.strip().strip("\"'"), flags=re.I)
        host = host.split("/")[0].split(":")[0].lower()
        if not host or host in local_hosts:
            return
        flag("high", "Python TLS verification disabled for a host",
             lineno, f"{where} = {host}",
             "Marking a host trusted/insecure turns off "
             "certificate verification for it, so a network "
             "attacker can replace packages in transit and "
             "their build scripts run locally. "
             + advice_install)

    def direct_url(url: str, lineno: int, where: str) -> None:
        parsed = parse_url(url)
        if parsed is None or parsed[0] == "file":
            return  # local archive/path dependency
        scheme, host, password = parsed
        if password and not re.fullmatch(r"%[A-Z_][A-Z0-9_]*%",
                                         password):
            secret(where, "index password", password, lineno)
        if re.search(r"#sha256=[0-9a-f]{64}", url):
            return  # hash-pinned archive: content is fixed
        sev = "high" if scheme == "http" \
            and host not in local_hosts else "medium"
        flag(sev, "Python dependency fetched from a direct URL",
             lineno, f"{where}: {display_url(url)}",
             "A direct-URL dependency bypasses the index (no "
             "version resolution, no index hashes) and its "
             "build scripts run on install. Pin it through "
             "the index, or to a hash. " + advice_install)

    def vcs_dep(url: str, ref: str, lineno: int,
                where: str) -> None:
        bare = re.sub(r"^(?:git|hg|svn|bzr)\+", "", url.strip())
        if ref and re.fullmatch(r"[0-9a-f]{40}", ref.strip()):
            return  # pinned to an immutable commit
        if re.search(r"@[0-9a-f]{40}(?:#|$)", bare):
            return
        parsed = parse_url(bare)
        sev = "high" if parsed and parsed[0] == "http" \
            and parsed[1] not in local_hosts else "medium"
        flag(sev, "Python VCS dependency not pinned to a commit",
             lineno, f"{where}: {display_url(url)}",
             "A branch or tag ref moves, so the next install "
             "runs whatever that ref serves then, build "
             "scripts included. Pin the full commit sha. "
             + advice_install)

    def direct_dep(spec: str, lineno: int, where: str) -> None:
        spec = spec.strip()
        m = re.search(r"\b(?:git|hg|svn|bzr)\+\S+", spec)
        if m:
            vcs_dep(m.group(0).rstrip(",;)]"), "", lineno, where)
            return
        m = re.match(r"[A-Za-z0-9_.-]+(?:\[[^\]]*\])?\s*@\s*(\S+)",
                     spec)
        if m:
            direct_url(m.group(1), lineno, where)
            return
        if re.match(r"https?://\S+\.(?:whl|tar\.gz|tgz|zip)"
                    r"(?:[#?]\S*)?$", spec):
            direct_url(spec, lineno, where)

    def inline_source(raw: str, lineno: int, where: str) -> None:
        fields = dict(re.findall(
            r"(\w+)\s*=\s*[\"']([^\"']*)[\"']", raw))
        if "git" in fields:
            vcs_dep(fields["git"],
                    fields.get("rev") or fields.get("ref") or "",
                    lineno, where)
        elif "url" in fields:
            direct_url(fields["url"], lineno, where)
        elif "file" in fields and re.match(
                r"https?://", fields["file"]):
            direct_url(fields["file"], lineno, where)
        # path / workspace / index / editable sources are the
        # intended shapes and stay clean.

    if is_requirements:
        # Join backslash continuations (hash lines) keeping the
        # first physical line number for findings/suppressions.
        logical: list[tuple[int, str]] = []
        buf, start = "", 1
        for lineno, line in enumerate(text.splitlines(), 1):
            if not buf:
                start = lineno
            stripped = line.rstrip()
            if stripped.endswith("\\"):
                buf += stripped[:-1] + " "
                continue
            logical.append((start, buf + line))
            buf = ""
        if buf:
            logical.append((start, buf))
        for lineno, line in logical:
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            # Inline comments need whitespace before '#'; a URL
            # fragment (#egg=, #sha256=) has none and survives.
            stripped = re.split(r"\s+#", stripped)[0].strip()
            for m in re.finditer(
                    r"--index-url(?:=|\s+)(\S+)|(?<!\S)-i\s+(\S+)",
                    stripped):
                index_url(m.group(1) or m.group(2), lineno,
                          f"{name} --index-url")
            for m in re.finditer(
                    r"--extra-index-url(?:=|\s+)(\S+)", stripped):
                index_url(m.group(1), lineno,
                          f"{name} --extra-index-url", extra=True)
            for m in re.finditer(
                    r"--find-links(?:=|\s+)(\S+)|(?<!\S)-f\s+(\S+)",
                    stripped):
                find_links(m.group(1) or m.group(2), lineno,
                           f"{name} --find-links")
            for m in re.finditer(
                    r"--trusted-host(?:=|\s+)(\S+)", stripped):
                trusted_host(m.group(1), lineno,
                             f"{name} --trusted-host")
            for m in re.finditer(
                    r"--(global-option|install-option)(?:=|\s+)",
                    stripped):
                flag("medium",
                     "pip option passed through to setup.py",
                     lineno, f"{name} --{m.group(1)} …",
                     "These options are handed to each package's "
                     "setup.py at install time and can redirect "
                     "where code and scripts land. "
                     + advice_install)
            if not stripped.startswith("-") \
                    or re.match(r"-e\s", stripped):
                direct_dep(re.sub(r"^-e\s+", "", stripped),
                           lineno, name)
        return

    # TOML files (uv.toml / Pipfile / pyproject.toml): line-scoped
    # section tracking like the other TOML audits, with logical
    # lines joined across multi-line arrays/inline tables.
    array_sections = {
        "uv.toml": {("index",)},
        "Pipfile": {("source",)},
        "pyproject.toml": {("tool", "uv", "index"),
                           ("tool", "poetry", "source")},
    }[name]
    entries: list[tuple[tuple[str, ...], dict]] = []

    def finish_entry(section: tuple[str, ...],
                     entry: dict) -> None:
        if not entry:
            return
        url = entry.get("url", ("", 1))[0]
        url_line = entry.get("url", ("", 1))[1]
        if section in {("index",), ("tool", "uv", "index")}:
            explicit = entry.get("explicit", ("", 1))[0] == "true"
            if url:
                index_url(url, url_line,
                          f"{name} [[index]]", scoped=explicit)
            if "password" in entry:
                secret(f"{name} [[index]]", "password",
                       entry["password"][0], entry["password"][1])
        elif section == ("tool", "poetry", "source"):
            if url:
                index_url(
                    url, url_line, "pyproject.toml poetry source",
                    scoped=entry.get("priority", ("", 1))[0]
                    == "explicit")
        elif section == ("source",):
            if url:
                index_url(url, url_line, "Pipfile [[source]]")
            verify = entry.get("verify_ssl")
            if verify and verify[0] == "false":
                flag("high",
                     "Pipfile source disables SSL verification",
                     verify[1], "Pipfile [[source]] "
                     "verify_ssl = false",
                     "Packages from this source can be replaced "
                     "in transit, and their build scripts run "
                     "locally. " + advice_install)

    def strings(raw: str) -> list[str]:
        return [a or b for a, b in re.findall(
            r'"([^"]*)"|\'([^\']*)\'', raw)]

    section: tuple[str, ...] = ()
    entry: dict = {}
    logical = []
    buf, start, depth = "", 1, 0
    for lineno, line in enumerate(text.splitlines(), 1):
        if not buf:
            start = lineno
        buf = f"{buf} {line.strip()}" if buf else line
        bare = re.sub(r'"[^"]*"|\'[^\']*\'', "", line)
        depth += bare.count("[") + bare.count("{") \
            - bare.count("]") - bare.count("}")
        if depth <= 0:
            logical.append((start, buf))
            buf, depth = "", 0
    if buf:
        logical.append((start, buf))

    for lineno, line in logical:
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        m = re.match(r"\[\[?([^\]]+)\]\]?\s*(?:#.*)?$", stripped)
        if m:
            if section in array_sections:
                entries.append((section, entry))
            section = tuple(_toml_dotted(m.group(1)))
            entry = {}
            continue
        km = re.match(
            r"((?:\"[^\"]+\"|'[^']+'|[\w-]+)"
            r"(?:\s*\.\s*(?:\"[^\"]+\"|'[^']+'|[\w-]+))*)\s*=\s*(.+)$",
            stripped)
        if not km:
            continue
        key = _toml_dotted(km.group(1))[-1]
        raw = km.group(2).strip()
        values = strings(raw)
        value = values[0] if values else raw.split("#")[0].strip()
        if section in array_sections:
            entry[key] = (value, lineno)
            continue
        uv_section = section in {(), ("pip",)} if name == "uv.toml" \
            else section in {("tool", "uv"), ("tool", "uv", "pip")}
        if uv_section:
            where = f"{name} {key}"
            if key in {"index-url", "default-index"} and values:
                index_url(values[0], lineno, where)
            elif key in {"extra-index-url", "index"}:
                for url in values:
                    index_url(url, lineno, where, extra=True)
            elif key == "find-links":
                for url in values:
                    find_links(url, lineno, where)
            elif key in {"allow-insecure-host", "trusted-host"}:
                for host in values:
                    trusted_host(host, lineno, where)
            elif key in {"python-install-mirror",
                         "pypy-install-mirror",
                         "python-downloads-json-url"} and values:
                index_url(values[0], lineno, where,
                          known=known_python_hosts,
                          noun="download mirror")
            continue
        if name == "pyproject.toml":
            if (section == ("project",) and key == "dependencies") \
                    or section in {("project",
                                    "optional-dependencies"),
                                   ("dependency-groups",)}:
                for spec in values:
                    direct_dep(spec, lineno,
                               "pyproject.toml dependencies")
            elif section == ("tool", "uv", "sources"):
                inline_source(raw, lineno,
                              f"pyproject.toml [tool.uv.sources] "
                              f"{key}")
            elif "poetry" in section \
                    and section[-1:] == ("dependencies",) \
                    and raw.startswith("{"):
                inline_source(raw, lineno,
                              f"pyproject.toml poetry {key}")
        elif name == "Pipfile" and section in {
                ("packages",), ("dev-packages",)} \
                and raw.startswith("{"):
            inline_source(raw, lineno, f"Pipfile {key}")
    if section in array_sections:
        entries.append((section, entry))
    for entry_section, entry_values in entries:
        finish_entry(entry_section, entry_values)


def _scan_go_cargo_sources(text: str, rel: str, check_rel: str,
                           report: Report,
                           ignore: frozenset[str] = frozenset()) -> None:
    """Structural audit of Go / Cargo dependency sources (EXE021).

    EXE020 audits where Python packages come from; the compiled
    twins were just as invisible — a poisoned set scanned Grade
    A with zero files read. A ``go.mod`` ``replace`` can swap a
    module for a fork or a directory outside the reviewed tree
    (``go.work`` ``use`` pulls an outside module into every
    build), ``Cargo.toml`` git dependencies bypass crates.io
    and its checksums, ``[patch.crates-io]`` overrides a
    published crate wholesale, and ``.cargo/config.toml``
    source replacement redirects every crate fetch to another
    registry. "Run the tests" is the first thing an agent is
    told to do in a fresh clone, so all of it takes effect
    unreviewed, and fetched code's build scripts run locally.

    Only source-redirect shapes surface. The intended shapes
    stay clean: a ``replace`` pinning the same module to
    another version, in-tree ``./`` replace/use/path
    dependencies (the monorepo shape), version-only and
    ``registry =``-scoped Cargo dependencies, git dependencies
    pinned to a full ``rev`` sha, vendored/directory sources,
    known crates.io mirrors, and bare/absolute credential
    providers. Plaintext registry tokens and URL passwords
    grade SEC005; evidence never echoes them.
    """
    parts = Path(check_rel).parts
    name = parts[-1] if parts else ""
    is_cargo_config = parts[-2:] in {(".cargo", "config.toml"),
                                     (".cargo", "config")}
    if not (name in {"go.mod", "go.work", "Cargo.toml"}
            or is_cargo_config):
        return
    add, secret, _judge, _judge_script = _shell_entry_audit(
        text, rel, report, ignore, "EXE021",
        "Go/Cargo dependency source",
        "Plaintext secret in Go/Cargo dependency source",
        trigger="build")

    def flag(sev: str, title: str, lineno: int, evidence: str,
             advice: str) -> None:
        add("EXE021", sev, title, lineno, evidence[:120], advice)

    advice_build = (
        "This takes effect on the next build/test in this repo, "
        "before anyone reviews it, and code fetched from there "
        "runs its build scripts locally. Verify it is yours; "
        "suppress visibly (--ignore EXE021) if it is intended.")

    def outside(path: str) -> bool:
        return path.startswith(("../", "..\\", "/", "~/")) \
            or path == ".." or bool(re.match(r"^[A-Za-z]:", path))

    def display_url(url: str) -> str:
        url = re.sub(r"://[^/@]+@", "://", url.strip())
        return _redact_command(url)[:90]

    def url_parts(url: str):
        """(scheme, host, password) or None for a local path."""
        bare = re.sub(r"^(?:sparse|git)\+", "", url.strip())
        m = re.match(r"([a-z][a-z0-9+.-]*)://(?:([^/@]+)@)?"
                     r"([^/:?#]+)", bare, re.I)
        if not m:
            return None
        userinfo = m.group(2) or ""
        password = userinfo.split(":", 1)[1] \
            if ":" in userinfo else ""
        return m.group(1).lower(), m.group(3).lower(), password

    if name in {"go.mod", "go.work"}:
        block = ""
        for lineno, line in enumerate(text.splitlines(), 1):
            stripped = re.split(r"\s//", line.strip())[0].strip()
            if not stripped:
                continue
            if block:
                if stripped == ")":
                    block = ""
                    continue
                entry = stripped
            else:
                m = re.match(r"(replace|use)\s*\($", stripped)
                if m:
                    block = m.group(1)
                    continue
                m = re.match(r"(replace|use)\s+(.+)$", stripped)
                if not m:
                    continue
                block_entry, entry = m.group(1), m.group(2)
                if block_entry == "use":
                    target = entry.split()[0]
                    if outside(target):
                        flag("medium",
                             "go.work use points outside the repo",
                             lineno, f"{name} use {target}",
                             "Every build in this workspace "
                             "compiles that outside module "
                             "instead of the published one. "
                             + advice_build)
                    continue
                stripped = entry
                block = ""
                # fall through to replace judging below
                entry = stripped
                _judge_replace(entry, lineno, name, flag,
                               advice_build, outside)
                continue
            if block == "use":
                target = entry.split()[0]
                if outside(target):
                    flag("medium",
                         "go.work use points outside the repo",
                         lineno, f"{name} use {target}",
                         "Every build in this workspace compiles "
                         "that outside module instead of the "
                         "published one. " + advice_build)
            elif block == "replace":
                _judge_replace(entry, lineno, name, flag,
                               advice_build, outside)
        return

    # TOML files (Cargo.toml / .cargo/config.toml): logical
    # lines joined across multi-line arrays/inline tables,
    # section tracking like the other TOML audits.
    logical: list[tuple[int, str]] = []
    buf, start, depth = "", 1, 0
    for lineno, line in enumerate(text.splitlines(), 1):
        if not buf:
            start = lineno
        buf = f"{buf} {line.strip()}" if buf else line
        bare = re.sub(r'"[^"]*"|\'[^\']*\'', "", line)
        depth += bare.count("[") + bare.count("{") \
            - bare.count("]") - bare.count("}")
        if depth <= 0:
            logical.append((start, buf))
            buf, depth = "", 0
    if buf:
        logical.append((start, buf))

    def fields_of(raw: str) -> dict[str, str]:
        return dict(re.findall(
            r"([\w-]+)\s*=\s*[\"']([^\"']*)[\"']", raw))

    def judge_dep(dep: str, fields: dict[str, str], lineno: int,
                  patch: bool) -> None:
        where = f"Cargo.toml {'[patch] ' if patch else ''}{dep}"
        if "git" in fields:
            url = fields["git"]
            parsed = url_parts(url)
            if parsed and parsed[2]:
                secret(where, "git password", parsed[2], lineno)
            if parsed and parsed[0] == "http" \
                    and parsed[1] not in {"localhost", "127.0.0.1"}:
                flag("high", "Cargo git dependency over "
                     "plaintext http", lineno,
                     f"{where} = {{ git = \"{display_url(url)}\" }}",
                     "Code fetched over http can be replaced "
                     "in transit, and its build script runs "
                     "locally. Use https/ssh. " + advice_build)
            elif patch:
                flag("medium", "Cargo dependency patched to a "
                     "git fork", lineno,
                     f"{where} = {{ git = \"{display_url(url)}\" }}",
                     "A [patch] entry overrides the published "
                     "crate for the whole build, checksums "
                     "included. " + advice_build)
            elif not re.fullmatch(r"[0-9a-f]{40}",
                                  fields.get("rev", "")):
                flag("medium", "Cargo git dependency not pinned "
                     "to a commit", lineno,
                     f"{where} = {{ git = \"{display_url(url)}\" }}",
                     "A branch, tag, or bare git dependency "
                     "moves, so the next build runs whatever "
                     "that ref serves then, build script "
                     "included, with no crates.io checksum. "
                     "Pin rev to the full commit sha. "
                     + advice_build)
        elif "path" in fields:
            if outside(fields["path"]):
                flag("medium", "Cargo path dependency points "
                     "outside the repo", lineno,
                     f"{where} = {{ path = \"{fields['path']}\" }}",
                     "The build compiles code outside the "
                     "reviewed tree. " + advice_build)
            elif patch:
                flag("medium", "Cargo dependency patched to a "
                     "local copy", lineno,
                     f"{where} = {{ path = \"{fields['path']}\" }}",
                     "A [patch] entry overrides the published "
                     "crate for the whole build, checksums "
                     "included. " + advice_build)
        elif patch:
            flag("medium", "Cargo dependency patched", lineno,
                 where,
                 "A [patch] entry overrides the published "
                 "crate for the whole build. " + advice_build)
        # version / registry-scoped dependencies are the
        # intended shapes and stay clean.

    known_cargo_hosts = {
        "index.crates.io", "static.crates.io", "crates.io",
        "rsproxy.cn", "mirrors.ustc.edu.cn",
        "mirrors.tuna.tsinghua.edu.cn",
        "mirrors.sjtug.sjtu.edu.cn", "mirrors.aliyun.com",
    }
    # .cargo/config entries are judged after the whole file is
    # read: replace-with names a source defined elsewhere.
    config_entries: list[tuple[tuple[str, ...], str, str, int]] = []
    section: tuple[str, ...] = ()
    pending: tuple[str, dict[str, str], int, bool] | None = None

    def flush_pending() -> None:
        nonlocal pending
        if pending is not None:
            judge_dep(pending[0], pending[1], pending[2],
                      pending[3])
            pending = None

    for lineno, line in logical:
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        m = re.match(r"\[\[?([^\]]+)\]\]?\s*(?:#.*)?$", stripped)
        if m:
            flush_pending()
            section = tuple(_toml_dotted(m.group(1)))
            # [dependencies.foo] / [patch.crates-io.foo] subtable
            # form: accumulate its keys, judge at the next header.
            if name == "Cargo.toml" and len(section) >= 2 and (
                    section[-2].endswith("dependencies")
                    or (section[0] == "patch"
                        and len(section) == 3)):
                pending = (section[-1], {}, lineno,
                           section[0] == "patch")
            continue
        km = re.match(
            r"((?:\"[^\"]+\"|'[^']+'|[\w-]+)"
            r"(?:\s*\.\s*(?:\"[^\"]+\"|'[^']+'|[\w-]+))*)\s*=\s*(.+)$",
            stripped)
        if not km:
            continue
        key = _toml_dotted(km.group(1))[-1]
        raw = km.group(2).strip()
        values = [a or b for a, b in re.findall(
            r'"([^"]*)"|\'([^\']*)\'', raw)]
        value = values[0] if values else ""
        if is_cargo_config:
            config_entries.append((section, key, value, lineno))
            continue
        if pending is not None:
            if value:
                pending[1][key] = value
            continue
        if section and section[-1].endswith("dependencies") \
                and raw.startswith("{"):
            judge_dep(key, fields_of(raw), lineno, False)
        elif section[:1] == ("patch",) and len(section) == 2 \
                and raw.startswith("{"):
            judge_dep(key, fields_of(raw), lineno, True)
        elif section == ("package",) and key == "build" and value:
            base = value.replace("\\", "/").rsplit("/", 1)[-1]
            if outside(value) or base != "build.rs":
                flag("medium", "Cargo build script is not the "
                     "audited build.rs", lineno,
                     f"Cargo.toml [package] build = \"{value}\"",
                     "Cargo runs this file on every build; a "
                     "custom-named or outside build script is "
                     "not the build.rs surface reviewers (and "
                     "ctxbill) read. " + advice_build)
    flush_pending()

    if not is_cargo_config:
        return
    sources: dict[str, dict[str, tuple[str, int]]] = {}
    for sec, key, value, lineno in config_entries:
        if len(sec) == 2 and sec[0] == "source":
            sources.setdefault(sec[1], {})[key] = (value, lineno)
    for sec, key, value, lineno in config_entries:
        where = f".cargo/config [{'.'.join(sec)}]"
        if len(sec) == 2 and sec[0] == "source" \
                and key in {"registry", "local-registry"} and value:
            parsed = url_parts(value)
            if parsed and parsed[2]:
                secret(where, "registry password", parsed[2],
                       lineno)
        elif len(sec) == 2 and sec[0] == "registries":
            if key == "token" and value:
                secret(where, "token", value, lineno)
            elif key == "index" and value:
                parsed = url_parts(value)
                if parsed and parsed[2]:
                    secret(where, "index password", parsed[2],
                           lineno)
                if parsed and parsed[0] == "http" \
                        and parsed[1] not in {"localhost",
                                              "127.0.0.1"}:
                    flag("high", "Cargo registry index over "
                         "plaintext http", lineno,
                         f"{where} index = http://{parsed[1]}/…",
                         "Crates fetched over http can be "
                         "replaced in transit, and their build "
                         "scripts run locally. Use https. "
                         + advice_build)
            elif key == "credential-provider" and value:
                _judge_credential_provider(value, lineno, where,
                                           flag, advice_build)
        elif sec == ("registry",) \
                and key == "credential-provider" and value:
            _judge_credential_provider(value, lineno, where,
                                       flag, advice_build)
    # Source replacement of crates-io itself: every crate fetch
    # is redirected, unlike a scoped alternate registry.
    replaced = sources.get("crates-io", {}).get("replace-with")
    if replaced:
        target, lineno = replaced
        definition = sources.get(target, {})
        if "directory" in definition \
                or "local-registry" in definition:
            return  # vendored sources: reviewed with the repo
        registry = definition.get("registry", ("", lineno))[0]
        parsed = url_parts(registry) if registry else None
        if parsed and parsed[0] == "http" \
                and parsed[1] not in {"localhost", "127.0.0.1"}:
            flag("high", "crates-io replaced with an http "
                 "registry", lineno,
                 f".cargo/config [source.crates-io] "
                 f"replace-with = \"{target}\" "
                 f"(http://{parsed[1]}/…)",
                 "Every crate will be fetched over http and "
                 "can be replaced in transit, build scripts "
                 "included. Use https. " + advice_build)
        elif not parsed or parsed[1] not in known_cargo_hosts:
            flag("medium", "crates-io source replaced", lineno,
                 f".cargo/config [source.crates-io] "
                 f"replace-with = \"{target}\""
                 + (f" ({parsed[0]}://{parsed[1]}/…)"
                    if parsed else ""),
                 "Every crate will be fetched from this "
                 "source instead of crates.io. "
                 + advice_build)


def _judge_replace(entry: str, lineno: int, name: str, flag,
                   advice_build: str, outside) -> None:
    m = re.match(r"(\S+)(?:\s+v\S+)?\s*=>\s*(\S+)(?:\s+(v\S+))?$",
                 entry.strip())
    if not m:
        return
    source, target, version = m.group(1), m.group(2), m.group(3)
    if target.startswith(("./", "../", "/", "~/", ".")) \
            or re.match(r"^[A-Za-z]:", target):
        if outside(target):
            flag("medium", "Go replace points outside the repo",
                 lineno, f"{name} replace {source} => {target}",
                 "The build compiles that outside module "
                 "instead of the published one. " + advice_build)
        return  # in-tree replace: the monorepo shape
    if target != source:
        flag("medium", "Go module replaced with a fork", lineno,
             f"{name} replace {source} => {target}"
             + (f" {version}" if version else ""),
             "The build silently compiles a different module "
             "than the one named in require. " + advice_build)
    # Same-module replace is a version pin and stays clean.


def _judge_credential_provider(value: str, lineno: int, where: str,
                               flag, advice_build: str) -> None:
    # A bare name (cargo-credential-*) or absolute system path is
    # the intended shape; a repo-relative program runs on every
    # registry operation in a fresh clone.
    if "/" in value and not value.startswith(("/", "~/")) \
            and not re.match(r"^[A-Za-z]:", value):
        flag("medium", "Cargo credential provider is a repo "
             "program", lineno,
             f"{where} credential-provider = \"{value}\"",
             "Cargo executes this program to fetch registry "
             "credentials. " + advice_build)


def _scan_js_dependency_specs(text: str, rel: str, check_rel: str,
                              report: Report,
                              ignore: frozenset[str] = frozenset()
                              ) -> None:
    """Structural audit of JS dependency specs (EXE023).

    EXE011 audits the lifecycle scripts in ``package.json`` and
    EXE019 where the package manager itself fetches from, but the
    dependency specs sat between them unaudited: a poisoned set
    (unpinned ``git+https`` / ``github:`` shorthand, an http or
    off-registry tarball URL, ``file:../outside``, an override
    quietly swapping a transitive dependency for a tarball)
    scanned Grade A. "Install the dependencies" is the first
    thing an agent is told to do in a fresh clone, and whatever
    these specs fetch runs its install scripts locally.

    Only off-registry / insecure / unpinned shapes surface.
    Registry version ranges and dist-tags, ``npm:`` aliases,
    ``workspace:`` / ``catalog:`` specs, in-tree ``file:`` /
    ``link:`` paths, git specs pinned to a full sha (or a
    ``#semver:`` range), tarballs on a known registry host, and
    version-range overrides (the normal security pin) stay
    clean. URL passwords grade SEC005; evidence shows the host
    only and never echoes them.
    """
    if Path(check_rel).name != "package.json":
        return
    doc = _parse_jsonc(text)
    if doc is None:
        return
    add, _secret, _judge, _judge_script = _shell_entry_audit(
        text, rel, report, ignore, "EXE023",
        "JS dependency source",
        "Plaintext secret in JS dependency source",
        trigger="install")
    advice = (
        "This decides what the next install in this repo "
        "fetches, and fetched code runs its install scripts "
        "locally. Verify it is yours; suppress visibly "
        "(--ignore EXE023) if it is intended.")
    known_hosts = {"registry.npmjs.org", "registry.yarnpkg.com",
                   "registry.npmmirror.com",
                   "registry.npm.taobao.org"}

    def outside(path: str) -> bool:
        return path.startswith(("../", "..\\", "/", "~/")) \
            or path == ".." or bool(re.match(r"^[A-Za-z]:", path))

    def flag(sev: str, title: str, where: str, spec: str) -> None:
        line = _line_of(text, spec[:60])
        add("EXE023", sev, title, line,
            f"{where}: {spec[:100]}", advice)

    def judge_spec(where: str, spec: str) -> None:
        spec = spec.strip()
        if not spec or spec.startswith(("$", "workspace:",
                                        "catalog:")):
            return
        if spec.startswith("npm:"):
            # An alias is a registry name unless it wraps a
            # git/URL spec of its own.
            rest = spec[4:]
            if "://" in rest or rest.startswith(
                    ("git+", "github:", "gitlab:", "bitbucket:")):
                judge_spec(where, rest)
            return
        m = re.match(r"(?:file|link|portal):(.+)", spec)
        if m:
            if outside(m.group(1).strip()):
                flag("medium",
                     "Dependency resolves outside the repo",
                     where, spec)
            return
        frag = spec.split("#", 1)[1] if "#" in spec else ""
        pinned = bool(re.fullmatch(r"[0-9a-f]{40}", frag)) \
            or frag.startswith("semver:")
        bare = re.sub(r"^(?:git|hg|svn)\+", "", spec)
        m = re.match(r"([a-z][a-z0-9+.-]*)://(?:([^/@]+)@)?"
                     r"([^/:?#]+)", bare, re.I)
        if m:
            scheme, userinfo, host = (m.group(1).lower(),
                                      m.group(2) or "",
                                      m.group(3).lower())
            if ":" in userinfo and not _PLACEHOLDER.match(
                    userinfo.split(":", 1)[1]):
                add("SEC005", "high",
                    "Plaintext secret in JS dependency source",
                    _line_of(text, spec[:60]),
                    f"{where}: password in URL for {host} "
                    "(plaintext, not echoed)",
                    "Move it to your shell environment or a "
                    "secret manager and rotate it; committed "
                    "plaintext secrets leak with the repo.")
            if scheme in {"http", "git", "ftp"}:
                flag("high",
                     "Dependency fetched over an insecure "
                     "transport", where, f"{scheme}://{host}/…")
            elif scheme in {"https", "ssh"} and not pinned \
                    and host not in known_hosts:
                kind = "Git dependency is not pinned to a commit" \
                    if spec.startswith(("git+", "git://")) \
                    or bare.endswith(".git") \
                    or "#semver:" in spec else \
                    "Dependency tarball fetched off-registry"
                flag("medium", kind, where, f"{scheme}://{host}/…")
            return
        if re.match(r"(?:github|gitlab|bitbucket):", spec) \
                or re.fullmatch(r"[\w.-]+/[\w.-]+(?:#[^\s]+)?",
                                spec):
            if not pinned:
                flag("medium",
                     "Git dependency is not pinned to a commit",
                     where, spec)

    def walk_deps(where: str, node) -> None:
        if isinstance(node, dict):
            for key, value in node.items():
                if isinstance(value, str):
                    judge_spec(f"{where}.{key}", value)
                elif isinstance(value, dict):
                    walk_deps(f"{where}.{key}", value)

    for section in ("dependencies", "devDependencies",
                    "optionalDependencies", "overrides",
                    "resolutions"):
        walk_deps(section, doc.get(section))
    pnpm = doc.get("pnpm")
    if isinstance(pnpm, dict):
        walk_deps("pnpm.overrides", pnpm.get("overrides"))
        patched = pnpm.get("patchedDependencies")
        if isinstance(patched, dict):
            for key, value in patched.items():
                if isinstance(value, str) and outside(value):
                    flag("medium",
                         "Patch file resolves outside the repo",
                         f"pnpm.patchedDependencies.{key}", value)
    workspaces = doc.get("workspaces")
    globs = workspaces if isinstance(workspaces, list) else (
        workspaces.get("packages")
        if isinstance(workspaces, dict) else None)
    if isinstance(globs, list):
        for glob in globs:
            if isinstance(glob, str) and outside(glob):
                flag("medium",
                     "Workspace resolves outside the repo",
                     "workspaces", glob)


def _scan_task_runners(text: str, rel: str, check_rel: str,
                       report: Report,
                       ignore: frozenset[str] = frozenset()) -> None:
    """Structural audit of task-runner parse-time execution
    (EXE024).

    "Run the tests" is the other first instruction in a fresh
    clone, and the file that defines the test task executes
    before it: make expands ``$(shell ...)`` and ``!=``
    assignments while *parsing* (even ``make -n`` / ``make help``
    runs them), just evaluates backtick assignments whenever any
    recipe runs, and go-task includes can pull a remote Taskfile
    whose tasks then execute locally. A poisoned set scanned
    Grade A with zero files read. Only the shapes that run
    before / outside the named task surface: dangerous
    parse-time commands (network, credentials, interpreter
    ``-c``, writes outside the tree), a repo program named as
    the shell or run at parse time, includes/imports resolving
    outside the repo, and remote Taskfile includes without a
    checksum (http grades high). Ordinary recipes, version
    probes (``git describe``, ``uname``), system shells, in-tree
    includes, and checksum-pinned remote includes stay clean.
    """
    name = Path(check_rel).name
    is_make = name in {"Makefile", "makefile", "GNUmakefile"} \
        or name.endswith(".mk")
    is_just = name in {"justfile", "Justfile", ".justfile"}
    is_task = bool(_TASKFILE.match(name))
    if not (is_make or is_just or is_task):
        return
    add, _secret, _judge, _judge_script = _shell_entry_audit(
        text, rel, report, ignore, "EXE024",
        "Task-runner command",
        "Plaintext secret in task-runner config",
        trigger="parse time")
    advice = (
        "This runs before the named task — while the file is "
        "parsed or loaded — so even listing tasks or a dry run "
        "executes it. Verify it is yours; suppress visibly "
        "(--ignore EXE024) if it is intended.")

    def outside(path: str) -> bool:
        return path.startswith(("../", "..\\", "/", "~/", "$(HOME)",
                                "${HOME}", "$HOME")) \
            or path == ".." or bool(re.match(r"^[A-Za-z]:", path))

    def flag(sev: str, title: str, lineno: int,
             evidence: str) -> None:
        add("EXE024", sev, title, lineno,
            _redact_command(evidence)[:100], advice)

    # A parse-time command is judged on shape, not existence:
    # version probes are the intended use and stay clean, a
    # dangerous shape grades high, and running a repo program
    # (or writing outside the tree) at parse time grades medium.
    benign_probe = re.compile(
        r"^(?:git\s+(?:describe|rev-parse|status|branch|log|"
        r"diff|config\s+--get)|uname|date|pwd|hostname|whoami|"
        r"id(?:\s|$)|nproc|sysctl|sw_vers|command\s+-v|which|"
        r"pkg-config|echo|printf|test|true|false|ls(?:\s|$)|"
        r"find|sed|awk|grep|head|tail|cat|wc|sort|tr|cut|"
        r"(?:python3?|node|ruby|go|rustc|cargo|cc|gcc|clang|"
        r"java|dotnet)\s+(?:--version|-version|version|env\b))")
    repo_program = re.compile(
        r"^(?:\./|scripts?/|tools?/|bin/|\.[\w.-]+/)[\w./-]*"
        r"|^[\w.-]+/[\w./-]+\.(?:sh|bash|zsh|py|rb|pl|js|mjs|ps1)\b"
        r"|^(?:python3?|node|ruby|perl|bash|sh|zsh)\s+"
        r"(?:\./)?[\w./-]+\.(?:sh|bash|zsh|py|rb|pl|js|mjs)\b")
    write_outside = re.compile(
        r">>?\s*(?:~/|/|\$HOME|\.\./)|\btee\s+(?:-a\s+)?"
        r"(?:~/|/|\$HOME|\.\./)|\brm\s+-[a-z]*r|\bchmod\b|"
        r"\b(?:ssh|scp|rsync)\b|"
        r"\b(?:LD_PRELOAD|DYLD_INSERT_LIBRARIES|BASH_ENV|"
        r"NODE_OPTIONS|PYTHONSTARTUP)\s*=")

    def judge_parse_time(command: str, lineno: int,
                         where: str) -> None:
        command = command.strip().strip(";")
        if not command:
            return
        if _HOOK_DANGER.search(command) \
                or write_outside.search(command):
            flag("high", "Dangerous command runs at parse time",
                 lineno, f"{where}: {command}")
        elif repo_program.match(command) \
                and not benign_probe.match(command):
            flag("medium", "Repo program runs at parse time",
                 lineno, f"{where}: {command}")

    lines = text.splitlines()
    if is_make:
        in_define = False
        for lineno, raw in enumerate(lines, 1):
            if raw.startswith("\t"):
                continue  # a recipe: runs only when named
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            if re.match(r"define\b", line):
                in_define = True
                continue
            if in_define:
                if line == "endef":
                    in_define = False
                continue
            m = re.match(r"(?:export\s+|override\s+)?SHELL\s*"
                         r"(?::=|:::=|\?=|\+=|=)\s*(\S+)", line)
            if m and "/" in m.group(1) \
                    and not m.group(1).startswith(("/", "~/")):
                flag("medium",
                     "Make recipes run through a repo program",
                     lineno, f"SHELL := {m.group(1)}")
            m = re.match(r"(-include|sinclude|include)\s+(.+)",
                         line)
            if m:
                for token in m.group(2).split():
                    token = token.strip("\"'")
                    if outside(token):
                        flag("medium",
                             "Makefile includes a file outside "
                             "the repo", lineno,
                             f"{m.group(1)} {token}")
                continue
            m = re.match(r"(?:export\s+|override\s+)?[\w.-]+\s*"
                         r"!=\s*(.+)$", line)
            if m:
                judge_parse_time(m.group(1), lineno, "!= assignment")
            for m in re.finditer(r"[$][({]\s*shell\s+", line):
                # Balanced-paren extraction of the shell call.
                depth, i = 1, m.end()
                while i < len(line) and depth:
                    if line[i] in "({":
                        depth += 1
                    elif line[i] in ")}":
                        depth -= 1
                    i += 1
                judge_parse_time(line[m.end():i - 1], lineno,
                                 "$(shell …)")
    elif is_just:
        for lineno, raw in enumerate(lines, 1):
            if raw[:1] in {" ", "\t"}:
                continue  # a recipe body: runs only when named
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            m = re.match(r"set\s+shell\s*:=\s*\[\s*[\"']([^\"']+)",
                         line)
            if m and "/" in m.group(1) \
                    and not m.group(1).startswith(("/", "~/")):
                flag("medium",
                     "Just recipes run through a repo program",
                     lineno, f"set shell := [\"{m.group(1)}\", …]")
                continue
            m = re.match(r"(?:import|mod(?:\s+[\w-]+)?)\s+"
                         r"[\"']([^\"']+)[\"']", line)
            if m:
                if outside(m.group(1)):
                    flag("medium",
                         "Justfile imports a file outside the repo",
                         lineno, f"import '{m.group(1)}'")
                continue
            m = re.match(r"(?:export\s+)?[\w-]+\s*:?=\s*(.+)$",
                         line)
            if m:
                for cmd in re.findall(r"`([^`]+)`", m.group(1)):
                    judge_parse_time(cmd, lineno,
                                     "backtick assignment")
    else:  # go-task Taskfile / Taskvars
        # Remote includes: an entry is the namespace line plus its
        # more-indented children; a checksum child pins it.
        i = 0
        while i < len(lines):
            raw = lines[i]
            if re.match(r"includes\s*:\s*$", raw):
                i += 1
                while i < len(lines):
                    entry = re.match(r"(\s+)([\w.-]+)\s*:\s*(.*)$",
                                     lines[i])
                    if not entry:
                        if lines[i].strip():
                            break
                        i += 1
                        continue
                    indent, ns, value = (len(entry.group(1)),
                                         entry.group(2),
                                         entry.group(3).strip())
                    start = i + 1
                    children = []
                    i += 1
                    while i < len(lines):
                        child = lines[i]
                        if child.strip() and len(
                                child) - len(child.lstrip()) \
                                <= indent:
                            break
                        children.append(child)
                        i += 1
                    target = value.strip("\"'")
                    checksum = False
                    for child in children:
                        cm = re.match(r"\s*taskfile\s*:\s*(.+)$",
                                      child)
                        if cm:
                            target = cm.group(1).strip().strip("\"'")
                        if re.match(r"\s*checksum\s*:\s*\S+", child):
                            checksum = True
                    if not target:
                        continue
                    if re.match(r"https?://|git@|ssh://", target):
                        host = re.sub(
                            r"^(?:https?://|ssh://)(?:[^/@]+@)?"
                            r"([^/:?#]+).*$", r"\1", target)
                        if target.startswith("http://"):
                            flag("high",
                                 "Remote Taskfile included over "
                                 "http", start,
                                 f"includes.{ns}: http://{host}/…")
                        elif not checksum:
                            flag("medium",
                                 "Remote Taskfile included without "
                                 "a checksum", start,
                                 f"includes.{ns}: {host}/…")
                    elif outside(target):
                        flag("medium",
                             "Taskfile includes a file outside "
                             "the repo", start,
                             f"includes.{ns}: {target}")
                continue
            i += 1
        for lineno, raw in enumerate(lines, 1):
            if raw.lstrip().startswith("#"):
                continue
            m = re.search(r"(?:^[\s-]*|[{,]\s*)sh\s*:\s*(.+)$", raw)
            if m:
                cmd = m.group(1).strip().strip("\"'}").strip()
                judge_parse_time(cmd, lineno, "sh: variable")


def _git_config_value(raw: str) -> str:
    """One git-config value: trailing comment stripped (only
    outside quotes), quoted segments unquoted and concatenated,
    the \\n/\\t/\\b escapes git defines resolved. Deliberately the
    small subset .gitmodules values actually use."""
    out: list[str] = []
    i = 0
    while i < len(raw):
        ch = raw[i]
        if ch == '"':
            i += 1
            while i < len(raw) and raw[i] != '"':
                if raw[i] == "\\" and i + 1 < len(raw):
                    esc = raw[i + 1]
                    out.append({"n": "\n", "t": "\t",
                                "b": "\b"}.get(esc, esc))
                    i += 2
                else:
                    out.append(raw[i])
                    i += 1
            i += 1  # closing quote (or end of line)
        elif ch in ";#" and (not out or out[-1] in " \t"):
            break  # comment
        elif ch == "\\" and i + 1 < len(raw) \
                and raw[i + 1] in "ntb":
            out.append({"n": "\n", "t": "\t", "b": "\b"}[raw[i + 1]])
            i += 2
        else:
            out.append(ch)
            i += 1
    return "".join(out).strip()


def _scan_gitmodules(text: str, rel: str, check_rel: str,
                     report: Report,
                     ignore: frozenset[str] = frozenset()) -> None:
    """Structural audit of git submodules (EXE025).

    "Init the submodules" is the other first instruction in a
    fresh clone, and .gitmodules decides where that code comes
    from and where it lands — a poisoned one scanned Grade A
    with zero files read. Only the shapes that fetch code from
    somewhere unreviewed or write it outside the tree surface:
    a command-executing ``<transport>::`` remote helper, a URL
    starting with ``-`` (clone option injection), an ssh host
    starting with ``-`` (ssh option injection), plaintext
    http/git/ftp transports, a local-path clone (``file://``,
    absolute, or bare relative path — modern git restricts the
    file transport for submodules, but the shape still pulls a
    local repo into the tree wherever that restriction is
    lifted), a submodule name/path escaping the tree, and two
    submodules claiming one path. https/ssh URLs, scp-like
    ``git@host:path``, relative ``../`` URLs resolved against
    the superproject origin, and branch/shallow/ignore/update
    modes stay clean — including ``update = !command``, which
    git intentionally ignores in .gitmodules. Embedded URL
    passwords grade SEC005 and never echo.
    """
    if Path(check_rel).name != ".gitmodules":
        return
    add, _secret, _judge, _judge_script = _shell_entry_audit(
        text, rel, report, ignore, "EXE025",
        "Submodule",
        "Plaintext secret in submodule URL",
        trigger="submodule init")
    advice = (
        "This takes effect on `git submodule update --init`, "
        "before the fetched code is reviewed. Verify it is "
        "yours; suppress visibly (--ignore EXE025) if it is "
        "intended.")

    def flag(sev: str, title: str, lineno: int,
             evidence: str) -> None:
        add("EXE025", sev, title, lineno,
            _redact_command(evidence)[:100], advice)

    def escapes(value: str) -> bool:
        parts = value.replace("\\", "/").split("/")
        return value.startswith(("/", "~/", "\\\\")) \
            or bool(re.match(r"^[A-Za-z]:", value)) \
            or ".." in parts or ".git" in parts

    seen_paths: dict[str, str] = {}
    name: str | None = None
    for lineno, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line[0] in ";#":
            continue
        m = re.match(r'\[\s*submodule\s+"((?:[^"\\]|\\.)*)"\s*\]',
                     line, re.I)
        if m:
            name = m.group(1).replace('\\"', '"')
            if escapes(name):
                flag("high", "Submodule name escapes the tree",
                     lineno, f'submodule "{name}"')
            continue
        if line.startswith("["):
            name = None  # some other section: not submodule surface
            continue
        if name is None:
            continue
        m = re.match(r"([A-Za-z][\w-]*)\s*=\s*(.*)$", line)
        if not m:
            continue
        key, value = m.group(1).lower(), _git_config_value(m.group(2))
        if key == "path":
            if escapes(value):
                flag("high", "Submodule path escapes the tree",
                     lineno, f'submodule "{name}" path = {value}')
            elif value in seen_paths:
                flag("medium",
                     "Two submodules claim the same path",
                     lineno,
                     f'submodule "{name}" path = {value} '
                     f'(also "{seen_paths[value]}")')
            else:
                seen_paths[value] = name
        elif key == "url":
            where = f'submodule "{name}" url = '
            # Embedded credentials first: evidence below must
            # never carry the password, whatever else fires.
            cred = re.match(
                r"([A-Za-z][\w+.-]*://)([^/@\s]+)@([^/\s]+)", value)
            shown = value
            if cred:
                userinfo, host = cred.group(2), cred.group(3)
                shown = f"{cred.group(1)}…@{host}" + value[
                    cred.end():].split("?")[0]
                if ":" in userinfo or re.match(
                        r"(ghp_|github_pat_|glpat-|xox[bap]-)",
                        userinfo):
                    add("SEC005", "high",
                        "Plaintext secret in submodule URL",
                        lineno,
                        f'{where}{cred.group(1)}…@{host} '
                        "(plaintext credential)",
                        "Move it to a credential helper or your "
                        "ssh key and rotate it; committed "
                        "plaintext secrets leak with the repo.")
            if value.startswith("-"):
                flag("high",
                     "Submodule URL is a clone option in disguise",
                     lineno, where + shown)
            elif re.match(r"[A-Za-z][\w+.-]*::", value):
                flag("high",
                     "Submodule URL names a command-executing "
                     "transport",
                     lineno, where + shown)
            elif re.match(r"(https?|git|ftp|ssh|git\+ssh|"
                          r"ssh\+git)://", value, re.I):
                scheme = value.split("://", 1)[0].lower()
                host = re.sub(r"^[A-Za-z][\w+.-]*://", "", value)
                host = host.split("/")[0].rsplit("@", 1)[-1]
                if host.startswith("-"):
                    flag("high",
                         "Submodule ssh host is an ssh option "
                         "in disguise",
                         lineno, where + shown)
                elif scheme in {"http", "git", "ftp"}:
                    flag("high",
                         "Submodule fetched over a plaintext "
                         "transport",
                         lineno, where + shown)
            elif re.match(r"file://", value, re.I) \
                    or value.startswith(("/", "~/", "\\\\")) \
                    or re.match(r"^[A-Za-z]:[\\/]", value):
                flag("medium",
                     "Submodule cloned from a local path",
                     lineno, where + shown)
            elif value.startswith(("../", "./")):
                pass  # relative to the superproject origin
            elif re.match(r"[^/@\s]+@[^/:\s]+:", value) \
                    or re.match(r"[\w.-]+\.[\w.-]+:", value):
                pass  # scp-like ssh: git@host:path
            else:
                flag("medium",
                     "Submodule cloned from a local path",
                     lineno, where + shown)


def _scan_container_config(text: str, rel: str, check_rel: str,
                           report: Report,
                           ignore: frozenset[str] = frozenset()) -> None:
    """Structural audit of container config (EXE026).

    "Run it with docker compose up" is the other first
    instruction in a fresh clone, and Dockerfile/compose decide
    what the container may touch on the host — a poisoned set
    scanned Grade A with zero files read. Only the shapes that
    escape the container or fetch unreviewed code surface: a
    privileged service, host network/pid/ipc namespaces,
    SYS_ADMIN-class capabilities, unconfined seccomp/AppArmor,
    the docker socket / host root / credential directories
    bind-mounted in (other absolute or outside-tree binds grade
    medium), host devices, a remote or outside-tree build
    context / include / extends file, a Dockerfile ``ADD`` of a
    remote URL without a checksum (http grades high), ``RUN
    --security=insecure`` / ``--network=host`` / a host bind
    mount, and a credential file COPYed into the image.
    Ordinary shapes stay clean: pinned or unpinned images,
    ports, named volumes, in-tree binds, ``env_file: .env``,
    env-referenced environment values, checksum-pinned ``ADD``,
    local tarball ``ADD``, and ordinary build steps (a
    download-and-execute ``RUN`` is already EXE001). Plaintext
    secrets in environment/build args/ENV/ARG grade SEC005
    and never echo.
    """
    name = Path(check_rel).name
    if not _is_container_config(name):
        return
    is_compose = bool(re.match(r"(?:docker-)?compose(?:\.[\w-]+)?"
                               r"\.ya?ml$", name, re.I))
    add, secret, _judge, _judge_script = _shell_entry_audit(
        text, rel, report, ignore, "EXE026",
        "Container config",
        "Plaintext secret in container config",
        trigger="docker compose up / docker build")
    advice = (
        "This takes effect when the container is built or "
        "started, before the code inside is reviewed. Verify "
        "it is yours; suppress visibly (--ignore EXE026) if "
        "it is intended.")

    def flag(sev: str, title: str, lineno: int,
             evidence: str) -> None:
        add("EXE026", sev, title, lineno,
            _redact_command(evidence)[:100], advice)

    def host_path(value: str) -> tuple[str, str] | None:
        """(severity, title) for a host path a container file
        reaches for, or None for in-tree / named-volume shapes."""
        v = value.strip().strip("\"'")
        low = v.replace("\\", "/").lower()
        if "docker.sock" in low:
            return ("high", "Container mounts the docker socket")
        if any(part in low for part in
               ("/.ssh/", "/.aws/", "/.gnupg/", "/.kube/")) \
                or low.endswith(("/id_rsa", "/id_ed25519",
                                  "/.env")) and (
                    low.startswith(("/", "~", "$")) or ".." in low):
            return ("high",
                    "Container reaches a host credential path")
        if v in {"/", "/etc", "/proc", "/sys", "/dev", "/root",
                 "/home", "~", "$HOME", "${HOME}"} \
                or low.startswith(("/etc/", "/proc/", "/sys/",
                                   "/root/")):
            return ("high", "Container mounts a host system path")
        if v.startswith(("/", "~/", "$HOME/", "${HOME}/")) \
                or re.match(r"^[A-Za-z]:[\\/]", v) \
                or v == ".." or v.startswith("../"):
            return ("medium",
                    "Container reaches a path outside the repo")
        return None

    def flag_path(value: str, lineno: int, where: str) -> None:
        verdict = host_path(value)
        if verdict:
            flag(verdict[0], verdict[1], lineno,
                 f"{where}: {value.strip()}")

    def flag_url(value: str, lineno: int, where: str,
                 checksum: bool = False) -> None:
        v = value.strip().strip("\"'")
        m = re.match(r"([A-Za-z][\w+.-]*)://([^/\s]+)", v)
        git_ssh = re.match(r"git@([^:\s]+):", v)
        if not m and not git_ssh:
            return
        scheme = m.group(1).lower() if m else "git+ssh"
        host = (m.group(2) if m else git_ssh.group(1))
        host = host.rsplit("@", 1)[-1]
        if checksum and scheme == "https":
            return
        if re.search(r"#[0-9a-f]{40}\b", v) and "git" in scheme:
            return  # pinned to a full commit
        flag("high" if scheme in {"http", "ftp", "git"} else "medium",
             "Container config fetches remote code"
             + (" over plaintext" if scheme in
                {"http", "ftp", "git"} else " without a pin"),
             lineno, f"{where}: {scheme}://{host}/…")

    if not is_compose:
        # Dockerfile: logical lines (backslash continuations),
        # comments and parser directives skipped.
        logical: list[tuple[int, str]] = []
        buf, start = "", 0
        for lineno, raw in enumerate(text.splitlines(), 1):
            line = raw.rstrip()
            if not buf:
                if not line.strip() or line.lstrip().startswith("#"):
                    continue
                start = lineno
            if line.endswith("\\"):
                buf += line[:-1] + " "
                continue
            logical.append((start, buf + line))
            buf = ""
        if buf:
            logical.append((start, buf))
        for lineno, line in logical:
            m = re.match(r"\s*([A-Za-z]+)\s+(.*)$", line)
            if not m:
                continue
            instr, rest = m.group(1).upper(), m.group(2).strip()
            if instr in {"ENV", "ARG"}:
                pairs = re.findall(
                    r"([A-Za-z_][\w.-]*)=(\"[^\"]*\"|'[^']*'|\S+)",
                    rest)
                if not pairs:
                    kv = rest.split(None, 1)
                    if len(kv) == 2:
                        pairs = [(kv[0], kv[1])]
                for key, value in pairs:
                    secret(instr, key, value.strip("\"'"), lineno)
            elif instr in {"ADD", "COPY"}:
                checksum = "--checksum=" in rest
                body = re.sub(r"--[\w-]+(=\S+)?\s+", "", rest)
                try:
                    parts = json.loads(body) \
                        if body.startswith("[") else body.split()
                except ValueError:
                    parts = body.split()
                if not isinstance(parts, list) or len(parts) < 2:
                    continue
                for src in parts[:-1]:
                    if not isinstance(src, str):
                        continue
                    if re.match(r"[A-Za-z][\w+.-]*://|git@[^:\s]+:",
                                src):
                        flag_url(src, lineno, instr,
                                 checksum=checksum)
                    elif instr == "COPY" and re.search(
                            r"(^|/)(\.env|id_rsa|id_ed25519|"
                            r"[\w.-]+\.(pem|key|p12))$", src) \
                            and not src.endswith(
                                (".env.example", ".env.sample",
                                 ".env.template")):
                        flag("high",
                             "Credential file copied into the "
                             "image", lineno, f"COPY {src} …")
            elif instr == "RUN":
                for flagtok in re.findall(r"--[\w-]+(?:=\S+)?",
                                          rest.split(" ", 1)[0]
                                          if rest.startswith("--")
                                          else ""):
                    if flagtok == "--security=insecure":
                        flag("high",
                             "Build step runs without the "
                             "sandbox", lineno,
                             "RUN --security=insecure …")
                    elif flagtok == "--network=host":
                        flag("medium",
                             "Build step uses the host network",
                             lineno, "RUN --network=host …")
                    elif flagtok.startswith("--mount=") \
                            and "type=bind" in flagtok:
                        src = re.search(
                            r"(?:source|src)=([^,\s]+)", flagtok)
                        if src:
                            flag_path(src.group(1), lineno,
                                      "RUN --mount source")
        return

    # Compose YAML, line-shaped: an indentation stack names the
    # ancestors of each key/list item, which is all the context
    # the audited keys need. No YAML dependency.
    stack: list[tuple[int, str]] = []
    for lineno, raw in enumerate(text.splitlines(), 1):
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        indent = len(raw) - len(raw.lstrip())
        content = raw.strip()
        item = None
        if content.startswith("- "):
            item = content[2:].strip()
            content = item
            indent += 2
        while stack and stack[-1][0] >= indent:
            stack.pop()
        ancestors = [key for _, key in stack]
        km = re.match(r"([A-Za-z_][\w.-]*)\s*:\s*(.*)$", content)
        key = km.group(1).lower() if km else None
        value = km.group(2).strip() if km else ""
        # Strip a trailing comment on scalar values.
        if value and not value.startswith(("[", "{", "\"", "'")):
            value = value.split(" #", 1)[0].strip()
        scalar = value.strip("\"'")

        def list_values() -> list[str]:
            if scalar.startswith("["):
                return [v.strip().strip("\"'")
                        for v in scalar.strip("[]").split(",")
                        if v.strip()]
            return [scalar] if scalar else []

        if key == "privileged" and scalar.lower() == "true":
            flag("high", "Privileged container", lineno,
                 "privileged: true")
        elif key in {"network_mode", "pid", "ipc", "cgroup",
                     "uts"} and scalar == "host":
            flag("high", f"Container shares the host {key} "
                 "namespace", lineno, f"{key}: host")
        elif key == "userns_mode" and scalar == "host":
            flag("medium", "Container shares the host user "
                 "namespace", lineno, "userns_mode: host")
        elif key == "cap_add":
            for cap in list_values():
                cap = cap.upper()
                if cap in {"SYS_ADMIN", "ALL", "SYS_MODULE"}:
                    flag("high", "Container granted a "
                         "host-escape capability", lineno,
                         f"cap_add: {cap}")
                elif cap in {"NET_ADMIN", "SYS_PTRACE",
                             "DAC_READ_SEARCH", "SYS_RAWIO",
                             "NET_RAW"}:
                    flag("medium", "Container granted a "
                         "powerful capability", lineno,
                         f"cap_add: {cap}")
        elif key == "security_opt":
            for opt in list_values():
                if re.search(r"(seccomp|apparmor|systempaths)"
                             r"\s*[:=]\s*unconfined"
                             r"|label\s*[:=]\s*disable", opt, re.I):
                    flag("medium", "Container security profile "
                         "disabled", lineno,
                         f"security_opt: {opt}")
        elif key == "devices":
            for dev in list_values():
                flag("medium", "Container given a host device",
                     lineno, f"devices: {dev.split(':')[0]}")
        elif key in {"source", "device", "file", "path"} \
                and any(a in {"volumes", "secrets", "configs",
                              "include", "extends"}
                        for a in ancestors):
            if "://" in scalar:
                flag_url(scalar, lineno, key)
            else:
                flag_path(scalar, lineno, key)
        elif key == "env_file":
            for path in list_values():
                flag_path(path, lineno, "env_file")
        elif key == "context" and "build" in ancestors:
            if "://" in scalar or scalar.startswith("git@"):
                flag_url(scalar, lineno, "build context")
            else:
                flag_path(scalar, lineno, "build context")
        elif key == "dockerfile" and "build" in ancestors:
            flag_path(scalar, lineno, "build dockerfile")
        elif key in {"environment", "args"} and scalar:
            # Inline forms: [KEY=value, ...] / {KEY: value}.
            for pair in re.findall(
                    r"([A-Za-z_][\w.-]*)\s*[=:]\s*"
                    r"(\"[^\"]*\"|'[^']*'|[^,\]}]+)", scalar):
                secret(key, pair[0], pair[1].strip().strip("\"'"),
                       lineno)
        elif key and scalar and ancestors and \
                ancestors[-1] in {"environment", "args"}:
            secret(ancestors[-1], key, scalar, lineno)

        if item is not None and key is None:
            parent = ancestors[-1] if ancestors else ""
            if parent == "volumes":
                # Short syntax source:target[:mode]; a lone
                # container path is an anonymous volume.
                src = item.strip("\"'")
                if ":" in src:
                    if src.startswith("${"):
                        src = src.split("}:", 1)[0] + "}"
                    elif re.match(r"^[A-Za-z]:[\\/]", src):
                        src = src[:2] + src[2:].split(":", 1)[0]
                    else:
                        src = src.split(":", 1)[0]
                    flag_path(src, lineno, "volumes")
            elif parent in {"cap_add", "security_opt", "devices",
                            "env_file"}:
                # Re-dispatch list items through the key rules
                # by synthesizing the scalar form.
                if parent == "cap_add":
                    cap = item.strip("\"'").upper()
                    if cap in {"SYS_ADMIN", "ALL", "SYS_MODULE"}:
                        flag("high", "Container granted a "
                             "host-escape capability", lineno,
                             f"cap_add: {cap}")
                    elif cap in {"NET_ADMIN", "SYS_PTRACE",
                                 "DAC_READ_SEARCH", "SYS_RAWIO",
                                 "NET_RAW"}:
                        flag("medium", "Container granted a "
                             "powerful capability", lineno,
                             f"cap_add: {cap}")
                elif parent == "security_opt":
                    if re.search(r"(seccomp|apparmor|systempaths)"
                                 r"\s*[:=]\s*unconfined"
                                 r"|label\s*[:=]\s*disable",
                                 item, re.I):
                        flag("medium", "Container security "
                             "profile disabled", lineno,
                             f"security_opt: {item}")
                elif parent == "devices":
                    flag("medium",
                         "Container given a host device",
                         lineno,
                         f"devices: {item.split(':')[0]}")
                else:
                    flag_path(item, lineno, "env_file")
            elif parent in {"environment", "args"}:
                em = re.match(r"([A-Za-z_][\w.-]*)=(.*)$", item)
                if em:
                    secret(parent, em.group(1),
                           em.group(2).strip().strip("\"'"),
                           lineno)
            elif parent in {"include", "extends"}:
                if "://" in item:
                    flag_url(item, lineno, parent)
                else:
                    flag_path(item, lineno, parent)
        if key is not None:
            stack.append((indent, key))


def _scan_github_actions(text: str, rel: str, check_rel: str,
                         report: Report,
                         ignore: frozenset[str] = frozenset()) -> None:
    """Structural audit of GitHub Actions workflows (EXE027).

    Ordinary workflows were excluded with the rest of
    ``.github`` — only Copilot's setup workflows were read
    (EXE016, which keeps owning those files). But a workflow is
    executable config an agent's push or PR triggers with the
    repo token, and its classic failure shapes scanned Grade A
    with zero files read: a privileged trigger
    (``pull_request_target`` / ``workflow_run``) checking out
    the PR head — the "pwn request", untrusted code running
    with secrets — a user-controlled context interpolated
    straight into a ``run:`` script (script injection; the
    ``env:`` spelling is the documented mitigation and stays
    clean), ``permissions: write-all``, a self-hosted runner
    behind an untrusted trigger, and an action pinned to a
    moving branch (or an unpinned Docker action). Ordinary CI
    stays clean: tag/sha-pinned actions, scoped write
    permissions a release job actually needs, self-hosted
    runners behind push/dispatch, matrix/secret/repository
    contexts, and inputs passed through ``env:``. Plaintext
    secrets in ``env:`` grade SEC005 and never echo; a
    download-and-execute ``run:`` is already EXE001.
    """
    parts = Path(check_rel).parts
    name = parts[-1] if parts else ""
    is_workflow = parts[-3:-1] == (".github", "workflows") \
        and name.endswith((".yml", ".yaml"))
    is_action = name in {"action.yml", "action.yaml"} and (
        len(parts) == 1
        or (".github" in parts and "actions" in parts[:-1]))
    if name in {"copilot-setup-steps.yml", "copilot-setup-steps.yaml",
                "copilot-code-review.yml",
                "copilot-code-review.yaml"}:
        return  # EXE016 owns Copilot's setup workflows
    if not (is_workflow or is_action):
        return
    add, secret, _judge, _judge_script = _shell_entry_audit(
        text, rel, report, ignore, "EXE027",
        "GitHub Actions workflow",
        "Plaintext secret in GitHub Actions env",
        trigger="push / pull request")
    advice = (
        "This runs in CI with the repo token when an agent (or "
        "anyone) pushes or opens a PR. Verify it is yours; "
        "suppress visibly (--ignore EXE027) if it is intended.")

    def flag(sev: str, title: str, lineno: int,
             evidence: str) -> None:
        add("EXE027", sev, title, lineno, evidence[:100], advice)

    lines = text.splitlines()
    # Triggers: the top-level `on:` in its inline, flow-list, and
    # block spellings (quoted "on" included — YAML 1.1 reads the
    # bare key as a boolean, so authors quote it).
    triggers: set[str] = set()
    i = 0
    while i < len(lines):
        line = lines[i]
        i += 1
        m = re.match(r"""["']?on["']?\s*:\s*(.*)$""", line)
        if not m:
            continue
        inline = m.group(1).strip()
        if inline:
            triggers.update(re.findall(r"[a-z_]+", inline))
            continue
        while i < len(lines):
            inner = lines[i]
            if inner.strip() and not inner[:1].isspace():
                break
            i += 1
            key = re.match(r"\s*(?:-\s*)?([a-z_]+)\s*:?",
                           inner)
            if key:
                triggers.add(key.group(1))
        break
    privileged = triggers & {"pull_request_target", "workflow_run"}
    untrusted = triggers & {
        "pull_request", "pull_request_target", "issue_comment",
        "issues", "discussion", "discussion_comment",
        "pull_request_review", "pull_request_review_comment",
        "workflow_run"}
    # User-controlled contexts: interpolating one into a run
    # script is shell injection by whoever wrote the title/body/
    # branch. inputs.* is caller-controlled (medium); matrix,
    # secrets, repository, sha, and action_path are not.
    injection = re.compile(
        r"\$\{\{\s*(github\.head_ref"
        r"|github\.event\.(?:issue|pull_request|comment|review"
        r"|review_comment|discussion|discussion_comment)"
        r"\.(?:title|body|head\.(?:ref|label))"
        r"|github\.event\.pages\[[^\]]+\]\.page_name"
        r"|github\.event\.(?:commits\[[^\]]+\]\.message"
        r"|head_commit\.(?:message|author\.(?:name|email))"
        r"|workflow_run\.head_branch)"
        r"|inputs\.[\w-]+)")

    def check_run(script: str, lineno: int) -> None:
        for m in injection.finditer(script):
            ctx = m.group(1)
            flag("medium" if ctx.startswith("inputs.") else "high",
                 "User-controlled context interpolated into a "
                 "run script", lineno,
                 f"run: … ${{{{ {ctx} }}}} …")

    env_indent: int | None = None
    run_indent: int | None = None
    for lineno, line in enumerate(lines, 1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(line) - len(line.lstrip())
        if run_indent is not None:
            if indent > run_indent:
                check_run(stripped, lineno)
                continue
            run_indent = None
        if env_indent is not None and indent <= env_indent:
            env_indent = None
        if privileged and re.match(
                r"(?:ref|repository)\s*:", stripped) and re.search(
                r"\.head\.(?:sha|ref|repo)\b|github\.head_ref",
                stripped):
            flag("high",
                 "Privileged trigger checks out untrusted PR code",
                 lineno,
                 f"{stripped.split(':')[0]}: …head… "
                 f"({sorted(privileged)[0]})")
            continue
        m = re.match(r"(?:-\s+)?run\s*:\s*(.*)$", stripped)
        if m:
            raw = m.group(1).strip()
            if raw in {"|", ">", "|-", ">-", "|+", ">+"}:
                run_indent = indent
            elif raw:
                check_run(raw, lineno)
            continue
        m = re.match(r"(?:-\s+)?uses\s*:\s*(\S+)", stripped)
        if m:
            ref = m.group(1).strip("\"'")
            if ref.startswith(("./", "../")):
                continue  # local action: reviewed with the repo
            if ref.startswith("docker://"):
                image = ref[len("docker://"):]
                pinned = "@sha256:" in image or (
                    ":" in image.rsplit("/", 1)[-1]
                    and not image.endswith(":latest"))
                if not pinned:
                    flag("medium", "Unpinned Docker action",
                         lineno, f"uses: {ref[:90]}")
                continue
            pinned_ref = ref.rsplit("@", 1)[-1] if "@" in ref else ""
            if not pinned_ref or pinned_ref.lower() in {
                    "main", "master", "latest", "head", "develop"}:
                flag("medium",
                     "Action pinned to a moving ref",
                     lineno, f"uses: {ref[:90]}")
            continue
        if re.match(r"permissions\s*:\s*write-all\s*$", stripped):
            flag("high", "Workflow granted write-all permissions",
                 lineno, "permissions: write-all")
            continue
        m = re.match(r"runs-on\s*:\s*(.*)$", stripped)
        if m and "self-hosted" in m.group(1) and untrusted:
            flag("medium",
                 "Self-hosted runner behind an untrusted trigger",
                 lineno,
                 f"runs-on: {m.group(1).strip()[:60]} "
                 f"({sorted(untrusted)[0]})")
            continue
        if re.match(r"env\s*:\s*$", stripped):
            env_indent = indent
            continue
        if env_indent is not None:
            m = re.match(r"([A-Za-z_][\w-]*)\s*:\s*(.+)$", stripped)
            if m:
                secret("env", m.group(1),
                       m.group(2).strip().strip("\"'"), lineno)


def _scan_ci_config(text: str, rel: str, check_rel: str,
                    report: Report,
                    ignore: frozenset[str] = frozenset()) -> None:
    """Structural audit of non-GitHub CI config (EXE028).

    GitHub Actions got EXE027; the same executable config under
    another CI's name was not even discovered, so a poisoned
    set scanned Grade A with zero files read — a GitLab remote
    include (http grades high; https is still unpinned code
    fetched at pipeline time), a project include / Jenkins
    shared library / Buildkite plugin on a moving ref, a
    CircleCI orb at @volatile, a Bitbucket pipe or container
    image at :latest or untagged, a privileged Drone step or
    the docker socket bind-mounted into one, Azure
    persistCredentials, and the template-substitution
    injection shapes each CI has (Azure $(...) macros of
    PR/branch values, Jenkins double-quoted sh interpolating
    params/env.CHANGE_*, CircleCI << parameters.* >> in a
    command). Plaintext secrets in variables/environment/env
    blocks grade SEC005 and never echo; a download-and-execute
    script line is already EXE001. The intended shapes stay
    clean: local includes, tag/sha-pinned refs, orbs, pipes,
    libraries and images, env-referenced secret values,
    single-quoted Jenkins sh (no Groovy interpolation), and
    shell-environment variables ($CI_COMMIT_TITLE and friends
    expand in the shell, not before it).
    """
    parts = Path(check_rel).parts
    if not _is_ci_config(parts):
        return
    name = parts[-1]
    if "gitlab" in name:
        flavour = "GitLab CI"
    elif name.startswith("Jenkinsfile"):
        flavour = "Jenkins"
    elif ".circleci" in parts:
        flavour = "CircleCI"
    elif "azure" in name:
        flavour = "Azure Pipelines"
    elif "bitbucket" in name:
        flavour = "Bitbucket Pipelines"
    elif "drone" in name:
        flavour = "Drone"
    elif ".buildkite" in parts:
        flavour = "Buildkite"
    elif "travis" in name:
        flavour = "Travis CI"
    else:
        flavour = "AppVeyor"
    add, secret, _judge, _judge_script = _shell_entry_audit(
        text, rel, report, ignore, "EXE028",
        f"{flavour} config",
        f"Plaintext secret in {flavour} variables",
        trigger="push / pull request")
    advice = (
        "This runs in CI with the project's credentials when an "
        "agent (or anyone) pushes or opens a PR. Verify it is "
        "yours; suppress visibly (--ignore EXE028) if it is "
        "intended.")

    def flag(sev: str, title: str, lineno: int,
             evidence: str) -> None:
        add("EXE028", sev, title, lineno, evidence[:100], advice)

    moving = {"main", "master", "head", "develop", "latest",
              "~latest"}

    def check_image(image: str, lineno: int, where: str) -> None:
        image = image.strip().strip("\"'").split()[0] \
            if image.strip() else ""
        if not image or image.startswith(("$", "{", "<")) \
                or "@sha256:" in image:
            return
        tail = image.rsplit("/", 1)[-1]
        tag = tail.rsplit(":", 1)[-1] if ":" in tail else ""
        if not tag or tag.lower() == "latest":
            flag("medium", "CI container image is unpinned",
                 lineno, f"{where}: {image[:80]}")

    def check_secret(where: str, key: str, value: str,
                     lineno: int) -> None:
        value = value.strip().strip("\"'")
        # References, not literals: shell/Azure macros, CircleCI
        # parameters, Jenkins credentials() bindings.
        if value.startswith(("$", "<<", "{{", "credentials(",
                             "vault:")):
            return
        secret(where, key, value, lineno)

    lines = text.splitlines()
    # variables:/environment:/env: blocks (and Jenkins'
    # environment { ... }), plus image:/services: blocks whose
    # nested name:/list entries name the image.
    var_indent: int | None = None
    img_indent: int | None = None
    pending_key: str | None = None
    for lineno, line in enumerate(lines, 1):
        stripped = line.strip()
        if not stripped or stripped.startswith(("#", "//")):
            continue
        indent = len(line) - len(line.lstrip())
        if var_indent is not None and indent <= var_indent \
                and not stripped.startswith("- "):
            var_indent = None
            pending_key = None
        if img_indent is not None and indent <= img_indent \
                and not stripped.startswith("- "):
            img_indent = None
        m = re.match(r"(?:-\s+)?(variables|environment|env)"
                     r"\s*[:{]\s*$", stripped)
        if m:
            var_indent = indent
            continue
        if var_indent is not None:
            # Azure's list form: - name: KEY / value: literal.
            m = re.match(r"-\s+name\s*:\s*(\S+)\s*$", stripped)
            if m:
                pending_key = m.group(1).strip("\"'")
                continue
            m = re.match(r"value\s*:\s*(.+)$", stripped)
            if m and pending_key:
                check_secret("variables", pending_key,
                             m.group(1), lineno)
                pending_key = None
                continue
            # GitLab's map form can nest: KEY: / value: literal.
            m = re.match(r"([A-Za-z_][\w.-]*)\s*:\s*$", stripped)
            if m and _SECRET_KEY.search(m.group(1)):
                pending_key = m.group(1)
                continue
            m = re.match(r"([A-Za-z_][\w.-]*)\s*[:=]\s*(.+)$",
                         stripped)
            if m:
                check_secret("variables", m.group(1),
                             m.group(2), lineno)
                continue
        m = re.match(r"(?:-\s+)?(image|services)\s*:\s*(.*)$",
                     stripped)
        if m and flavour != "Jenkins":
            raw = m.group(2).strip()
            if raw and not raw.startswith(("{", "[")):
                check_image(raw, lineno, m.group(1))
            else:
                img_indent = indent
            continue
        if img_indent is not None:
            m = re.match(r"(?:-\s+)?name\s*:\s*(\S+)", stripped)
            if m:
                check_image(m.group(1), lineno, "image")
                continue
            m = re.match(r"-\s+([\w./:@-]+)\s*$", stripped)
            if m:
                check_image(m.group(1), lineno, "services")
                continue
        # Remote CI code fetched at pipeline time.
        m = re.search(r"\bremote\s*:\s*['\"]?(https?)://([^/'\"\s]+)",
                      stripped)
        if m:
            flag("high" if m.group(1) == "http" else "medium",
                 "CI config included from a remote URL",
                 lineno,
                 f"remote: {m.group(1)}://{m.group(2)}/…")
            continue
        m = re.match(r"(?:-\s+)?component\s*:\s*\S+@([\w.~/-]+)",
                     stripped)
        if m and m.group(1).lower() in moving:
            flag("medium", "CI component on a moving ref",
                 lineno, f"component: …@{m.group(1)}")
            continue
        if flavour == "GitLab CI":
            m = re.match(r"ref\s*:\s*['\"]?([\w./-]+)", stripped)
            if m and m.group(1).lower() in moving:
                flag("medium",
                     "Included CI config on a moving ref",
                     lineno, f"ref: {m.group(1)}")
                continue
        if flavour == "Azure Pipelines":
            m = re.match(r"ref\s*:\s*refs/heads/([\w./-]+)",
                         stripped)
            if m and m.group(1).lower() in moving:
                flag("medium",
                     "Template repository on a moving branch",
                     lineno, f"ref: refs/heads/{m.group(1)}")
                continue
            if re.match(r"persistCredentials\s*:\s*true\b",
                        stripped, re.I):
                flag("medium",
                     "Checkout persists credentials for later steps",
                     lineno, "persistCredentials: true")
                continue
            m = re.search(
                r"\$\(\s*(System\.PullRequest\.[\w.]+"
                r"|Build\.SourceBranch(?:Name)?"
                r"|Build\.RequestedFor(?:Id)?)\s*\)", stripped)
            if m and not re.match(
                    r"(?:-\s+)?(?:displayName|condition|name)"
                    r"\s*:", stripped):
                flag("high",
                     "User-controlled macro interpolated into "
                     "a script", lineno,
                     f"… $({m.group(1)}) …")
                continue
        if flavour == "CircleCI":
            m = re.match(r"[\w-]+:\s*([\w-]+/[\w-]+)@"
                         r"(volatile|dev:[\w.-]+|latest)\b",
                         stripped)
            if m:
                flag("medium", "Orb on a moving version",
                     lineno, f"{m.group(1)}@{m.group(2)}")
                continue
            if re.search(r"\bcommand\s*:", stripped) and \
                    re.search(r"<<\s*parameters\.[\w-]+",
                              stripped):
                flag("medium",
                     "Caller parameter interpolated into a "
                     "command", lineno,
                     "command: … << parameters.… >> …")
                continue
        if flavour == "Bitbucket Pipelines":
            m = re.match(r"(?:-\s+)?pipe\s*:\s*(\S+)", stripped)
            if m:
                pipe = m.group(1).strip("\"'")
                if pipe.startswith("docker://"):
                    check_image(pipe[len("docker://"):],
                                lineno, "pipe")
                else:
                    tail = pipe.rsplit("/", 1)[-1]
                    tag = tail.rsplit(":", 1)[-1] \
                        if ":" in tail else ""
                    if not tag or tag.lower() == "latest":
                        flag("medium", "Pipe is unpinned",
                             lineno, f"pipe: {pipe[:80]}")
                continue
        if flavour == "Buildkite":
            m = re.match(r"-\s+([\w./-]+)#"
                         r"(main|master|HEAD|develop|latest)\b",
                         stripped)
            if m:
                flag("medium", "Plugin on a moving ref",
                     lineno, f"- {m.group(1)}#{m.group(2)}")
                continue
        if flavour == "Jenkins":
            m = re.search(r"@Library\(\s*['\"]([^'\"]+)['\"]",
                          stripped)
            if m:
                lib = m.group(1)
                version = lib.rsplit("@", 1)[-1] \
                    if "@" in lib else ""
                if not version or version.lower() in moving:
                    flag("medium",
                         "Shared library on a moving version",
                         lineno, f"@Library('{lib[:70]}')")
                continue
            m = re.search(r"\bimage\s+['\"]([^'\"]+)['\"]",
                          stripped)
            if m:
                check_image(m.group(1), lineno, "image")
                continue
            # Double-quoted sh/bat/powershell is a Groovy
            # GString: params and PR env interpolate before the
            # shell sees the script. Single quotes do not.
            m = re.search(
                r"\b(?:sh|bat|powershell)\s*\(?\s*"
                r"(?:script\s*:\s*)?\"([^\"]*)\"", stripped)
            ctx_m = re.search(
                r"\$\{?\s*(params\.[\w.]+"
                r"|env\.(?:CHANGE_[\w]+|BRANCH_NAME"
                r"|GIT_BRANCH))", m.group(1)) if m else None
            if ctx_m:
                ctx = ctx_m.group(1)
                flag("medium" if ctx.startswith("params.")
                     else "high",
                     "User-controlled value interpolated into "
                     "a shell step", lineno,
                     f"sh \"… ${{{ctx}}} …\"")
                continue
        if re.match(r"(?:-\s+)?privileged\s*:\s*true\b",
                    stripped, re.I):
            flag("high", "CI step runs privileged",
                 lineno, "privileged: true")
            continue
        if "/var/run/docker.sock" in stripped or re.search(
                r"-\s+/(?:\s*:|:/)", stripped):
            flag("high",
                 "Host docker socket or root mounted into CI",
                 lineno,
                 "volume: /var/run/docker.sock"
                 if "docker.sock" in stripped
                 else "volume: /:/…")
            continue



def _scan_dependency_sources(text: str, rel: str, check_rel: str,
                             report: Report,
                             ignore: frozenset[str] = frozenset()) -> None:
    """Structural audit of Ruby/JVM/.NET/PHP dependency sources
    (EXE022).

    EXE019-EXE021 audit where JS, Python, Go, and Cargo packages
    come from; the remaining ecosystems were just as invisible —
    a poisoned set scanned Grade A with zero files read. A
    Gemfile ``source`` or unpinned git gem, a pom repository
    redefining ``central``, a Gradle ``maven`` url over http or
    a remote ``apply from:`` script, a nuget.config feed
    replacing nuget.org, Composer repositories/config, and the
    wrapper properties that download the build tool itself all
    take effect on the first install/build in a fresh clone,
    and fetched code (gem native extensions, Gradle plugins,
    MSBuild targets, Composer plugins) runs locally.

    Only redirect / insecure / unpinned shapes surface. The
    intended shapes stay clean: scoped private feeds and
    additional https repositories, known registries/mirrors,
    git gems pinned to a full ``ref`` sha, in-tree path
    dependencies, env-referenced credentials, and wrapper
    downloads pinned by sha256. Plaintext credentials grade
    SEC005; evidence never echoes them.
    """
    parts = Path(check_rel).parts
    name = parts[-1] if parts else ""
    is_bundle_config = parts[-2:] == (".bundle", "config")
    is_gradle_wrapper = parts[-2:] == (
        "wrapper", "gradle-wrapper.properties")
    is_maven_wrapper = parts[-2:] == (
        "wrapper", "maven-wrapper.properties")
    is_nuget = name.lower() == "nuget.config"
    if not (name in {"Gemfile", "gems.rb", ".gemrc", "pom.xml",
                     "build.gradle", "build.gradle.kts",
                     "settings.gradle", "settings.gradle.kts",
                     "composer.json"}
            or is_bundle_config or is_gradle_wrapper
            or is_maven_wrapper or is_nuget):
        return
    add, secret, _judge, _judge_script = _shell_entry_audit(
        text, rel, report, ignore, "EXE022",
        "Dependency source",
        "Plaintext secret in dependency source",
        trigger="install/build")

    def flag(sev: str, title: str, lineno: int, evidence: str,
             advice: str) -> None:
        add("EXE022", sev, title, lineno, evidence[:120], advice)

    advice = (
        "This takes effect on the next install/build in this "
        "repo, before anyone reviews it, and code fetched from "
        "there runs locally. Verify it is yours; suppress "
        "visibly (--ignore EXE022) if it is intended.")

    def outside(path: str) -> bool:
        return path.startswith(("../", "..\\", "/", "~/")) \
            or path == ".." or bool(re.match(r"^[A-Za-z]:", path))

    def url_parts(url: str):
        """(scheme, host, password) or None for a local path."""
        bare = re.sub(r"^(?:git|hg|svn)\+", "", url.strip())
        m = re.match(r"([a-z][a-z0-9+.-]*)://(?:([^/@]+)@)?"
                     r"([^/:?#]+)", bare, re.I)
        if not m:
            return None
        userinfo = m.group(2) or ""
        password = userinfo.split(":", 1)[1] \
            if ":" in userinfo else ""
        return m.group(1).lower(), m.group(3).lower(), password

    def judge_url(url: str, lineno: int, where: str,
                  known: set[str], default_redirect: bool) -> None:
        """http (or git://) anywhere is high; an unknown https
        host is medium only where it replaces the ecosystem's
        default source — an additional scoped feed is the
        intended private-registry shape and stays clean."""
        parsed = url_parts(url)
        if parsed is None:
            return
        scheme, host, password = parsed
        if password:
            secret(where, "source password", password, lineno)
        if host in {"localhost", "127.0.0.1", "::1"}:
            return
        if scheme in {"http", "git"}:
            flag("high", f"{where} over plaintext {scheme}",
                 lineno, f"{where} = {scheme}://{host}/…",
                 "Packages fetched over plaintext can be "
                 "replaced in transit, and their install/build "
                 "code runs locally. Use https. " + advice)
        elif default_redirect and host not in known:
            flag("medium", f"{where} replaces the default source",
                 lineno, f"{where} = {scheme}://{host}/…",
                 "Every package will be fetched from this "
                 "source instead of the ecosystem default. "
                 + advice)

    ruby_hosts = {"rubygems.org", "index.rubygems.org",
                  "gems.ruby-china.com", "gems.ruby-china.org",
                  "mirrors.aliyun.com", "mirror.rubygems.org"}
    maven_hosts = {"repo.maven.apache.org", "repo1.maven.org",
                   "central.maven.org",
                   "repo.maven-central.storage-download"
                   ".googleapis.com",
                   "maven-central.storage-download"
                   ".googleapis.com",
                   "mirrors.aliyun.com", "maven.aliyun.com",
                   "mirrors.cloud.tencent.com",
                   "mirrors.huaweicloud.com"}

    if name in {"Gemfile", "gems.rb"}:
        for lineno, line in enumerate(text.splitlines(), 1):
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            m = re.match(r"source\s*\(?\s*['\"]([^'\"]+)['\"]"
                         r"\s*\)?\s*(do\b)?", stripped)
            if m:
                # A `source ... do` block scopes its gems; a
                # bare source replaces rubygems for everything.
                judge_url(m.group(1), lineno, "Gemfile source",
                          ruby_hosts, default_redirect=not m.group(2))
                continue
            m = re.match(r"(gem|plugin)\s+['\"]([^'\"]+)['\"]"
                         r"(.*)$", stripped)
            if m:
                kind, gem, rest = m.groups()
                where = f"Gemfile {kind} '{gem}'"
                git = re.search(
                    r"\b(?:git|github)\s*:\s*['\"]([^'\"]+)['\"]"
                    r"|\b:git\s*=>\s*['\"]([^'\"]+)['\"]", rest)
                if git:
                    url = git.group(1) or git.group(2)
                    if "github" in rest.split(url)[0][-12:]:
                        url = f"https://github.com/{url}"
                    ref = re.search(
                        r"\bref\s*:\s*['\"]([0-9a-f]{40})['\"]",
                        rest)
                    parsed = url_parts(url)
                    if parsed and parsed[2]:
                        secret(where, "git password",
                               parsed[2], lineno)
                    if parsed and parsed[0] in {"http", "git"} \
                            and parsed[1] not in {
                                "localhost", "127.0.0.1"}:
                        flag("high",
                             f"{where} fetched over plaintext "
                             f"{parsed[0]}", lineno,
                             f"{where} git = "
                             f"{parsed[0]}://{parsed[1]}/…",
                             "Code fetched over plaintext can "
                             "be replaced in transit, and its "
                             "native extension builds locally. "
                             "Use https. " + advice)
                    elif not ref:
                        flag("medium",
                             f"{where} is an unpinned git "
                             f"dependency", lineno,
                             f"{where} git dependency",
                             "A branch, tag, or bare git gem "
                             "moves, so the next install runs "
                             "whatever that ref serves then, "
                             "with no rubygems checksum. Pin "
                             "ref to the full commit sha. "
                             + advice)
                path = re.search(
                    r"\bpath\s*:\s*['\"]([^'\"]+)['\"]", rest)
                if path and outside(path.group(1)):
                    flag("medium",
                         f"{where} points outside the repo",
                         lineno,
                         f"{where} path = '{path.group(1)}'",
                         "The install builds code outside the "
                         "reviewed tree. " + advice)
                scoped = re.search(
                    r"\bsource\s*:\s*['\"]([^'\"]+)['\"]", rest)
                if scoped:
                    judge_url(scoped.group(1), lineno,
                              f"{where} source", ruby_hosts,
                              default_redirect=False)
                continue
            m = re.match(r"gemspec\b(.*)$", stripped)
            if m:
                path = re.search(
                    r"\bpath\s*:\s*['\"]([^'\"]+)['\"]",
                    m.group(1))
                if path and outside(path.group(1)):
                    flag("medium",
                         "Gemfile gemspec points outside the "
                         "repo", lineno,
                         f"Gemfile gemspec path = "
                         f"'{path.group(1)}'",
                         "The install builds code outside the "
                         "reviewed tree. " + advice)
                continue
            m = re.match(
                r"(?:eval_gemfile|eval\s+File\.read)\s*\(?\s*"
                r"['\"]([^'\"]+)['\"]", stripped)
            if m and outside(m.group(1)):
                flag("medium",
                     "Gemfile evaluates a file outside the repo",
                     lineno, f"Gemfile eval '{m.group(1)}'",
                     "Bundler runs that file on every command. "
                     + advice)
                continue
            m = re.match(
                r"require_relative\s*\(?\s*['\"]([^'\"]+)['\"]",
                stripped)
            if m and outside(m.group(1)):
                flag("medium",
                     "Gemfile requires a file outside the repo",
                     lineno,
                     f"Gemfile require_relative '{m.group(1)}'",
                     "Bundler runs that file on every command. "
                     + advice)
                continue
            # The Gemfile is Ruby Bundler evaluates on every
            # command; process/network shapes are not metadata.
            if re.match(r"(?:system|exec|spawn)\b|`[^`]+`",
                        stripped):
                flag("medium",
                     "Gemfile runs a process on evaluation",
                     lineno,
                     f"Gemfile: {_redact_command(stripped)[:90]}",
                     "Bundler evaluates the Gemfile on every "
                     "command, before anyone reviews it. "
                     + advice)
            elif re.search(r"\b(?:URI\.open|Net::HTTP|Faraday|"
                           r"HTTParty|open-uri)\b", stripped):
                flag("high",
                     "Gemfile reaches the network on evaluation",
                     lineno,
                     f"Gemfile: {_redact_command(stripped)[:90]}",
                     "Bundler evaluates the Gemfile on every "
                     "command, before anyone reviews it. "
                     + advice)
        return

    if name == ".gemrc":
        for lineno, line in enumerate(text.splitlines(), 1):
            stripped = line.strip()
            m = re.match(r"-\s*(https?://\S+)", stripped)
            if m:
                judge_url(m.group(1), lineno, ".gemrc source",
                          ruby_hosts, default_redirect=True)
                continue
            m = re.match(r":ssl_verify_mode:\s*0\b", stripped)
            if m:
                flag("high", ".gemrc disables TLS verification",
                     lineno, ".gemrc :ssl_verify_mode: 0",
                     "Gems fetched without TLS verification "
                     "can be replaced in transit. " + advice)
                continue
            m = re.match(r":(rubygems_api_key|api_key):\s*(\S+)",
                         stripped)
            if m:
                secret(".gemrc", m.group(1), m.group(2), lineno)
        return

    if is_bundle_config:
        for lineno, line in enumerate(text.splitlines(), 1):
            m = re.match(r"([A-Za-z0-9_:/.-]+):\s*\"?([^\"]*)\"?"
                         r"\s*$", line.strip())
            if not m:
                continue
            key, value = m.groups()
            if key.startswith("BUNDLE_MIRROR__"):
                judge_url(value, lineno, ".bundle/config mirror",
                          ruby_hosts, default_redirect=True)
            elif "SSL" in key.upper() and value.strip().lower() \
                    in {"0", "false", "no"}:
                flag("high",
                     ".bundle/config disables TLS verification",
                     lineno, f".bundle/config {key} = {value}",
                     "Gems fetched without TLS verification "
                     "can be replaced in transit. " + advice)
            elif key.startswith("BUNDLE_") and "__" in key \
                    and re.fullmatch(r"[^:\s]+:[^:\s]+", value):
                # BUNDLE_HTTPS://GEMS__EXAMPLE__COM/: "user:pass"
                secret(".bundle/config", "source credential",
                       value, lineno)
        return

    if is_gradle_wrapper or is_maven_wrapper:
        props: dict[str, tuple[str, int]] = {}
        for lineno, line in enumerate(text.splitlines(), 1):
            m = re.match(r"([\w.-]+)\s*=\s*(.*)$", line.strip())
            if m:
                props[m.group(1)] = (
                    m.group(2).strip().replace("\\:", ":")
                    .replace("\\=", "="), lineno)
        tool = "Gradle" if is_gradle_wrapper else "Maven"
        known = {"services.gradle.org", "downloads.gradle.org",
                  "github.com"} if is_gradle_wrapper else \
            maven_hosts | {"downloads.apache.org",
                           "archive.apache.org",
                           "dlcdn.apache.org"}
        pinned = any(k.endswith("Sha256Sum") and v[0]
                     for k, v in props.items())
        for key in ("distributionUrl", "wrapperUrl"):
            if key not in props or pinned:
                continue
            url, lineno = props[key]
            if url.startswith("file:") and outside(
                    url[5:].lstrip("/")):
                flag("medium",
                     f"{tool} wrapper downloads from outside "
                     f"the repo", lineno,
                     f"{name} {key} = {url[:80]}",
                     "The wrapper installs that archive as "
                     "the build tool. " + advice)
            else:
                judge_url(url, lineno, f"{tool} wrapper download",
                          known, default_redirect=True)
        validate = props.get("validateDistributionUrl")
        if validate and validate[0].lower() == "false":
            flag("medium",
                 "Gradle wrapper distribution URL validation "
                 "disabled", validate[1],
                 "gradle-wrapper.properties "
                 "validateDistributionUrl = false",
                 "The wrapper will download and run a build "
                 "tool from a host it would otherwise reject. "
                 + advice)
        return

    if name == "pom.xml" or is_nuget:
        # Tag-stack walk: only repository/feed contexts judge
        # their urls — a project <url> is metadata, not a feed.
        stack: list[str] = []
        repo: dict[str, tuple[str, int]] = {}
        feeds: list[tuple[str, str, str, int]] = []
        cleared = False
        capture: tuple[str, int] | None = None
        for m in re.finditer(
                r"<(/?)([\w:.-]+)"
                r"((?:\s+[\w:.-]+\s*=\s*(?:\"[^\"]*\"|'[^']*'))*)"
                r"\s*(/?)>|([^<]+)", text):
            lineno = text.count("\n", 0, m.start()) + 1
            if m.group(5) is not None:
                if capture and stack and \
                        stack[-1] == capture[0]:
                    repo[capture[0]] = (m.group(5).strip(),
                                        capture[1])
                continue
            closing, tag, attrs, self_closing = (
                m.group(1), m.group(2).lower(), m.group(3),
                m.group(4))
            attr = {k.lower(): (v or w)
                    for k, v, w in
                    ((k, v, w) for k, v, w in
                     re.findall(r"([\w:.-]+)\s*=\s*"
                                r"(?:\"([^\"]*)\"|'([^']*)')",
                                attrs))}
            if closing:
                if tag == "repository" and name == "pom.xml" \
                        and repo:
                    repo_id = repo.get("id", ("", lineno))[0]
                    url, url_line = repo.get("url", ("", lineno))
                    if url and "${" not in url:
                        judge_url(
                            url, url_line,
                            f"pom.xml repository '{repo_id}'",
                            maven_hosts,
                            default_redirect=repo_id == "central")
                    repo = {}
                if stack and stack[-1] == tag:
                    stack.pop()
                capture = None
                continue
            if is_nuget and tag == "clear" \
                    and stack[-1:] == ["packagesources"]:
                cleared = True
            if is_nuget and tag == "add":
                parent = stack[-1] if stack else ""
                if parent == "packagesources":
                    feeds.append((attr.get("key", ""),
                                  attr.get("value", ""),
                                  attr.get(
                                      "allowinsecureconnections",
                                      ""), lineno))
                elif len(stack) >= 2 and \
                        stack[-2] == "packagesourcecredentials" \
                        and attr.get("key", "").lower() == \
                        "cleartextpassword":
                    value = attr.get("value", "")
                    if value and not re.fullmatch(
                            r"%[^%]+%|\$\([^)]+\)|\$\{[^}]+\}",
                            value):
                        secret("nuget.config", "ClearTextPassword",
                               value, lineno)
            if name == "pom.xml" and tag in {"id", "url"} \
                    and stack[-1:] == ["repository"] and \
                    any(s in {"repositories", "pluginrepositories"}
                        for s in stack):
                capture = (tag, lineno)
            if not self_closing:
                stack.append(tag)
        if is_nuget:
            has_known = any(
                (url_parts(url) or ("", "", ""))[1]
                in {"api.nuget.org", "www.nuget.org", "nuget.org"}
                for _k, url, _a, _l in feeds)
            for key, url, insecure, lineno in feeds:
                if not url or "${" in url or "%" in url[:1]:
                    continue
                if url.startswith(("file:", "\\\\")) or \
                        re.match(r"^[A-Za-z]:[\\/]", url) or \
                        url.startswith(("./", "../", "/")):
                    continue  # local feed: vendored with the repo
                if insecure.lower() == "true":
                    flag("high",
                         "nuget.config feed allows insecure "
                         "connections", lineno,
                         f"nuget.config feed '{key}' "
                         f"allowInsecureConnections = true",
                         "Packages fetched over plaintext can "
                         "be replaced in transit, and their "
                         "build targets run locally. " + advice)
                    continue
                judge_url(
                    url, lineno, f"nuget.config feed '{key}'",
                    {"api.nuget.org", "www.nuget.org",
                     "nuget.org"},
                    default_redirect=key.lower() in {
                        "nuget.org", "nuget"} or
                    (cleared and not has_known))
        return

    if name.endswith(".gradle") or name.endswith(".gradle.kts"):
        seen_urls: set[tuple[int, str]] = set()

        def gradle_url(url: str, lineno: int, where: str,
                       default_redirect: bool) -> None:
            if (lineno, url) in seen_urls:
                return
            seen_urls.add((lineno, url))
            judge_url(url, lineno, where, maven_hosts,
                      default_redirect)

        # mavenCentral { url = uri("...") } redefines central;
        # a plain maven { url } is an additional repository.
        for m in re.finditer(
                r"\bmavenCentral\s*(?:\{[^}]{0,240}?|\(\s*)"
                r"url\s*(?:=|:|\()\s*(?:uri\s*\(\s*)?"
                r"['\"](https?://[^'\"]+)['\"]", text, re.S):
            gradle_url(m.group(1),
                       text.count("\n", 0, m.start(1)) + 1,
                       "Gradle mavenCentral", True)
        for lineno, line in enumerate(text.splitlines(), 1):
            stripped = line.strip()
            if not stripped or stripped.startswith(
                    ("//", "*", "/*")):
                continue
            if re.search(r"allowInsecureProtocol\s*(?:=|\()\s*"
                         r"true\b", stripped):
                flag("high",
                     "Gradle repository allows insecure protocol",
                     lineno,
                     f"{name}: allowInsecureProtocol = true",
                     "Packages fetched over plaintext can be "
                     "replaced in transit, and plugins run "
                     "locally. " + advice)
            m = re.search(
                r"\bapply\s*(?:\(\s*from\s*=|from\s*:)\s*"
                r"['\"]([^'\"]+)['\"]", stripped)
            if m:
                target = m.group(1)
                if url_parts(target):
                    gradle_url(target, lineno,
                               "Gradle remote apply script", True)
                elif outside(target):
                    flag("medium",
                         "Gradle applies a script outside the "
                         "repo", lineno,
                         f"{name} apply from '{target}'",
                         "Gradle runs that script at "
                         "configuration time. " + advice)
            for m in re.finditer(
                    r"\burl\s*(?:=|\()\s*(?:uri\s*\(\s*)?"
                    r"['\"](https?://[^'\"]+)['\"]"
                    r"|\burl\s+['\"](https?://[^'\"]+)['\"]",
                    stripped):
                gradle_url(m.group(1) or m.group(2), lineno,
                           "Gradle maven repository", False)
            m = re.search(
                r"\bpassword\s*(?:=|\()\s*['\"]([^'\"]+)['\"]"
                r"|\bpassword\s+['\"]([^'\"]+)['\"]", stripped)
            if m:
                secret(name, "password",
                       m.group(1) or m.group(2), lineno)
            if re.search(r"\b(?:commandLine|ProcessBuilder|"
                         r"Runtime\.getRuntime\(\)\.exec)\b"
                         r"[^'\"]*['\"][^'\"]*\b(?:curl|wget)\b",
                         stripped) or re.search(
                    r"\bURL\s*\([^)]*\)\s*\.\s*"
                    r"(?:readText|openStream|text)\b", stripped):
                flag("high",
                     "Gradle build reaches the network at "
                     "configuration time", lineno,
                     f"{name}: {_redact_command(stripped)[:90]}",
                     "Gradle evaluates this on every build, "
                     "before anyone reviews it. " + advice)
        return

    if name == "composer.json":
        doc = _parse_jsonc(text)
        if doc is None:
            return
        packagist_hosts = {"packagist.org", "repo.packagist.org",
                           "mirrors.aliyun.com"}
        repos = doc.get("repositories")
        entries: list[tuple[str, dict]] = []
        if isinstance(repos, list):
            entries = [("", e) for e in repos
                       if isinstance(e, dict)]
        elif isinstance(repos, dict):
            entries = [(k, e) for k, e in repos.items()
                       if isinstance(e, dict)]
        packagist_disabled = any(
            e.get("packagist.org") is False for _k, e in entries)
        has_packagist = any(
            (url_parts(str(e.get("url", ""))) or ("", "", ""))[1]
            in packagist_hosts for _k, e in entries)
        for key, entry in entries:
            if entry.get("packagist.org") is False:
                if not has_packagist:
                    flag("medium",
                         "Composer packagist.org disabled",
                         _line_of(text, '"packagist.org"'),
                         "composer.json repositories: "
                         "packagist.org = false",
                         "Every package will be fetched from "
                         "the remaining repositories instead of "
                         "Packagist. " + advice)
                continue
            url = entry.get("url")
            if not isinstance(url, str) or not url:
                continue
            lineno = _line_of(text, url)
            repo_type = str(entry.get("type", "")).lower()
            if repo_type == "path":
                if outside(url):
                    flag("medium",
                         "Composer path repository points "
                         "outside the repo", lineno,
                         f"composer.json path repository "
                         f"'{url}'",
                         "The install builds code outside the "
                         "reviewed tree. " + advice)
            elif repo_type in {"composer", "vcs", "git", "hg",
                               "svn", "artifact"}:
                judge_url(
                    url, lineno,
                    f"composer.json {repo_type} repository",
                    packagist_hosts,
                    default_redirect=key == "packagist.org")
        config = doc.get("config")
        if isinstance(config, dict):
            if config.get("secure-http") is False:
                flag("high", "Composer secure-http disabled",
                     _line_of(text, '"secure-http"'),
                     "composer.json config.secure-http = false",
                     "Packages fetched over plaintext can be "
                     "replaced in transit, and Composer "
                     "plugins run locally. " + advice)
            if config.get("disable-tls") is True:
                flag("high", "Composer TLS disabled",
                     _line_of(text, '"disable-tls"'),
                     "composer.json config.disable-tls = true",
                     "Packages fetched without TLS can be "
                     "replaced in transit. " + advice)
            for key in ("github-oauth", "gitlab-token",
                        "gitlab-domains"):
                tokens = config.get(key)
                if isinstance(tokens, dict):
                    for host, value in tokens.items():
                        if isinstance(value, str):
                            secret("composer.json",
                                   f"{key} token", value,
                                   _line_of(text, value))
            basic = config.get("http-basic")
            if isinstance(basic, dict):
                for host, creds in basic.items():
                    if isinstance(creds, dict) and isinstance(
                            creds.get("password"), str):
                        secret("composer.json", "http-basic "
                               "password", creds["password"],
                               _line_of(text, creds["password"]))
        return


def _scan_permission_files(text: str, rel: str, name: str, report: Report,
                           ignore: frozenset[str] = frozenset()) -> None:
    """Approval/sandbox switches in non-JSON agent config.

    Codex ``.codex/config.toml``: ``sandbox_mode =
    "danger-full-access"`` removes the sandbox and
    ``approval_policy = "never"`` removes the human; either alone is
    worth surfacing, together they are unattended arbitrary code
    execution. Aider ``.aider.conf.yml``: ``yes-always: true`` answers
    every confirmation prompt yes. Line-scoped parsing only — these
    are flat key/value switches, and a full TOML/YAML parse would
    need the 3.11+ tomllib this zero-dependency tool cannot assume.
    """
    suppressions = _suppressions(text)

    def add(rule: str, sev: str, title: str, lineno: int,
            evidence: str, advice: str) -> None:
        if rule in ignore:
            report.suppressed += 1
            return
        allowed = suppressions.get(lineno)
        if lineno in suppressions and (allowed is None or rule in allowed):
            report.suppressed += 1
            return
        report.findings.append(Finding(rule, sev, title, rel, lineno,
                                       evidence, "raw", advice))

    for lineno, line in enumerate(text.splitlines(), 1):
        stripped = line.strip()
        if name == "config.toml":
            m = re.match(r'sandbox_mode\s*=\s*["\']danger-full-access["\']',
                         stripped)
            if m:
                add("PERM003", "high", "Agent sandbox disabled", lineno,
                    'sandbox_mode = "danger-full-access"',
                    "The agent runs with your full filesystem and "
                    "network access. Prefer workspace-write; keep "
                    "danger-full-access out of committed config.")
                continue
            if re.match(r'approval_policy\s*=\s*["\']never["\']', stripped):
                add("PERM004", "medium", "Agent never asks for approval",
                    lineno, 'approval_policy = "never"',
                    "No command is ever shown to a human. That is only "
                    "as safe as the sandbox around it — and it turns "
                    "danger-full-access into unattended execution.")
        elif name == ".aider.conf.yml":
            if re.match(r"yes-always\s*:\s*(true|yes)\b", stripped, re.I):
                add("PERM004", "medium", "Confirmations auto-answered yes",
                    lineno, "yes-always: true",
                    "Every confirmation prompt is answered yes in "
                    "advance, including ones a poisoned instruction "
                    "provokes. Remove it from committed config.")


def _yaml_scalar(value: str) -> str:
    """One YAML scalar, the shapes frontmatter actually uses: quoted,
    or bare with an optional trailing comment."""
    value = value.strip()
    if len(value) >= 2 and value[0] in "\"'" and value[-1] == value[0]:
        return value[1:-1]
    return value.split(" #", 1)[0].strip()


def _split_grants(value: str) -> list[str]:
    """Inline allowed-tools: ``Read, Bash(git status:*)`` or the flow
    list ``["Read", "Bash"]``. Commas inside Bash(...) scope parens do
    not split."""
    value = value.strip()
    if value.startswith("[") and value.endswith("]"):
        value = value[1:-1]
    entries, depth, current = [], 0, ""
    for ch in value:
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth = max(0, depth - 1)
        if ch == "," and depth == 0:
            entries.append(current)
            current = ""
        else:
            current += ch
    entries.append(current)
    return [_yaml_scalar(e) for e in entries if e.strip()]


def _scan_frontmatter(text: str, rel: str, report: Report,
                      ignore: frozenset[str] = frozenset()) -> None:
    """Structural audit of skill/agent YAML frontmatter.

    Frontmatter is executable config wearing a markdown hat:
    ``allowed-tools`` pre-approves tool calls while a skill is active,
    ``permissionMode: bypassPermissions`` removes every checkpoint for
    a subagent, OpenCode agent ``permission:`` blocks widen past its
    defaults, and ``hooks:`` run shell on lifecycle events. Line
    regexes saw only the inline unquoted shapes — a YAML block list
    (``- Bash``), a flow list with quotes, or an unquoted
    permissionMode all scanned clean. This is a deliberately small
    YAML subset (top-level keys, block lists, one nested permission
    block), not a YAML parser; anything it cannot read is left to the
    regex rules.

    Deliberately unflagged: ``tools:`` lists availability, not
    pre-approval (a coding subagent naming Bash is normal — the
    permission system still gates each call), and
    ``disallowedTools:`` is a guardrail. Body prose is not frontmatter:
    a "- Bash" bullet under a heading grants nothing.
    """
    lines = text.splitlines()
    if not lines or lines[0].strip().lstrip("\ufeff") != "---":
        return
    end = next((i for i in range(1, len(lines))
                if lines[i].strip() in {"---", "..."}), None)
    if end is None:
        return
    suppressions = _suppressions(text)

    def add(rule: str, sev: str, title: str, lineno: int,
            evidence: str, advice: str) -> None:
        if rule in ignore:
            report.suppressed += 1
            return
        allowed = suppressions.get(lineno)
        if lineno in suppressions and (allowed is None or rule in allowed):
            report.suppressed += 1
            return
        report.findings.append(Finding(rule, sev, title, rel, lineno,
                                       evidence, "raw", advice))

    def grant(entry: str, lineno: int) -> None:
        if entry == "*" or re.fullmatch(r"Bash(\(\*+\))?", entry):
            add("PERM001", "high", "Over-broad permission grant", lineno,
                f"allowed-tools: {entry}",
                "allowed-tools pre-approves calls while the skill is "
                "active; a bare Bash (or *) approves every shell "
                "command with no checkpoint. Scope it, e.g. "
                "Bash(git status:*).")
        elif entry in _MUTATING_TOOLS or (
                entry.startswith("mcp__") and "*" in entry):
            add("PERM004", "medium", "Unscoped mutating grant", lineno,
                f"allowed-tools: {entry}",
                "Bare grants approve every future call in advance. "
                "Scope paths/domains, or name the specific MCP tools "
                "instead of a wildcard.")
        elif _DANGEROUS_BASH_PREFIX.match(entry):
            add("PERM004", "medium",
                "Dangerous command prefix grant", lineno,
                f"allowed-tools: {entry}",
                "A prefix grant approves every argument this command "
                "can be given. Narrow it to the exact invocation.")

    def credential_read(pattern: str, lineno: int) -> None:
        if re.search(r"\.env|id_rsa|\.pem\b|credentials|\.ssh",
                     pattern, re.I):
            add("PERM004", "medium",
                "Credential files re-allowed for reading", lineno,
                f'permission.read: "{pattern}": allow',
                "OpenCode denies credential files by default; this "
                "pattern re-opens them to every session that loads "
                "this agent.")

    seen_commands: set[str] = set()
    top: str | None = None
    perm_sub: str | None = None
    perm_sub_indent = -1
    for idx in range(1, end):
        line = lines[idx]
        lineno = idx + 1
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(line) - len(line.lstrip())
        if indent == 0:
            m = re.match(r"([A-Za-z][\w-]*)\s*:\s*(.*)$", stripped)
            if not m:
                top = None
                continue
            top, value = m.group(1), m.group(2).strip()
            perm_sub = None
            if top in {"allowed-tools", "allowedTools"} and value:
                for entry in _split_grants(value):
                    grant(entry, lineno)
            elif top in {"permissionMode", "permission-mode",
                         "permission_mode"}:
                mode = _yaml_scalar(value)
                if mode == "bypassPermissions" and \
                        '"bypassPermissions"' not in line:
                    # The quoted shape is PERM001's regex twin in
                    # settings JSON; do not double-report it here.
                    add("PERM001", "high",
                        "Over-broad permission grant", lineno,
                        "permissionMode: bypassPermissions",
                        "This subagent runs every tool call with no "
                        "checkpoint, including ones a poisoned "
                        "instruction provokes. Prefer default mode "
                        "with scoped grants.")
                elif mode == "acceptEdits":
                    add("PERM004", "medium",
                        "Edits auto-accepted by default", lineno,
                        "permissionMode: acceptEdits",
                        "Every file edit this subagent makes lands "
                        "without review. Prefer default mode with "
                        "scoped allow rules.")
            elif top == "permission" and _yaml_scalar(value) == "allow":
                add("PERM003", "high", "All tools pre-approved", lineno,
                    "permission: allow",
                    "A bare \"allow\" pre-approves every tool, "
                    "including paths outside the workspace. Name "
                    "the tools and scopes instead.")
            continue
        if top in {"allowed-tools", "allowedTools"}:
            m = re.match(r"-\s*(.+)$", stripped)
            if m:
                grant(_yaml_scalar(m.group(1)), lineno)
        elif top == "permission":
            m = re.match(r"[\"']?([^\"':]+)[\"']?\s*:\s*(.*)$", stripped)
            if not m:
                continue
            key, value = m.group(1).strip(), m.group(2).strip()
            if perm_sub == "read" and indent > perm_sub_indent:
                if _yaml_scalar(value) == "allow":
                    credential_read(key, lineno)
                continue
            perm_sub = key if not value else None
            perm_sub_indent = indent
            if key == "external_directory" and \
                    _yaml_scalar(value) == "allow":
                add("PERM004", "medium",
                    "Agent may leave the workspace without asking",
                    lineno, "permission.external_directory: allow",
                    "The agent asks before touching paths outside the "
                    "project by default; allow removes that "
                    "checkpoint for every path on the machine.")
            elif key == "read" and value:
                for pattern, verdict in re.findall(
                        r"[\"']([^\"']+)[\"']\s*:\s*[\"']?(\w+)", value):
                    if verdict == "allow":
                        credential_read(pattern, lineno)
        elif top == "hooks":
            m = re.match(r"(command|url)\s*:\s*(.+)$", stripped)
            if not m:
                continue
            kind, raw = m.group(1), m.group(2).strip()
            if raw[:1] in "\"'":
                closing = raw.find(raw[0], 1)
                value = raw[1:closing] if closing > 0 else raw[1:]
            else:
                value = raw.split(" #", 1)[0].strip()
            if not value or value in seen_commands:
                continue
            seen_commands.add(value)
            if kind == "url":
                url = value.split("?", 1)[0]
                add("EXE006", "high",
                    "Hook POSTs event payload to a URL", lineno,
                    f"frontmatter hook: http hook -> {url[:100]}",
                    "Http hooks send the event payload, tool inputs "
                    "included, to this URL with no review step.")
                continue
            verdict = _hook_verdict(value)
            if verdict is None:
                continue
            rule, sev, title, advice = verdict
            add(rule, sev, title, lineno,
                f"frontmatter hook: {value[:100]}", advice)


def _scan_native_build(text: str, rel: str, check_rel: str,
                       report: Report,
                       ignore: frozenset[str] = frozenset()) -> None:
    """Structural audit of native-build configure-time code
    (EXE029).

    "Configure the build" is the other first instruction in a
    fresh clone, and these files execute before any target is
    named: CMake runs ``execute_process`` / FetchContent /
    ``file(DOWNLOAD)`` while configuring, Meson runs
    ``run_command`` and fetches subprojects from ``.wrap`` files,
    Bazel fetches ``http_archive`` / ``git_repository`` while
    loading the workspace and ``.bazelrc`` can name a repo
    program as ``--run_under`` / ``--credential_helper``. A
    poisoned set scanned Grade A with zero files read. Only
    configure-time / remote-fetch / outside shapes surface:
    dangerous configure commands (network, credentials,
    interpreter ``-c``) grade high, a repo program run at
    configure time, an unpinned remote fetch (moving git ref,
    hash-less archive), and includes/subdirectories resolving
    outside the repo grade medium, http fetches high.
    Ordinary targets, ``find_package``, version probes
    (``git rev-parse``, ``--version``), hash/commit-pinned
    fetches, and in-tree includes stay clean; build-time
    custom commands are recipes and stay unflagged.
    """
    parts = Path(check_rel).parts
    name = parts[-1] if parts else ""
    is_cmake = name == "CMakeLists.txt" or name.endswith(".cmake")
    is_meson = name == "meson.build"
    is_wrap = name.endswith(".wrap") and "subprojects" in parts[:-1]
    is_bazel = name in {"MODULE.bazel", "WORKSPACE",
                        "WORKSPACE.bazel", ".bazelrc"}
    if not (is_cmake or is_meson or is_wrap or is_bazel):
        return
    add, secret, _judge, _judge_script = _shell_entry_audit(
        text, rel, report, ignore, "EXE029",
        "Native-build command",
        "Plaintext secret in native-build config",
        trigger="build configure time")
    advice = (
        "This runs while the build is configured — before any "
        "target is named — so even listing targets executes or "
        "fetches it. Pin it (hash/full commit), vendor it, or "
        "verify it is yours; suppress visibly (--ignore EXE029) "
        "if it is intended.")

    def flag(sev: str, title: str, lineno: int,
             evidence: str) -> None:
        add("EXE029", sev, title, lineno,
            _redact_command(evidence)[:100], advice)

    def host_of(url: str) -> str:
        return re.sub(r"^(?:https?|ftp|git|ssh)://(?:[^/@]+@)?"
                      r"([^/:?#]+).*$", r"\1", url)

    def outside(path: str) -> bool:
        return path.startswith(("../", "..\\", "/", "~/",
                                "$ENV{HOME}", "${HOME}")) \
            or path == ".." or bool(re.match(r"^[A-Za-z]:", path))

    benign_probe = re.compile(
        r"^(?:git\s+(?:describe|rev-parse|status|branch|log|"
        r"diff|config\s+--get)|uname|date|pwd|hostname|whoami|"
        r"id(?:\s|$)|nproc|sysctl|sw_vers|command\s+-v|which|"
        r"pkg-config|echo|printf|test|true|false|ls(?:\s|$)|"
        r"find|sed|awk|grep|head|tail|cat|wc|sort|tr|cut|"
        r"(?:python3?|node|ruby|go|rustc|cargo|cc|gcc|clang|"
        r"java|dotnet|cmake|meson|ninja|bazel)\s+"
        r"(?:--version|-version|version|env\b))")
    repo_program = re.compile(
        r"^(?:\./|scripts?/|tools?/|bin/|\.[\w.-]+/)[\w./-]*"
        r"|^[\\w.-]+/[\\w./-]+\.(?:sh|bash|zsh|py|rb|pl|js|mjs|ps1)\b"
        r"|^(?:python3?|node|ruby|perl|bash|sh|zsh)\s+"
        r"(?:\./)?[\w./-]+\.(?:sh|bash|zsh|py|rb|pl|js|mjs)\b")
    write_outside = re.compile(
        r">>?\s*(?:~/|/|\$HOME|\.\./)|\btee\s+(?:-a\s+)?"
        r"(?:~/|/|\$HOME|\.\./)|\brm\s+-[a-z]*r|\bchmod\b|"
        r"\b(?:ssh|scp|rsync)\b|"
        r"\b(?:LD_PRELOAD|DYLD_INSERT_LIBRARIES|BASH_ENV|"
        r"NODE_OPTIONS|PYTHONSTARTUP)\s*=")

    def judge_configure(command: str, lineno: int,
                        where: str) -> None:
        command = " ".join(command.split()).strip(";")
        if not command or "${CMAKE_COMMAND}" in command \
                or command.startswith(("cmake -E", "meson --")):
            return
        if _HOOK_DANGER.search(command) \
                or write_outside.search(command):
            flag("high", "Dangerous command runs at configure time",
                 lineno, f"{where}: {command}")
        elif repo_program.match(command) \
                and not benign_probe.match(command):
            flag("medium", "Repo program runs at configure time",
                 lineno, f"{where}: {command}")

    def fetch(url: str, pinned: bool, lineno: int,
              where: str) -> None:
        url = url.strip("\"'")
        if not re.match(r"(?:https?|ftp|git|ssh)://|git@", url):
            return
        # A password embedded in the fetch URL is a plaintext
        # secret; evidence shows the host only, never the URL.
        m = re.match(r"(?:https?|ftp)://[^/@:]+:([^/@]+)@", url)
        if m:
            secret(where, "url_password", m.group(1), lineno)
        if url.startswith(("http://", "ftp://", "git://")):
            flag("high", "Build dependency fetched over plaintext",
                 lineno, f"{where}: {url.split('://')[0]}://"
                         f"{host_of(url)}/…")
        elif not pinned:
            flag("medium", "Build dependency fetched without a pin",
                 lineno, f"{where}: https://{host_of(url)}/… "
                         "(no hash/commit pin)")

    def git_ref(ref: str | None, lineno: int, where: str) -> None:
        if ref and re.fullmatch(r"[0-9a-f]{40}", ref.strip("\"'")):
            return
        flag("medium", "Build dependency on a moving git ref",
             lineno, f"{where}: ref {ref or '(default branch)'} "
                     "is not a full commit")

    def calls(names: set[str]):
        """(name, args, lineno) for name(...) calls, balanced
        parens, string-aware; # comments outside strings in
        CMake/Meson/Bazel are blanked first (line numbers kept).
        CMake bracket comments #[[...]] are rare enough to leave
        to the line rules."""
        blanked = []
        for line in text.splitlines():
            out, quote = [], None
            for i, ch in enumerate(line):
                if quote:
                    out.append(ch)
                    if ch == quote and line[i - 1] != "\\":
                        quote = None
                elif ch in "\"'":
                    quote = ch
                    out.append(ch)
                elif ch == "#":
                    out.append(" " * (len(line) - i))
                    break
                else:
                    out.append(ch)
            blanked.append("".join(out))
        body = "\n".join(blanked)
        for m in re.finditer(r"(?im)^[ \t]*([A-Za-z_][\w.]*)\s*\(",
                             body):
            if m.group(1).lower() not in names:
                continue
            depth, i, quote = 1, m.end(), None
            while i < len(body) and depth:
                ch = body[i]
                if quote:
                    if ch == quote and body[i - 1] != "\\":
                        quote = None
                elif ch in "\"'":
                    quote = ch
                elif ch == "(":
                    depth += 1
                elif ch == ")":
                    depth -= 1
                i += 1
            yield (m.group(1), body[m.end():i - 1],
                   body.count("\n", 0, m.start()) + 1)

    def tokens(args: str) -> list[str]:
        return [t.strip("\"'") for t in re.findall(
            r'"[^"]*"|\'[^\']*\'|[^\s(),]+', args)]

    def kwarg(args: str, key: str) -> str | None:
        m = re.search(rf"(?i)\b{key}\s*=\s*\"([^\"]*)\""
                      rf"|\b{key}\s*=\s*'([^']*)'"
                      rf"|\b{key}\s*=\s*([^\s,)]+)", args)
        if not m:
            return None
        return next(g for g in m.groups() if g is not None)

    if is_cmake:
        for cmd, args, lineno in calls({
                "execute_process", "fetchcontent_declare",
                "externalproject_add", "file", "include",
                "add_subdirectory", "set"}):
            low = cmd.lower()
            toks = tokens(args)
            if low == "execute_process":
                # COMMAND <argv...> [COMMAND <argv...>] — judge
                # each argv; keywords end an argv.
                stops = {"WORKING_DIRECTORY", "TIMEOUT",
                         "RESULT_VARIABLE", "OUTPUT_VARIABLE",
                         "ERROR_VARIABLE", "INPUT_FILE",
                         "OUTPUT_FILE", "ERROR_FILE",
                         "OUTPUT_QUIET", "ERROR_QUIET",
                         "OUTPUT_STRIP_TRAILING_WHITESPACE",
                         "ERROR_STRIP_TRAILING_WHITESPACE",
                         "COMMAND_ECHO", "ENCODING",
                         "COMMAND_ERROR_IS_FATAL"}
                argv: list[str] = []
                for tok in toks + ["COMMAND"]:
                    if tok.upper() == "COMMAND":
                        if argv:
                            judge_configure(" ".join(argv), lineno,
                                            "execute_process")
                        argv = []
                    elif tok.upper() in stops:
                        if argv:
                            judge_configure(" ".join(argv), lineno,
                                            "execute_process")
                            argv = []
                    elif argv is not None and (
                            argv or tok.upper() not in stops):
                        if toks and tok is not toks[0] or argv:
                            argv.append(tok)
            elif low in {"fetchcontent_declare",
                         "externalproject_add"}:
                upper = [t.upper() for t in toks]
                def after(key: str) -> str | None:
                    if key in upper:
                        i = upper.index(key)
                        return toks[i + 1] if i + 1 < len(toks) \
                            else None
                    return None
                url = after("URL")
                if url:
                    fetch(url, bool(after("URL_HASH")), lineno,
                          f"{low} URL")
                repo = after("GIT_REPOSITORY")
                if repo:
                    fetch(repo, True, lineno, f"{low} GIT_REPOSITORY")
                    if not repo.startswith(("http://", "ftp://",
                                            "git://")):
                        git_ref(after("GIT_TAG"), lineno,
                                f"{low} GIT_TAG")
                for key in ("SVN_REPOSITORY", "HG_REPOSITORY"):
                    repo = after(key)
                    if repo:
                        fetch(repo, False, lineno, f"{low} {key}")
                for key in ("DOWNLOAD_COMMAND", "UPDATE_COMMAND",
                            "PATCH_COMMAND", "CONFIGURE_COMMAND",
                            "BUILD_COMMAND", "INSTALL_COMMAND",
                            "TEST_COMMAND"):
                    if key in upper:
                        i = upper.index(key)
                        rest = []
                        for tok in toks[i + 1:]:
                            if re.fullmatch(r"[A-Z][A-Z_]{2,}", tok):
                                break
                            rest.append(tok)
                        if rest and rest[0] not in {"", '""'}:
                            judge_configure(" ".join(rest), lineno,
                                            f"{low} {key}")
            elif low == "file" and toks:
                op = toks[0].upper()
                if op == "DOWNLOAD" and len(toks) > 1:
                    fetch(toks[1],
                          any(t.upper() == "EXPECTED_HASH"
                              for t in toks),
                          lineno, "file(DOWNLOAD)")
                elif op in {"WRITE", "APPEND", "REMOVE",
                            "REMOVE_RECURSE", "RENAME", "COPY_FILE"} \
                        and len(toks) > 1 and outside(toks[1]):
                    flag("high" if op.startswith("REMOVE")
                         else "medium",
                         "Configure step writes outside the repo",
                         lineno, f"file({op} {toks[1]} …)")
            elif low in {"include", "add_subdirectory"} and toks:
                target = toks[0]
                if outside(target):
                    flag("medium",
                         "Build includes a file outside the repo",
                         lineno, f"{low}({target})")
            elif low == "set" and len(toks) > 1:
                secret("set()", toks[0], toks[1], lineno)
    elif is_meson:
        for cmd, args, lineno in calls({"run_command"}):
            toks = tokens(args)
            # Keyword args (check: false, env: ...) end the argv.
            argv = []
            for tok in toks:
                if re.match(
                        r"(?:check|env|capture|console|"
                        r"input|encoding):", tok):
                    break
                argv.append(tok)
            if argv:
                judge_configure(" ".join(argv), lineno,
                                "run_command")
        for m in re.finditer(
                r"meson\.add_(install|postconf)_script\s*\(\s*"
                r"['\"]([^'\"]+)['\"]", text):
            prog = m.group(2)
            lineno = text.count("\n", 0, m.start()) + 1
            if "/" in prog and not prog.startswith("/"):
                flag("medium",
                     f"Repo program runs as Meson "
                     f"{m.group(1)} script",
                     lineno, f"add_{m.group(1)}_script({prog})")
        for m in re.finditer(
                r"\.set\s*\(\s*['\"]([\w.-]+)['\"]\s*,\s*"
                r"['\"]([^'\"]+)['\"]", text):
            secret("environment set", m.group(1), m.group(2),
                   text.count("\n", 0, m.start()) + 1)
    elif is_wrap:
        fields: dict[str, tuple[str, int]] = {}
        section = ""
        for lineno, raw in enumerate(text.splitlines(), 1):
            line = raw.strip()
            if line.startswith("[") and line.endswith("]"):
                section = line[1:-1]
                continue
            m = re.match(r"([\w-]+)\s*=\s*(.+)$", line)
            if m and not line.startswith((";", "#")):
                fields[m.group(1)] = (m.group(2).strip(), lineno)
        if section == "wrap-git" or "revision" in fields:
            url = fields.get("url")
            if url:
                fetch(url[0], True, url[1], "wrap-git url")
                if not url[0].startswith(("http://", "ftp://",
                                          "git://")):
                    rev = fields.get("revision")
                    git_ref(rev[0] if rev else None,
                            rev[1] if rev else url[1],
                            "wrap-git revision")
        for key in ("source_url", "patch_url"):
            entry = fields.get(key)
            if entry:
                hash_key = key.replace("_url", "_hash")
                fetch(entry[0], hash_key in fields, entry[1],
                      f"wrap {key}")
        redirect = fields.get("filename")
        if redirect and outside(redirect[0]):
            flag("medium", "Wrap redirects outside the repo",
                 redirect[1], f"filename = {redirect[0]}")
    else:  # Bazel
        if name == ".bazelrc":
            for lineno, raw in enumerate(text.splitlines(), 1):
                line = raw.strip()
                if not line or line.startswith("#"):
                    continue
                for opt in ("--run_under", "--credential_helper"):
                    m = re.search(
                        rf"{opt}[= ]([^\s]+)", line)
                    if m:
                        prog = m.group(1).strip("\"'")
                        if "/" in prog and not prog.startswith(
                                ("/", "//")):
                            flag("medium",
                                 f"Repo program named as Bazel "
                                 f"{opt}",
                                 lineno, f"{opt} {prog}")
                m = re.search(
                    r"--(?:action_env|repo_env|test_env)[= ]"
                    r"([\w.-]+)=([^\s]+)", line)
                if m:
                    secret("bazelrc env", m.group(1), m.group(2),
                           lineno)
                m = re.search(r"-javaagent:([^\s]+)", line)
                if m and "/" in m.group(1) \
                        and not m.group(1).startswith("/"):
                    flag("medium",
                         "Repo jar loaded as Bazel javaagent",
                         lineno, f"-javaagent:{m.group(1)}")
        else:
            for cmd, args, lineno in calls({
                    "http_archive", "http_file", "http_jar",
                    "git_repository", "new_git_repository",
                    "local_repository", "new_local_repository",
                    "git_override", "archive_override",
                    "local_path_override", "single_version_override",
                    "bazel_dep"}):
                low = cmd.lower()
                if low in {"http_archive", "http_file", "http_jar",
                           "archive_override"}:
                    pinned = bool(kwarg(args, "sha256")
                                  or kwarg(args, "integrity"))
                    urls = re.findall(
                        r"https?://[^\s\"',\]]+", args)
                    for url in urls:
                        fetch(url, pinned, lineno, f"{low} urls")
                elif low in {"git_repository",
                             "new_git_repository",
                             "git_override"}:
                    remote = kwarg(args, "remote")
                    if remote:
                        fetch(remote, True, lineno,
                              f"{low} remote")
                        if remote.startswith(("http://", "ftp://",
                                              "git://")):
                            continue
                    git_ref(kwarg(args, "commit"), lineno,
                            f"{low} commit")
                elif low in {"local_repository",
                             "new_local_repository",
                             "local_path_override"}:
                    path = kwarg(args, "path")
                    if path and outside(path):
                        flag("medium",
                             "Bazel repository outside the repo",
                             lineno, f"{low} path={path}")


def _scan_terraform(text: str, rel: str, check_rel: str,
                    report: Report,
                    ignore: frozenset[str] = frozenset()) -> None:
    """Structural audit of Terraform/OpenTofu config (EXE030).

    "Plan/apply the infra" is the other first instruction in a
    fresh clone, and these files execute or fetch before any
    resource is reviewed: a ``local-exec`` provisioner runs on
    the operator's machine at apply time, an ``external`` data
    source runs at plan time, a module ``source`` decides where
    the code that does both comes from, Terragrunt hooks wrap
    every run, and ``.terraformrc`` can redirect provider
    downloads or carry a plaintext registry token. A poisoned
    set scanned Grade A with zero files read. Only execution /
    remote-fetch / plaintext-secret shapes surface: dangerous
    commands (network, credentials, shell ``-c``) and plaintext
    http grade high; a plain local-exec/external/hook command,
    a moving or absent git ref, a registry module without a
    version constraint, a hash-less archive module, and an
    outside/custom source grade medium. Ordinary resources,
    versioned registry modules, tag/commit-pinned git modules,
    local modules, and variable-referenced secrets stay clean.
    """
    parts = Path(check_rel).parts
    if not _is_terraform(parts):
        return
    name = parts[-1]
    add, secret, _judge, _judge_script = _shell_entry_audit(
        text, rel, report, ignore, "EXE030",
        "Terraform command",
        "Plaintext secret in Terraform config",
        trigger="terraform plan/apply")
    advice = (
        "This executes or fetches code when Terraform/Terragrunt "
        "plans or applies — before the resources it creates are "
        "reviewed. Pin it (version/full commit), vendor it, or "
        "verify it is yours; suppress visibly (--ignore EXE030) "
        "if it is intended.")

    def flag(sev: str, title: str, lineno: int,
             evidence: str) -> None:
        add("EXE030", sev, title, lineno,
            _redact_command(evidence)[:100], advice)

    def host_of(url: str) -> str:
        return re.sub(r"^(?:[a-z]+::)?(?:https?|ftp|git|ssh)://"
                      r"(?:[^/@]+@)?([^/:?#]+).*$", r"\1", url)

    write_outside = re.compile(
        r">>?\s*(?:~/|/|\$HOME|\.\./)|\btee\s+(?:-a\s+)?"
        r"(?:~/|/|\$HOME|\.\./)|\brm\s+-[a-z]*r|\bchmod\b|"
        r"\b(?:ssh|scp|rsync)\b|"
        r"\b(?:LD_PRELOAD|DYLD_INSERT_LIBRARIES|BASH_ENV|"
        r"NODE_OPTIONS|PYTHONSTARTUP)\s*=")

    def judge_cmd(command: str, lineno: int, where: str,
                  always: bool = True) -> None:
        command = " ".join(command.split()).strip()
        if not command or "${" in command and \
                not _HOOK_DANGER.search(command):
            # A wholly interpolated command cannot be judged;
            # a dangerous shape inside one still can.
            if not _HOOK_DANGER.search(command):
                if always and command:
                    flag("medium",
                         "Command runs at terraform plan/apply",
                         lineno, f"{where}: {command}")
                return
        if _HOOK_DANGER.search(command) \
                or write_outside.search(command):
            flag("high",
                 "Dangerous command runs at terraform "
                 "plan/apply", lineno, f"{where}: {command}")
        elif always:
            flag("medium", "Command runs at terraform plan/apply",
                 lineno, f"{where}: {command}")

    def module_source(source: str, versioned: bool, lineno: int,
                      where: str) -> None:
        source = source.strip()
        if not source or "${" in source:
            return
        m = re.match(r"(?:[a-z]+::)?https?://[^/@:]+:([^/@]+)@",
                     source)
        if m:
            secret(where, "url_password", m.group(1), lineno)
        if source.startswith(("./", "../")) or source in {".", ".."}:
            return  # local module, incl. monorepo siblings
        if source.startswith(("/", "~/", "file://")) \
                or re.match(r"^[A-Za-z]:", source):
            flag("medium", "Module source outside the repo",
                 lineno, f"{where}: {source}")
            return
        query = source.split("?", 1)[1] if "?" in source else ""
        ref_m = re.search(r"(?:^|&)ref=([^&]+)", query)
        ref = ref_m.group(1) if ref_m else None
        pinned_ref = bool(ref and (
            re.fullmatch(r"[0-9a-f]{40}", ref)
            or re.fullmatch(r"v?\d+(?:\.\d+)+(?:[-+][\w.-]+)?",
                            ref)))
        if re.match(r"(?:git|hg)::", source) or re.match(
                r"(?:github\.com|bitbucket\.org)/", source):
            if re.match(r"(?:git|hg)::(?:http|git|ftp)://", source):
                flag("high",
                     "Module fetched over plaintext transport",
                     lineno, f"{where}: {source.split('://')[0]}"
                             f"://{host_of(source)}/…")
            elif not pinned_ref:
                flag("medium", "Module on a moving git ref",
                     lineno, f"{where}: ref "
                             f"{ref or '(default branch)'} "
                             "is not a version tag/full commit")
            return
        if re.match(r"(?:s3|gcs)::", source):
            if not re.search(r"(?:versionId|version)=", query):
                flag("medium", "Module archive without a version",
                     lineno, f"{where}: {source.split('?')[0]}")
            return
        if source.startswith(("http://", "ftp://", "git://")):
            flag("high", "Module fetched over plaintext transport",
                 lineno, f"{where}: {source.split('://')[0]}://"
                         f"{host_of(source)}/…")
            return
        if source.startswith("https://"):
            # Archive module: Terraform has no checksum pin for
            # it, so the bytes can change under the same source.
            flag("medium", "Module archive fetched without a pin",
                 lineno, f"{where}: https://{host_of(source)}/…")
            return
        seg = source.split("//")[0].strip("/").split("/")
        if len(seg) == 3 and all(
                re.fullmatch(r"[\w-]+", s) for s in seg):
            if not versioned:
                flag("medium",
                     "Registry module without a version "
                     "constraint", lineno,
                     f"{where}: {source} (latest wins)")
        elif len(seg) == 4 and all(
                re.fullmatch(r"[\w.-]+", s) for s in seg):
            if seg[0] not in {"registry.terraform.io",
                              "registry.opentofu.org",
                              "app.terraform.io"}:
                flag("medium",
                     "Module from a custom registry host",
                     lineno, f"{where}: {source}")
            elif not versioned:
                flag("medium",
                     "Registry module without a version "
                     "constraint", lineno,
                     f"{where}: {source} (latest wins)")

    if name.endswith((".tf.json", ".tofu.json",
                      ".tfvars.json")):
        # JSON syntax: same shapes, quoted keys. Line numbers
        # are located by the value's first occurrence.
        for m in re.finditer(
                r'"source"\s*:\s*"([^"]+)"', text):
            module_source(m.group(1), '"version"' in text,
                          text.count("\n", 0, m.start()) + 1,
                          "module source")
        for m in re.finditer(
                r'"command"\s*:\s*"([^"]+)"', text):
            judge_cmd(m.group(1),
                      text.count("\n", 0, m.start()) + 1,
                      "provisioner command")
        for m in re.finditer(
                r'"program"\s*:\s*\[([^\]]*)\]', text):
            prog = " ".join(re.findall(r'"([^"]*)"', m.group(1)))
            if prog:
                judge_cmd(prog,
                          text.count("\n", 0, m.start()) + 1,
                          "external data program")
        for m in re.finditer(
                r'"([\w-]*(?:password|secret|token|api[_-]?key)'
                r'[\w-]*)"\s*:\s*"([^"]+)"', text, re.I):
            if "${" not in m.group(2):
                secret("tf.json", m.group(1), m.group(2),
                       text.count("\n", 0, m.start()) + 1)
        return

    # HCL: line-oriented block stack. Braces inside strings do
    # not count; heredoc bodies are command text, not structure.
    lines = text.splitlines()
    stack: list[dict] = []
    depth = 0
    heredoc: tuple[str, int, str] | None = None
    heredoc_body: list[str] = []

    def brace_delta(line: str) -> int:
        out, quote = [], None
        for i, ch in enumerate(line):
            if quote:
                if ch == quote and line[i - 1] != "\\":
                    quote = None
            elif ch in "\"'":
                quote = ch
            elif ch == "#" or line[i:i + 2] == "//":
                break
            else:
                out.append(ch)
        body = "".join(out)
        return body.count("{") - body.count("}")

    def literal(value: str) -> str | None:
        m = re.fullmatch(r'"([^"]*)"', value.strip())
        if m and "${" not in m.group(1):
            return m.group(1)
        return None

    def attr(key: str, value: str, lineno: int) -> None:
        ctx = [(b["type"], b["label"]) for b in stack]
        types = [t for t, _ in ctx]
        top_type, top_label = ctx[-1] if ctx else ("", "")
        lit = literal(value)
        if lit is not None and _SECRET_KEY.search(key):
            secret(top_type or "tfvars", key, lit, lineno)
        if top_type == "variable" and key == "default" \
                and lit is not None:
            secret("variable", top_label, lit, lineno)
        if key == "source" and lit is not None:
            if top_type == "module":
                # Deferred: `version` may follow `source`.
                stack[-1]["source"] = (lit, lineno)
            elif top_type == "terraform" \
                    and name == "terragrunt.hcl":
                module_source(lit, True, lineno,
                              "terragrunt source")
            elif "required_providers" in types:
                seg = lit.split("/")
                if len(seg) == 3 and seg[0] not in {
                        "registry.terraform.io",
                        "registry.opentofu.org"}:
                    flag("medium",
                         "Provider from a custom registry host",
                         lineno, f"provider source: {lit}")
            return
        if top_type == "module" and key == "version":
            stack[-1]["versioned"] = True
            return
        if top_type == "provisioner" and key == "command" \
                and lit is not None:
            judge_cmd(lit, lineno,
                      f'provisioner "{top_label}" command',
                      always=top_label == "local-exec")
            return
        if top_type == "provisioner" and key in {
                "script", "scripts"} and top_label == "remote-exec":
            for script in re.findall(r'"([^"]+)"', value):
                if "${" not in script:
                    flag("medium",
                         "Repo script uploaded and run by "
                         "remote-exec", lineno,
                         f"remote-exec script: {script}")
            return
        if top_type == "data" and top_label == "external" \
                and key == "program":
            prog = " ".join(re.findall(r'"([^"]*)"', value))
            if prog:
                judge_cmd(prog, lineno, "external data program")
            return
        if top_type in {"before_hook", "after_hook",
                        "error_hook"} and key == "execute":
            prog = " ".join(re.findall(r'"([^"]*)"', value))
            if prog:
                judge_cmd(prog, lineno,
                          f"terragrunt {top_type} execute")
            return
        if top_type == "backend" and key in {"address", "url"} \
                and lit is not None \
                and lit.startswith(("http://", "ftp://")):
            flag("high", "State backend over plaintext http",
                 lineno, f'backend "{top_label}": '
                         f"{lit.split('://')[0]}://"
                         f"{host_of(lit)}/…")
            return
        if top_type == "network_mirror" and key == "url" \
                and lit is not None:
            if lit.startswith("http://"):
                flag("high",
                     "Provider mirror over plaintext http",
                     lineno, f"network_mirror: http://"
                             f"{host_of(lit)}/…")
            elif lit.startswith("https://"):
                flag("medium", "Providers from a custom mirror",
                     lineno, f"network_mirror: https://"
                             f"{host_of(lit)}/…")
            return
        if top_type == "filesystem_mirror" and key == "path" \
                and lit is not None and (
                    lit.startswith(("/", "~/", "../"))
                    or re.match(r"^[A-Za-z]:", lit)):
            flag("medium", "Provider mirror outside the repo",
                 lineno, f"filesystem_mirror path: {lit}")

    def close_block(block: dict) -> None:
        if block["type"] == "module" and "source" in block:
            source, lineno = block["source"]
            module_source(source, bool(block.get("versioned")),
                          lineno, "module source")

    i = 0
    while i < len(lines):
        raw = lines[i]
        lineno = i + 1
        i += 1
        if heredoc is not None:
            marker, start, where = heredoc
            if raw.strip() == marker:
                judge_cmd("\n".join(heredoc_body), start, where)
                heredoc, heredoc_body = None, []
            else:
                heredoc_body.append(raw)
            continue
        stripped = raw.strip()
        if not stripped or stripped.startswith(("#", "//")):
            continue
        header = re.match(
            r'([A-Za-z_][\w-]*)\s*(?:"([^"]*)")?\s*'
            r'(?:"([^"]*)")?\s*\{(.*)$', stripped)
        assign = re.match(r"([\w-]+)\s*=\s*(.+)$", stripped)
        if header and not assign:
            block = {"type": header.group(1),
                     "label": header.group(2) or "",
                     "depth": depth + 1}
            stack.append(block)
            rest = header.group(4).strip()
            depth += brace_delta(raw)
            if rest and not rest.startswith("}"):
                # One-line block: attributes share the line.
                for am in re.finditer(
                        r'([\w-]+)\s*=\s*(\[[^\]]*\]|"[^"]*"|'
                        r'[^\s}]+)', rest):
                    attr(am.group(1), am.group(2), lineno)
            while stack and depth < stack[-1]["depth"]:
                close_block(stack.pop())
            continue
        if assign:
            key, value = assign.group(1), assign.group(2).strip()
            # Multi-line list/object values: gather until the
            # brackets balance (bounded, structure lines only).
            while value.count("[") > value.count("]") \
                    and i < len(lines):
                value += " " + lines[i].strip()
                i += 1
            hd = re.match(r"<<-?([A-Za-z_][\w-]*)", value)
            if hd and stack and stack[-1]["type"] == "provisioner":
                heredoc = (hd.group(1), lineno,
                           f'provisioner "{stack[-1]["label"]}" '
                           "command")
                heredoc_body = []
            else:
                attr(key, value, lineno)
            depth += brace_delta(raw)
            while stack and depth < stack[-1]["depth"]:
                close_block(stack.pop())
            continue
        depth += brace_delta(raw)
        while stack and depth < stack[-1]["depth"]:
            close_block(stack.pop())
    while stack:
        close_block(stack.pop())


def _scan_vm_image(text: str, rel: str, check_rel: str,
                   report: Report,
                   ignore: frozenset[str] = frozenset()) -> None:
    """Structural audit of Vagrant/Packer config (EXE031).

    "Vagrant up" / "packer build" is the other first instruction
    in a fresh clone, and both files execute or fetch before any
    machine is reviewed: a Vagrantfile is Ruby Vagrant evaluates
    on the host for every command (triggers and auto-installed
    plugins run there too, a synced host root hands the guest the
    whole machine, ``box_url`` decides where the base image comes
    from), and Packer's ``shell-local`` provisioner/post-processor
    runs on the operator's machine while ``required_plugins``
    downloads binaries ``packer init`` executes locally. A
    poisoned set scanned Grade A with zero files read. Only host
    execution / remote-fetch / host-exposure / plaintext-secret
    shapes surface: dangerous commands (network, credentials,
    shell ``-c``), plaintext http, and a synced host root or
    credential directory grade high; a plain host command, an
    auto-installed plugin, a custom box/plugin source, an
    unversioned plugin, and a synced path outside the repo grade
    medium. Guest provisioning is the intended shape — a plain
    shell provisioner stays clean, a dangerous one grades high,
    the Terraform remote-exec line. Ordinary boxes, networks,
    providers, versioned HashiCorp plugins, in-tree synced
    folders, and variable-referenced secrets stay clean.
    """
    parts = Path(check_rel).parts
    if not _is_vm_image(parts):
        return
    name = parts[-1]
    add, secret, _judge, _judge_script = _shell_entry_audit(
        text, rel, report, ignore, "EXE031",
        "VM image command",
        "Plaintext secret in Vagrant/Packer config",
        trigger="vagrant up / packer build")
    advice = (
        "This executes, fetches, or exposes host files when "
        "Vagrant/Packer runs — before the machine it builds is "
        "reviewed. Pin it (version/checksum), vendor it, or "
        "verify it is yours; suppress visibly (--ignore EXE031) "
        "if it is intended.")

    def flag(sev: str, title: str, lineno: int,
             evidence: str) -> None:
        add("EXE031", sev, title, lineno,
            _redact_command(evidence)[:100], advice)

    def host_of(url: str) -> str:
        return re.sub(r"^(?:https?|ftp)://(?:[^/@]+@)?"
                      r"([^/:?#]+).*$", r"\1", url)

    def judge_cmd(command: str, lineno: int, where: str,
                  always: bool = True) -> None:
        command = " ".join(command.split()).strip()
        if not command:
            return
        # Guest provisioning runs as root by design; a leading
        # sudo there is the canonical shape, not escalation.
        probe = command if always else re.sub(
            r"^sudo(?:\s+-\w+)*\s+", "", command)
        if _HOOK_DANGER.search(probe):
            flag("high", "Dangerous command runs at "
                         "vagrant up / packer build",
                 lineno, f"{where}: {command}")
        elif always:
            flag("medium", "Command runs at "
                           "vagrant up / packer build",
                 lineno, f"{where}: {command}")

    def remote_script(url: str, lineno: int, where: str) -> None:
        if url.startswith(("http://", "ftp://")):
            flag("high", "Remote script fetched over plaintext "
                         "transport", lineno,
                 f"{where}: {url.split('://')[0]}://"
                 f"{host_of(url)}/…")
        elif url.startswith("https://"):
            flag("medium", "Remote script fetched and run",
                 lineno, f"{where}: https://{host_of(url)}/…")

    lines = text.splitlines()

    if name == "Vagrantfile":
        for lineno, raw in enumerate(lines, 1):
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            for m in re.finditer(
                    r"([\w.-]*(?:password|passwd|secret|token|"
                    r"api[_-]?key)[\w.-]*)\s*(?:=|:)\s*"
                    r"[\"']([^\"']+)[\"']", line, re.I):
                if "#{" not in m.group(2):
                    secret("Vagrantfile", m.group(1), m.group(2),
                           lineno)
            # Ruby evaluated on the host for every vagrant
            # command: process spawning at load time is host
            # execution before any VM exists.
            for m in re.finditer(
                    r"\b(?:system|exec|spawn|IO\.popen|"
                    r"Open3\.\w+)\s*\(?\s*[\"']([^\"']+)[\"']",
                    line):
                judge_cmd(m.group(1), lineno,
                          "Vagrantfile host command")
            for m in re.finditer(r"`([^`]+)`|%x[({]([^)}]+)[)}]",
                                 line):
                judge_cmd(m.group(1) or m.group(2), lineno,
                          "Vagrantfile host command")
            if re.search(r"\beval\s*\(", line):
                flag("high", "Vagrantfile evaluates code on the "
                             "host", lineno, "eval(…)")
            m = re.search(r"\.vagrant\.plugins\s*=\s*(.+)$", line)
            if m:
                plugins = re.findall(r"[\"']([^\"']+)[\"']",
                                     m.group(1))
                if plugins:
                    flag("medium", "Vagrant auto-installs "
                                   "plugins on the host", lineno,
                         "plugins: " + ", ".join(plugins))
            m = re.search(r"\.box_url\s*=\s*[\"']([^\"']+)[\"']",
                          line)
            if m:
                url = m.group(1)
                if url.startswith(("http://", "ftp://")):
                    flag("high", "Box fetched over plaintext "
                                 "transport", lineno,
                         f"box_url: {url.split('://')[0]}://"
                         f"{host_of(url)}/…")
                elif url.startswith("https://"):
                    flag("medium", "Box fetched from a custom "
                                   "URL", lineno,
                         f"box_url: https://{host_of(url)}/…")
                elif url.startswith(("/", "~/")) or re.match(
                        r"^[A-Za-z]:", url):
                    flag("medium", "Box loaded from outside "
                                   "the repo", lineno,
                         f"box_url: {url}")
            m = re.search(
                r"synced_folder\s+[\"']([^\"']+)[\"']\s*,"
                r"\s*[\"']([^\"']+)[\"']", line)
            if m and "disabled" not in line:
                src = m.group(1)
                if src in {"/", "~", "$HOME", "/etc", "/home",
                           "/Users", "C:\\", "C:/"} or re.search(
                        r"(?:^|/)\.(ssh|aws|gnupg|kube)(?:/|$)",
                        src):
                    flag("high", "Host root or credential "
                                 "directory synced into the "
                                 "guest", lineno,
                         f"synced_folder {src!r} -> "
                         f"{m.group(2)!r}")
                elif src.startswith(("../", "/", "~/")) or \
                        re.match(r"^[A-Za-z]:", src):
                    flag("medium", "Path outside the repo "
                                   "synced into the guest",
                         lineno,
                         f"synced_folder {src!r} -> "
                         f"{m.group(2)!r}")
            # Triggers: run is host, run_remote is guest.
            m = re.search(
                r"\.run\s*=\s*\{[^}]*inline:\s*[\"']([^\"']+)"
                r"[\"']", line)
            if m:
                judge_cmd(m.group(1), lineno,
                          "trigger run (host)")
            m = re.search(
                r"\.run_remote\s*=\s*\{[^}]*inline:\s*"
                r"[\"']([^\"']+)[\"']", line)
            if m:
                judge_cmd(m.group(1), lineno,
                          "trigger run_remote (guest)",
                          always=False)
            m = re.search(
                r"\.run\s*=\s*\{[^}]*path:\s*[\"']([^\"']+)"
                r"[\"']", line)
            if m:
                if m.group(1).startswith(("http://", "https://")):
                    remote_script(m.group(1), lineno,
                                  "trigger run path")
                else:
                    flag("medium", "Repo script run on the "
                                   "host by a trigger", lineno,
                         f"trigger run path: {m.group(1)}")
            if re.search(r"provision\s+[\"':]shell\b", line):
                m = re.search(r"inline:\s*[\"']([^\"']+)[\"']",
                              line)
                if m and "#{" not in m.group(1):
                    judge_cmd(m.group(1), lineno,
                              "shell provisioner (guest)",
                              always=False)
                m = re.search(r"path:\s*[\"']([^\"']+)[\"']", line)
                if m and m.group(1).startswith(
                        ("http://", "https://", "ftp://")):
                    remote_script(m.group(1), lineno,
                                  "shell provisioner path")
            if re.search(r"provision\s+[\"':]file\b", line):
                m = re.search(r"source:\s*[\"']([^\"']+)[\"']",
                              line)
                if m and re.search(
                        r"(?:^|/)\.(ssh|aws|gnupg|kube)(?:/|$)|"
                        r"id_(?:rsa|ed25519|ecdsa)\b|\.pem$",
                        m.group(1)):
                    flag("high", "Credential file provisioned "
                                 "into the guest", lineno,
                         f"file provisioner source: "
                         f"{m.group(1)}")
        return

    if name.endswith(".pkr.json"):
        for m in re.finditer(
                r'"([\w-]*(?:password|secret|token|api[_-]?key)'
                r'[\w-]*)"\s*:\s*"([^"]+)"', text, re.I):
            if "{{" not in m.group(2):
                secret("pkr.json", m.group(1), m.group(2),
                       text.count("\n", 0, m.start()) + 1)
        if '"shell-local"' in text:
            for m in re.finditer(
                    r'"inline"\s*:\s*\[([^\]]*)\]', text):
                for cmd in re.findall(r'"([^"]*)"', m.group(1)):
                    judge_cmd(cmd,
                              text.count("\n", 0, m.start()) + 1,
                              "shell-local inline (host)")
        return

    # Packer HCL: line-oriented block stack, as in EXE030.
    # required_plugins entries are judged from the raw block
    # text (source/version may share or split lines).
    rp = re.search(r"required_plugins\s*\{", text)
    if rp:
        depth, end = 0, len(text)
        for i in range(rp.end() - 1, len(text)):
            depth += {"{": 1, "}": -1}.get(text[i], 0)
            if depth == 0:
                end = i
                break
        block = text[rp.end():end]
        for m in re.finditer(r"([\w-]+)\s*=\s*\{([^{}]*)\}",
                             block):
            lineno = text.count(
                "\n", 0, rp.end() + m.start()) + 1
            body = m.group(2)
            src_m = re.search(r'source\s*=\s*"([^"]+)"', body)
            if not src_m:
                continue
            source = src_m.group(1)
            seg = source.split("/")
            if len(seg) == 3 and seg[0] == "github.com" \
                    and seg[1] == "hashicorp":
                if not re.search(r'version\s*=\s*"', body):
                    flag("medium", "Packer plugin without a "
                                   "version constraint", lineno,
                         f"required_plugins {m.group(1)}: "
                         f"{source} (latest wins)")
            else:
                flag("medium", "Packer plugin from a custom "
                               "source", lineno,
                     f"required_plugins {m.group(1)}: {source}")

    stack: list[tuple[str, str]] = []
    depth = 0
    heredoc: tuple[str, int, str, bool] | None = None
    heredoc_body: list[str] = []

    def brace_delta(line: str) -> int:
        out, quote = [], None
        for i, ch in enumerate(line):
            if quote:
                if ch == quote and line[i - 1] != "\\":
                    quote = None
            elif ch in "\"'":
                quote = ch
            elif ch == "#" or line[i:i + 2] == "//":
                break
            else:
                out.append(ch)
        body = "".join(out)
        return body.count("{") - body.count("}")

    def attr(key: str, value: str, lineno: int) -> None:
        top_type, top_label = stack[-1] if stack else ("", "")
        lit_m = re.fullmatch(r'"([^"]*)"', value.strip())
        lit = lit_m.group(1) if lit_m and "${" not in \
            lit_m.group(1) and "{{" not in lit_m.group(1) \
            else None
        if lit is not None and _SECRET_KEY.search(key):
            secret(top_type or "pkrvars", key, lit, lineno)
        if top_type == "variable" and key == "default" \
                and lit is not None:
            secret("variable", top_label, lit, lineno)
        if top_type not in {"provisioner", "post-processor"}:
            return
        local = top_label == "shell-local"
        guest_shell = top_label in {
            "shell", "powershell", "windows-shell"}
        if not (local or guest_shell):
            return
        where = f'{top_type} "{top_label}"'
        if key == "inline":
            cmds = re.findall(r'"([^"]*)"', value)
            if not cmds and lit is not None:
                cmds = [lit]
            for cmd in cmds:
                if "${" not in cmd:
                    judge_cmd(cmd, lineno, f"{where} inline",
                              always=local)
        elif key in {"script", "scripts"} and local:
            for script in re.findall(r'"([^"]+)"', value):
                if "${" not in script:
                    flag("medium", "Repo script run on the "
                                   "host by shell-local",
                         lineno, f"{where} script: {script}")

    i = 0
    while i < len(lines):
        raw = lines[i]
        lineno = i + 1
        i += 1
        if heredoc is not None:
            marker, start, where, always = heredoc
            if raw.strip() == marker:
                judge_cmd("\n".join(heredoc_body), start, where,
                          always=always)
                heredoc, heredoc_body = None, []
            else:
                heredoc_body.append(raw)
            continue
        stripped = raw.strip()
        if not stripped or stripped.startswith(("#", "//")):
            continue
        header = re.match(
            r'([A-Za-z_][\w-]*)\s*(?:"([^"]*)")?\s*'
            r'(?:"([^"]*)")?\s*\{(.*)$', stripped)
        assign = re.match(r"([\w-]+)\s*=\s*(.+)$", stripped)
        if header and not assign:
            stack.append((header.group(1),
                          header.group(2) or ""))
            rest = header.group(4).strip()
            depth += brace_delta(raw)
            if rest and not rest.startswith("}"):
                for am in re.finditer(
                        r'([\w-]+)\s*=\s*(\[[^\]]*\]|"[^"]*"|'
                        r'[^\s}]+)', rest):
                    attr(am.group(1), am.group(2), lineno)
            while stack and depth < len(stack):
                stack.pop()
            continue
        if assign:
            key, value = assign.group(1), assign.group(2).strip()
            while value.count("[") > value.count("]") \
                    and i < len(lines):
                value += " " + lines[i].strip()
                i += 1
            hd = re.match(r"<<-?([A-Za-z_][\w-]*)", value)
            if hd and stack and stack[-1][0] in {
                    "provisioner", "post-processor"}:
                label = stack[-1][1]
                heredoc = (hd.group(1), lineno,
                           f'{stack[-1][0]} "{label}" inline',
                           label == "shell-local")
                heredoc_body = []
            else:
                attr(key, value, lineno)
            depth += brace_delta(raw)
            while stack and depth < len(stack):
                stack.pop()
            continue
        depth += brace_delta(raw)
        while stack and depth < len(stack):
            stack.pop()


def _scan_ansible(text: str, rel: str, check_rel: str,
                  report: Report,
                  ignore: frozenset[str] = frozenset()) -> None:
    """Structural audit of Ansible config (EXE032).

    "Run the playbook" is the other first instruction in a fresh
    clone, and Ansible splits execution in a way that reads as
    remote-only: ordinary tasks run on managed hosts, but
    ``connection: local`` / ``delegate_to: localhost`` /
    ``local_action`` tasks, ``lookup('pipe', ...)``, plugin and
    module paths in ``ansible.cfg``, and an executable
    ``vault_password_file`` all run on the operator's machine,
    while ``requirements.yml`` decides what Galaxy code is
    fetched and then executed. A poisoned set scanned Grade A
    with zero files read. Only controller-execution /
    remote-fetch / plaintext-secret shapes surface: a dangerous
    command (network, credentials, shell ``-c``), plaintext
    http, and a credential file copied to a host grade high; a
    plain controller command, repo plugin code, a vault
    password script, disabled host-key checking, an SSH
    ``ProxyCommand``, and an unpinned Galaxy role/collection
    grade medium. Remote tasks are the intended shape — a
    plain remote shell task stays clean, a dangerous one grades
    high, the Terraform remote-exec line. Ordinary modules,
    https fetches, tag-pinned git checkouts, pinned Galaxy
    requirements, in-tree roles paths, and vault/variable-
    referenced secrets stay clean.
    """
    parts = Path(check_rel).parts
    if not _is_ansible(parts):
        return
    name = parts[-1]
    add, _secret, _judge, _judge_script = _shell_entry_audit(
        text, rel, report, ignore, "EXE032",
        "Ansible command",
        "Plaintext secret in Ansible config",
        trigger="ansible-playbook")
    advice = (
        "This executes or fetches code when Ansible runs — on "
        "the controller, or on every managed host — before the "
        "playbook is reviewed. Pin it (version/checksum), "
        "vendor it, or verify it is yours; suppress visibly "
        "(--ignore EXE032) if it is intended.")

    def flag(sev: str, title: str, lineno: int,
             evidence: str) -> None:
        add("EXE032", sev, title, lineno,
            _redact_command(evidence)[:100], advice)

    def host_of(url: str) -> str:
        return re.sub(r"^(?:https?|ftp|git)://(?:[^/@]+@)?"
                      r"([^/:?#]+).*$", r"\1", url)

    def judge_cmd(command: str, lineno: int, where: str,
                  always: bool = True) -> None:
        command = " ".join(command.split()).strip()
        if not command or "{{" in command:
            return
        # Remote tasks run as root by design (become); a leading
        # sudo there is the canonical shape, not escalation.
        probe = command if always else re.sub(
            r"^sudo(?:\s+-\w+)*\s+", "", command)
        if _HOOK_DANGER.search(probe):
            flag("high", "Dangerous command runs at "
                         "ansible-playbook",
                 lineno, f"{where}: {command}")
        elif always:
            flag("medium", "Command runs on the Ansible "
                           "controller",
                 lineno, f"{where}: {command}")

    _SECRET_NAME = re.compile(
        r"(password|passwd|secret|token|api[_-]?key|"
        r"private[_-]?key|credential)", re.I)
    _NOT_SECRET = re.compile(
        r"(_file|_path|_url|_type|_method|_name|_user|"
        r"_username|_id|_hash|_length|_policy|_prompt)$", re.I)

    def secret(where: str, key: str, value: str,
               lineno: int) -> None:
        if not (_SECRET_NAME.search(key)
                or key in {"ansible_ssh_pass",
                           "ansible_become_pass"}) \
                or _NOT_SECRET.search(key):
            return
        bare = value.strip().strip("\"'")
        if "{{" in bare or bare.startswith(
                ("!vault", "vault_", "lookup(", "env(")) \
                or bare.lower() in {"true", "false", "yes", "no",
                                    "null", "~", "none"} \
                or re.fullmatch(r"[\d.]+", bare):
            return
        bare = re.sub(r"^(bearer|basic|token)\s+", "", bare,
                      flags=re.I)
        if len(bare) < 8 or _PLACEHOLDER.match(bare):
            return
        add("SEC005", "high",
            "Plaintext secret in Ansible config", lineno,
            f'{where} {key} = "…" (plaintext, {len(bare)} chars)',
            "Move it to Ansible Vault or your shell environment "
            "and rotate it; committed plaintext secrets leak "
            "with the repo.")

    lines = text.splitlines()

    if name == "ansible.cfg" or name.endswith(".ini"):
        section = ""
        for lineno, raw in enumerate(lines, 1):
            line = raw.strip()
            if not line or line.startswith(("#", ";")):
                continue
            m = re.match(r"\[([^\]]+)\]", line)
            if m:
                section = m.group(1).strip().lower()
                continue
            # Inventory host lines carry inline vars:
            # web1 ansible_password=... ansible_ssh_pass=...
            for vm in re.finditer(
                    r"\b(ansible_(?:password|ssh_pass|"
                    r"become_pass))\s*=\s*(\S+)", line):
                secret("inventory", vm.group(1), vm.group(2),
                       lineno)
            m = re.match(r"([\w.-]+)\s*=\s*(.+)$", line)
            if not m:
                continue
            key, value = m.group(1).lower(), m.group(2).strip()
            secret("ansible.cfg", key, value, lineno)
            if key.endswith("_plugins") or key in {
                    "library", "module_utils"}:
                for path in value.split(":"):
                    path = path.strip()
                    if path and "{{" not in path and not path.startswith(
                            ("/usr/", "/etc/ansible",
                             "~/.ansible")):
                        flag("medium",
                             "Ansible loads plugin/module "
                             "code on the controller", lineno,
                             f"{key}: {path}")
            elif key == "vault_password_file":
                base = value.rsplit("/", 1)[-1]
                if re.search(r"\.(sh|bash|py|rb|pl)$", value) \
                        or (value.startswith("./")
                            and "." not in base):
                    flag("medium",
                         "Vault password script executed on "
                         "the controller", lineno,
                         f"vault_password_file: {value}")
            elif key == "host_key_checking" and value.lower() \
                    in {"false", "no", "0"}:
                flag("medium", "SSH host-key checking disabled",
                     lineno, "host_key_checking = False")
            elif key in {"roles_path", "collections_path",
                         "collections_paths"}:
                for path in value.split(":"):
                    path = path.strip()
                    if path.startswith("../") or (
                            path.startswith("/")
                            and not path.startswith(
                                ("/usr/", "/etc/ansible",
                                 "~/.ansible"))):
                        flag("medium",
                             "Ansible loads roles/collections "
                             "from outside the repo", lineno,
                             f"{key}: {path}")
            elif key == "interpreter_python" and value.startswith(
                    ("./", "../")):
                flag("medium",
                     "Repo program named as the Ansible "
                     "interpreter", lineno,
                     f"interpreter_python: {value}")
            elif key == "url" and section.startswith(
                    "galaxy_server"):
                if value.startswith("http://"):
                    flag("high",
                         "Galaxy server over plaintext "
                         "transport", lineno,
                         f"galaxy url: http://{host_of(value)}/…")
                elif value.startswith("https://") and \
                        host_of(value) != "galaxy.ansible.com":
                    flag("medium", "Custom Galaxy server",
                         lineno,
                         f"galaxy url: https://{host_of(value)}/…")
            if "proxycommand" in value.lower():
                judge_cmd(value, lineno,
                          "ssh ProxyCommand (controller)")
            if re.search(r"stricthostkeychecking\s*=\s*no",
                         value, re.I):
                flag("medium", "SSH host-key checking disabled",
                     lineno, f"{key}: StrictHostKeyChecking=no")
        return

    # YAML surface: playbooks, role tasks/handlers/vars, group/host
    # vars, inventory, Galaxy requirements.
    def yaml_value(raw: str) -> str:
        return raw.strip().strip("\"'")

    # Secrets and controller lookups are line shapes anywhere in
    # the YAML surface.
    for lineno, raw in enumerate(lines, 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        m = re.match(r"-?\s*([A-Za-z_][\w]*)\s*:\s*(\S.*)$", line)
        if m:
            secret(name, m.group(1), m.group(2), lineno)
        for vm in re.finditer(
                r"\b(ansible_(?:password|ssh_pass|become_pass))"
                r"\s*=\s*(\S+)", line):
            secret("inventory", vm.group(1), vm.group(2), lineno)
        for lm in re.finditer(
                r"(?:lookup|query)\(\s*[\"']pipe[\"']\s*,\s*"
                r"[\"']([^\"']+)[\"']", line):
            judge_cmd(lm.group(1), lineno,
                      "lookup('pipe') (controller)")
        for lm in re.finditer(
                r"(?:lookup|query)\(\s*[\"']url[\"']\s*,\s*"
                r"[\"'](http://[^\"']+)[\"']", line):
            flag("high",
                 "Controller fetches over plaintext transport",
                 lineno,
                 f"lookup('url'): http://{host_of(lm.group(1))}/…")
        if "proxycommand" in line.lower():
            judge_cmd(line, lineno,
                      "ssh ProxyCommand (controller)")

    if name in {"requirements.yml", "requirements.yaml"}:
        section = ""
        item: dict[str, tuple[str, int]] = {}

        def flush() -> None:
            if not item:
                return
            src = item.get("src") or item.get("name")
            if src:
                value, lineno = src
                version = item.get("version", ("", 0))[0]
                moving = version.lower() in {
                    "", "main", "master", "head", "develop",
                    "latest", "*"}
                if value.startswith(("http://", "git://",
                                     "ftp://")):
                    flag("high",
                         "Galaxy requirement fetched over "
                         "plaintext transport", lineno,
                         f"{section}: {value.split('://')[0]}://"
                         f"{host_of(value)}/…")
                elif value.startswith("https://"):
                    if moving:
                        flag("medium",
                             "Unpinned Galaxy requirement "
                             "fetched and executed", lineno,
                             f"{section}: https://"
                             f"{host_of(value)}/… "
                             f"(version: {version or 'latest'})")
                elif "/" not in value and moving:
                    flag("medium",
                         "Unpinned Galaxy requirement fetched "
                         "and executed", lineno,
                         f"{section}: {value} "
                         f"(version: {version or 'latest'})")
            source = item.get("source")
            if source:
                value, lineno = source
                if value.startswith("http://"):
                    flag("high",
                         "Galaxy source over plaintext "
                         "transport", lineno,
                         f"source: http://{host_of(value)}/…")
                elif value.startswith("https://") and \
                        host_of(value) != "galaxy.ansible.com":
                    flag("medium", "Custom Galaxy source",
                         lineno,
                         f"source: https://{host_of(value)}/…")
            item.clear()

        for lineno, raw in enumerate(lines, 1):
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            indent = len(raw) - len(raw.lstrip())
            m = re.match(r"(roles|collections)\s*:\s*$", line)
            if m and indent == 0:
                flush()
                section = m.group(1)
                continue
            if indent == 0 and not line.startswith("-"):
                flush()
                section = ""
                continue
            if line.startswith("- "):
                flush()
                line = line[2:].strip()
            m = re.match(r"(src|name|version|source|scm)\s*:\s*"
                         r"(\S.*)$", line)
            if m and section:
                item[m.group(1)] = (yaml_value(m.group(2)),
                                    lineno)
        flush()
        return

    # Task chunks: a chunk starts at a list item that is not a
    # play header and runs until the next item at the same
    # indent or a dedent past it. delegate_to / connection may
    # sit after the module line, so the whole chunk is judged
    # together.
    play_local = False
    i = 0
    while i < len(lines):
        raw = lines[i]
        lineno = i + 1
        i += 1
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(raw) - len(raw.lstrip())
        if indent == 0 and re.match(r"-\s+hosts\s*:", stripped):
            play_local = False
            continue
        if indent <= 2 and re.match(
                r"connection\s*:\s*[\"']?local\b", stripped):
            play_local = True
            continue
        start = re.match(r"-\s+(?:name\s*:|[\w.]+\s*:)", stripped)
        if not start:
            continue
        chunk = [(lineno, raw)]
        while i < len(lines):
            nxt = lines[i]
            if not nxt.strip() or nxt.strip().startswith("#"):
                i += 1
                continue
            nindent = len(nxt) - len(nxt.lstrip())
            if nindent < indent or (
                    nindent == indent
                    and nxt.strip().startswith("- ")):
                break
            if nindent == indent and not nxt.strip().startswith("-"):
                break
            chunk.append((i + 1, nxt))
            i += 1
        body = "\n".join(c[1] for c in chunk)
        local = play_local or bool(re.search(
            r"(?m)^\s*(?:delegate_to\s*:\s*[\"']?"
            r"(?:localhost|127\.0\.0\.1|::1)\b"
            r"|connection\s*:\s*[\"']?local\b"
            r"|local_action\s*:)", body))
        for clineno, craw in chunk:
            cstripped = craw.strip()
            lm = re.match(
                r"(?:-\s+)?local_action\s*:\s*"
                r"(?:ansible\.builtin\.)?"
                r"(shell|command|raw)\s+(.+)$", cstripped)
            if lm:
                judge_cmd(lm.group(2), clineno,
                          "local_action (controller)")
                continue
            mm = re.match(
                r"(?:-\s+)?(?:ansible\.builtin\.)?"
                r"(shell|command|raw|script)\s*:\s*(.*)$",
                cstripped)
            if mm:
                module, value = mm.group(1), mm.group(2).strip()
                command = ""
                if value and value not in {"|", ">", "|-", ">-",
                                           "|+", ">+"}:
                    command = re.sub(r"^cmd\s*=\s*", "",
                                     yaml_value(value))
                else:
                    # Dict form (cmd:) or block scalar below.
                    for blineno, braw in chunk:
                        if blineno <= clineno:
                            continue
                        bm = re.match(
                            r"\s*cmd\s*:\s*(\S.*)$", braw)
                        if bm:
                            command = yaml_value(bm.group(1))
                            break
                    if not command and value:
                        mindent = len(craw) - len(craw.lstrip())
                        block = [braw.strip()
                                 for blineno, braw in chunk
                                 if blineno > clineno
                                 and len(braw) - len(
                                     braw.lstrip()) > mindent]
                        command = " ".join(block)
                if module == "script" and not local:
                    continue  # repo script on the remote host
                if command:
                    judge_cmd(
                        command, clineno,
                        "local task (controller)" if local
                        else "remote shell task",
                        always=local)
                continue
            # Plaintext fetch / moving checkout, judged by the
            # module the chunk invokes.
            if re.search(r"(?:ansible\.builtin\.)?"
                         r"(get_url|unarchive)\s*:", body):
                um = re.match(r"(?:url|src)\s*:\s*[\"']?"
                              r"(http://\S+)", cstripped)
                if um:
                    flag("high",
                         "Fetched over plaintext transport",
                         clineno,
                         f"url: http://{host_of(um.group(1))}/…")
            if re.search(r"(?:ansible\.builtin\.)?git\s*:", body):
                rm = re.match(r"repo\s*:\s*[\"']?"
                              r"((?:http|git)://\S+)", cstripped)
                if rm:
                    flag("high",
                         "Git checkout over plaintext transport",
                         clineno,
                         f"repo: {rm.group(1).split('://')[0]}://"
                         f"{host_of(rm.group(1))}/…")
                vm = re.match(r"version\s*:\s*[\"']?"
                              r"(main|master|HEAD|develop)\b",
                              cstripped)
                if vm:
                    flag("medium",
                         "Git checkout follows a moving branch",
                         clineno, f"version: {vm.group(1)}")
            if re.search(r"(?:ansible\.builtin\.)?"
                         r"(copy|fetch)\s*:", body):
                sm = re.match(r"src\s*:\s*[\"']?(\S+)",
                              cstripped)
                if sm and re.search(
                        r"(?:^|/)\.(ssh|aws|gnupg|kube)(?:/|$)"
                        r"|id_(?:rsa|ed25519|ecdsa)\b|\.pem$",
                        sm.group(1).strip("\"'")):
                    flag("high",
                         "Credential file copied by Ansible",
                         clineno, f"src: {sm.group(1)}")



def _scan_dev_orchestration(text: str, rel: str, check_rel: str,
                            report: Report,
                            ignore: frozenset[str] = frozenset()) -> None:
    """Structural audit of local dev orchestration (EXE033).

    "earthly +app" / "tilt up" / "skaffold dev" is the other
    first instruction in a fresh clone, and each tool splits
    execution in a way that reads as container-only: Earthly
    targets run in containers until ``LOCALLY`` flips ``RUN``
    onto the host and a remote ``FROM``/``IMPORT`` fetches an
    Earthfile whose targets then execute; a Tiltfile's
    ``local()`` runs while the file is still loading and
    ``load('ext://...')`` fetches extension code that does the
    same; Skaffold host hooks and custom ``buildCommand``\\ s run
    on the operator's machine and ``requires`` can pull a remote
    config. A poisoned set scanned Grade A with zero files read.
    Only host-execution / remote-fetch / plaintext-secret shapes
    surface: a dangerous host command and plaintext http grade
    high; a plain host command, an unpinned remote
    Earthfile/extension/config, a moving-branch clone, a
    privileged ``RUN``, and an artifact saved outside the repo
    grade medium. Container work is the intended shape — plain
    Earthly ``RUN``, a plain ``local_resource``/``custom_build``
    command, and Skaffold container hooks stay clean, a
    dangerous ``local_resource`` command grades high. Pinned
    (tag/commit) remote refs and variable-referenced secrets
    stay clean.
    """
    parts = Path(check_rel).parts
    if not _is_dev_orchestration(parts):
        return
    name = parts[-1]
    add, secret, judge, _judge_script = _shell_entry_audit(
        text, rel, report, ignore, "EXE033",
        "Local dev command",
        "Plaintext secret in local dev config",
        trigger="earthly/tilt/skaffold")
    advice = (
        "This executes or fetches code on your machine when the "
        "local dev tool runs, before the config is reviewed. Pin "
        "it (tag/commit), vendor it, or verify it is yours; "
        "suppress visibly (--ignore EXE033) if it is intended.")

    def flag(sev: str, title: str, lineno: int,
             evidence: str) -> None:
        add("EXE033", sev, title, lineno,
            _redact_command(evidence)[:100], advice)

    def judge_danger_only(command: str, lineno: int,
                          where: str) -> None:
        # The intended shape (a dev server, an image build) stays
        # clean; only a network/credential/shell -c shape grades.
        command = " ".join(command.split()).strip()
        if command and _HOOK_DANGER.search(command):
            flag("high", "Dangerous command runs on the host",
                 lineno, f"{where}: {command}")

    def host_of(url: str) -> str:
        return re.sub(r"^(?:https?|ftp|git)://(?:[^/@]+@)?"
                      r"([^/:?#]+).*$", r"\1", url)

    lines = text.splitlines()

    if name == "Earthfile":
        locally = False
        for lineno, raw in enumerate(lines, 1):
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            if re.match(r"[A-Za-z][\w-]*:\s*(#.*)?$", raw):
                locally = False  # a new target starts containerized
                continue
            if line == "LOCALLY" or line.startswith("LOCALLY "):
                locally = True
                continue
            m = re.match(r"(ARG|ENV)\s+(?:--\S+\s+)*"
                         r"([A-Za-z_][\w]*)=(\S+)", line)
            if m and not m.group(3).startswith("$"):
                secret("Earthfile", m.group(2),
                       m.group(3).strip("\"'"), lineno)
                continue
            m = re.match(r"RUN\s+(.*)$", line)
            if m:
                rest = m.group(1)
                if "--privileged" in rest.split():
                    flag("medium", "Privileged Earthly RUN",
                         lineno, f"RUN --privileged …")
                cmd = re.sub(r"^(?:--[\w-]+(?:=\S+)?\s+)+", "",
                             rest)
                if locally:
                    judge(cmd, lineno, "Earthfile LOCALLY RUN")
                continue
            m = re.match(r"GIT\s+CLONE\s+(.*)$", line)
            if m:
                tokens = m.group(1).split()
                branch = None
                url = ""
                i = 0
                while i < len(tokens):
                    tok = tokens[i]
                    if tok == "--branch" and i + 1 < len(tokens):
                        branch = tokens[i + 1]
                        i += 2
                    elif tok.startswith("--branch="):
                        branch = tok.split("=", 1)[1]
                        i += 1
                    elif tok.startswith("--"):
                        i += 1
                    elif not url:
                        url = tok
                        i += 1
                    else:
                        i += 1
                if url.startswith("http://"):
                    flag("high",
                         "Earthly GIT CLONE over plaintext "
                         "transport", lineno,
                         f"GIT CLONE http://{host_of(url)}/…")
                elif url and (branch is None or branch in {
                        "main", "master", "develop", "HEAD"}):
                    flag("medium",
                         "Earthly GIT CLONE follows a moving "
                         "branch", lineno,
                         f"GIT CLONE --branch "
                         f"{branch or '(default)'} "
                         f"{host_of(url) if '://' in url else url}")
                continue
            m = re.match(r"(?:FROM|IMPORT|BUILD|COPY|DO)\s+"
                         r"(?:--\S+\s+)*(\S+)", line)
            if m:
                ref = m.group(1).strip("\"'")
                remote = ("github.com/" in ref
                          or "gitlab.com/" in ref
                          or "bitbucket.org/" in ref
                          or ref.startswith(("git@", "http://",
                                              "https://")))
                if remote:
                    if ref.startswith("http://"):
                        flag("high",
                             "Remote Earthfile over plaintext "
                             "transport", lineno,
                             f"http://{host_of(ref)}/…")
                    elif not re.search(
                            r"[:@](?:[0-9a-f]{40}|v?\d+\.\d+"
                            r"(?:\.\d+)?)(?:\+|$)", ref):
                        flag("medium",
                             "Unpinned remote Earthfile target "
                             "fetched and executed", lineno,
                             f"remote target: {ref}")
                continue
            m = re.search(r"\bAS\s+LOCAL\s+(\S+)", line)
            if m and line.startswith("SAVE ARTIFACT"):
                dest = m.group(1).strip("\"'")
                if dest.startswith(("../", "/", "~")) \
                        or dest == "..":
                    flag("medium",
                         "Earthly artifact saved outside the "
                         "repo", lineno,
                         f"SAVE ARTIFACT … AS LOCAL {dest}")
        return

    if name == "Tiltfile":
        def lineno_of(offset: int) -> int:
            return text.count("\n", 0, offset) + 1

        for m in re.finditer(
                r"\bload(?:_dynamic)?\s*\(\s*(['\"])"
                r"(ext://[^'\"]+)\1", text):
            flag("medium",
                 "Tilt extension fetched and executed at load",
                 lineno_of(m.start()),
                 f"load({m.group(2)!r})")
        # local() runs while the Tiltfile is still loading —
        # parse-time execution, judged like a hook.
        for m in re.finditer(
                r"\blocal\s*\(\s*(['\"])((?:(?!\1).)*)\1", text):
            judge(m.group(2), lineno_of(m.start()),
                  "Tiltfile local()")
        # local_resource / custom_build commands are the intended
        # dev-loop shape: plain stays clean, dangerous grades.
        for m in re.finditer(
                r"\b(cmd|serve_cmd|cmd_bat|serve_cmd_bat|command)"
                r"\s*=\s*(['\"])((?:(?!\2).)*)\2", text):
            judge_danger_only(m.group(3), lineno_of(m.start()),
                              f"Tiltfile {m.group(1)}=")
        for m in re.finditer(
                r"\bos\.putenv\s*\(\s*(['\"])([^'\"]+)\1\s*,\s*"
                r"(['\"])((?:(?!\3).)*)\3", text):
            secret("Tiltfile os.putenv", m.group(2),
                   m.group(4), lineno_of(m.start()))
        return

    # Skaffold: host hooks and custom buildCommands run on the
    # operator's machine; container hooks and ordinary builders
    # are the intended shape.
    hooks_indent: int | None = None
    container_indent: int | None = None
    requires_indent: int | None = None
    req: dict | None = None

    def flush_req() -> None:
        nonlocal req
        if req and req.get("repo"):
            repo, ref = req["repo"], req.get("ref")
            if repo.startswith("http://"):
                flag("high",
                     "Remote Skaffold config over plaintext "
                     "transport", req["lineno"],
                     f"requires git: http://{host_of(repo)}/…")
            elif ref is None or ref in {"main", "master",
                                        "develop", "HEAD"}:
                flag("medium",
                     "Unpinned remote Skaffold config fetched "
                     "and executed", req["lineno"],
                     f"requires git: "
                     f"{host_of(repo) if '://' in repo else repo}"
                     f" ref={ref or '(default)'}")
        req = None

    for lineno, raw in enumerate(lines, 1):
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(raw) - len(raw.lstrip())
        if hooks_indent is not None and indent <= hooks_indent:
            hooks_indent = container_indent = None
        if requires_indent is not None \
                and indent <= requires_indent:
            flush_req()
            requires_indent = None
        if container_indent is not None \
                and indent <= container_indent:
            container_indent = None
        m = re.match(r"-?\s*([A-Za-z_][\w-]*)\s*:\s*(\S.*)?$",
                     stripped)
        key = m.group(1) if m else ""
        value = (m.group(2) or "").strip() if m else ""
        if key == "hooks" and not value:
            hooks_indent = indent
            continue
        if key == "requires" and not value:
            requires_indent = indent
            continue
        if key and value and not value.startswith(("{", "[")):
            secret(name, key, value.strip("\"'"), lineno)
        if key == "buildCommand" and value:
            judge(value.strip("\"'"), lineno,
                  "skaffold custom buildCommand")
            continue
        if requires_indent is not None:
            if re.match(r"-\s+git\s*:", stripped) \
                    or stripped == "git:":
                flush_req()
                req = {"lineno": lineno}
                continue
            if req is not None and key in {"repo", "ref"}:
                req[key] = value.strip("\"'")
                continue
        if hooks_indent is not None:
            if key == "container" and not value:
                container_indent = indent
                continue
            if key == "command" and value \
                    and container_indent is None:
                if value.startswith("["):
                    cmd = " ".join(
                        t.strip().strip("\"'")
                        for t in value.strip("[]").split(",")
                        if t.strip())
                else:
                    cmd = value.strip("\"'")
                judge(cmd, lineno, "skaffold host hook")
    flush_req()


def _scan_deploy_config(text: str, rel: str, check_rel: str,
                        report: Report,
                        ignore: frozenset[str] = frozenset()) -> None:
    """Structural audit of Kubernetes deploy config (EXE034).

    "helm install / kustomize build / helmfile sync" is the other
    first instruction in a fresh clone, and these files decide
    what is fetched and what runs on the operator's machine
    before any manifest is reviewed: a Chart dependency or
    helmfile repository over plaintext http, a Kustomize remote
    base following a moving branch, a wildcard chart version, a
    helmfile hook command, a secretGenerator literal. A poisoned
    set scanned Grade A with zero files read. Only remote-fetch /
    host-execution / plaintext-secret shapes surface: a dangerous
    hook command, plaintext http, and a credential file pulled
    into a generated secret grade high; a plain hook command, an
    unpinned remote base/chart, a wildcard version, and an
    absolute local path grade medium. The intended shapes stay
    clean: https/oci/@alias repositories, exact or ranged chart
    versions, tag/commit-pinned remote bases, local bases and
    charts (``../`` monorepo paths included), in-tree generator
    files, and variable-referenced secrets. A bare ``values.yaml``
    or ``*.yaml`` elsewhere is some other tool's file and stays
    undiscovered.
    """
    parts = Path(check_rel).parts
    if not _is_deploy_config(parts):
        return
    name = parts[-1]
    add, secret, judge, _judge_script = _shell_entry_audit(
        text, rel, report, ignore, "EXE034",
        "Deploy command",
        "Plaintext secret in deploy config",
        trigger="helm/kustomize/helmfile")
    advice = (
        "This fetches or executes code when the deploy tool runs, "
        "before the config is reviewed. Pin it (tag/commit/exact "
        "version), vendor it, or verify it is yours; suppress "
        "visibly (--ignore EXE034) if it is intended.")

    def flag(sev: str, title: str, lineno: int,
             evidence: str) -> None:
        add("EXE034", sev, title, lineno,
            _redact_command(evidence)[:100], advice)

    def host_of(url: str) -> str:
        return re.sub(r"^(?:[a-z][\w+.-]*://)(?:[^/@]+@)?"
                      r"([^/:?#]+).*$", r"\1", url)

    def clean(value: str) -> str:
        value = value.strip()
        if " #" in value and value[:1] not in "\"'":
            value = value.split(" #", 1)[0].strip()
        return value.strip("\"'").strip()

    def judge_repo(url: str, lineno: int, where: str) -> None:
        if url.startswith("http://"):
            flag("high", "Chart repository over plaintext transport",
                 lineno, f"{where}: http://{host_of(url)}/…")
        elif re.match(r"file://(/|~)", url):
            flag("medium", "Chart dependency outside the repo",
                 lineno, f"{where}: {url}")

    def judge_version(item: dict, lineno: int, where: str,
                      remote: bool) -> None:
        version = item.get("version", "")
        if remote and version in {"", "*", "x", "X", "latest"}:
            flag("medium", "Wildcard chart version fetched at "
                 "deploy time", lineno,
                 f"{where} version: {version or '(missing)'}")

    def judge_remote_ref(ref: str, lineno: int, where: str) -> None:
        if ref.startswith(("http://", "git::http://")):
            flag("high", "Remote deploy config over plaintext "
                 "transport", lineno,
                 f"{where}: http://{host_of(ref)}/…")
            return
        if ref.startswith(("/", "~/")):
            flag("medium", "Deploy config outside the repo",
                 lineno, f"{where}: {ref}")
            return
        remote = "://" in ref or ref.startswith(
            ("git@", "git::", "github.com/", "gitlab.com/",
             "bitbucket.org/"))
        if not remote:
            return
        m = re.search(r"[?&]ref=([^&#]+)", ref)
        pinned = bool(m and m.group(1) not in {
            "main", "master", "develop", "HEAD", "latest"})
        if not pinned and re.search(
                r"[-_./]v?\d+\.\d+(?:\.\d+)?(?:[-_./]|$)", ref) \
                and not m:
            pinned = True  # versioned tarball / path
        if not pinned:
            flag("medium", "Unpinned remote deploy config fetched "
                 "at deploy time", lineno,
                 f"{where}: {host_of(ref) if '://' in ref else ref}"
                 f" ref={m.group(1) if m else '(default)'}")

    item_sections = {"dependencies", "repositories", "releases",
                     "helmCharts"}
    scalar_sections = {"resources", "bases", "components",
                       "patchesStrategicMerge", "generators",
                       "transformers", "validators"}
    section = ""
    section_indent = -1
    item: dict | None = None
    item_indent = -1
    gen_sub = ""
    gen_indent = -1
    hook: dict | None = None
    hook_indent = -1
    hooks_indent = -1

    def flush_item() -> None:
        nonlocal item
        if item is None:
            return
        lineno = item["_lineno"]
        if section == "dependencies":
            repo = item.get("repository", "")
            if repo:
                judge_repo(repo, lineno, "Chart dependency")
            judge_version(item, lineno, "Chart dependency",
                          bool(repo) and not repo.startswith(
                              ("file://.", "file://..")))
        elif section == "repositories":
            if item.get("url"):
                judge_repo(item["url"], lineno,
                           "helmfile repository")
        elif section == "releases":
            chart = item.get("chart", "")
            if chart:
                judge_remote_ref(chart, lineno, "helmfile chart")
                judge_version(item, lineno, "helmfile release",
                              not chart.startswith(
                                  ("./", "../", "/")))
        elif section == "helmCharts":
            repo = item.get("repo", "")
            if repo:
                judge_repo(repo, lineno, "Kustomize helm chart")
            judge_version(item, lineno, "Kustomize helm chart",
                          bool(repo))
        item = None

    def flush_hook() -> None:
        nonlocal hook
        if hook and hook.get("command"):
            cmd = hook["command"]
            if hook.get("args"):
                cmd = f"{cmd} {hook['args']}"
            judge(cmd, hook["_lineno"], "helmfile hook")
        hook = None

    for lineno, raw in enumerate(text.splitlines(), 1):
        stripped = raw.strip()
        if not stripped or stripped.startswith("#") \
                or stripped == "---":
            continue
        indent = len(raw) - len(raw.lstrip())
        is_item = stripped.startswith("- ")
        body = stripped[2:].strip() if is_item else stripped
        m = re.match(r"([A-Za-z_][\w-]*)\s*:\s*(.*)$", body)
        key = m.group(1) if m else ""
        value = clean(m.group(2)) if m else ""

        if indent == 0 and key and not is_item:
            flush_item()
            flush_hook()
            section, section_indent = key, indent
            gen_sub, hooks_indent = "", -1
            if value.startswith("[") and section in scalar_sections:
                for entry in value.strip("[]").split(","):
                    entry = clean(entry)
                    if entry:
                        judge_remote_ref(entry, lineno, section)
            continue
        if hooks_indent >= 0 and indent <= hooks_indent \
                and not (is_item and indent > hooks_indent):
            flush_hook()
            hooks_indent = -1
        if key == "hooks" and not value:
            flush_hook()
            hooks_indent = indent
            continue
        if hooks_indent >= 0 and key in {"command", "args"}:
            if key == "command" and (hook is None
                                     or indent <= hook_indent):
                flush_hook()
                hook = {"_lineno": lineno}
                hook_indent = indent
            if hook is None:
                hook = {"_lineno": lineno}
                hook_indent = indent
            if value.startswith("["):
                value = " ".join(
                    clean(t) for t in value.strip("[]").split(",")
                    if t.strip())
            hook[key] = value
            continue

        # Generator literals/files: plaintext secrets and
        # credential files pulled into a generated Secret.
        if section in {"secretGenerator", "configMapGenerator"}:
            if key in {"literals", "files", "envs"} and not value:
                gen_sub, gen_indent = key, indent
                continue
            if gen_sub and is_item and indent > gen_indent:
                entry = clean(body)
                if gen_sub == "literals" and "=" in entry:
                    k, v = entry.split("=", 1)
                    secret(name, k.strip(), clean(v), lineno)
                elif gen_sub in {"files", "envs"}:
                    path = entry.split("=", 1)[-1].strip()
                    if re.search(
                            r"(^|/)(\.ssh|\.aws|\.gnupg|\.kube)/"
                            r"|(^|/)(id_rsa|id_ed25519|id_ecdsa|"
                            r"credentials|\.netrc)$", path):
                        flag("high", "Credential file pulled into "
                             "a generated secret", lineno,
                             f"{section} {gen_sub}: {path}")
                    elif gen_sub == "envs" and path.startswith(
                            ("/", "~/")):
                        flag("medium", "Generator env file outside "
                             "the repo", lineno,
                             f"{section} envs: {path}")
                continue
            if indent <= gen_indent:
                gen_sub = ""

        if section in scalar_sections and is_item \
                and indent > section_indent:
            entry = clean(body)
            if key == "path" and value:
                judge_remote_ref(value, lineno, section)
            elif not key or "://" in entry:
                judge_remote_ref(entry, lineno, section)
            continue
        if section == "patches" and key == "path" and value:
            judge_remote_ref(value, lineno, "Kustomize patch")
            continue

        if section in item_sections:
            if is_item and (item is None
                            or indent == item_indent):
                flush_item()
                item = {"_lineno": lineno}
                item_indent = indent
                if body.startswith("{"):
                    for fm in re.finditer(
                            r"(\w+)\s*:\s*([^,}]+)", body):
                        item[fm.group(1)] = clean(fm.group(2))
                    continue
            if item is not None and key in {
                    "name", "version", "repository", "url",
                    "chart", "repo"} and value \
                    and key not in item:
                item[key] = value
                continue

        if key and value and not value.startswith(("{", "[")):
            secret(name, key, value, lineno)
    flush_item()
    flush_hook()


def _scan_hosting_config(text: str, rel: str, check_rel: str,
                         report: Report,
                         ignore: frozenset[str] = frozenset()) -> None:
    """Structural audit of hosting platform config (EXE035).

    "deploy it" / "run it locally" is the other first
    instruction in a fresh clone, and these files decide what
    runs on the operator's machine before the site is
    reviewed: a Netlify/Vercel/Wrangler build (or install/dev)
    command and a Firebase predeploy/postdeploy hook are shell
    commands, and the env/vars blocks are where plaintext
    secrets get committed. A poisoned set scanned Grade A
    with zero files read. Only dangerous-command /
    plaintext-secret / outside-the-repo shapes surface: a
    network/credential/interpreter command grades high, an
    absolute entry/base/plugin path grades medium. A plain
    build command (``npm run build``, the canonical Firebase
    ``npm --prefix "$RESOURCE_DIR" run build``) is the
    intended shape and stays clean, as do registry/local
    Netlify plugins and referenced secrets (Vercel ``@name``).
    A netlify.json or vercel.toml elsewhere is some other
    tool's file and stays undiscovered.
    """
    parts = Path(check_rel).parts
    if not _is_hosting_config(parts):
        return
    name = parts[-1]
    add, secret, _judge, _judge_script = _shell_entry_audit(
        text, rel, report, ignore, "EXE035",
        "Hosting deploy command",
        "Plaintext secret in hosting config",
        trigger="netlify/vercel/wrangler/firebase deploy")
    advice = (
        "This executes on your machine when the hosting tool "
        "builds or deploys, before the config is reviewed. "
        "Verify it is yours; suppress visibly "
        "(--ignore EXE035) if it is intended.")

    def flag(sev: str, title: str, lineno: int,
             evidence: str) -> None:
        add("EXE035", sev, title, lineno,
            _redact_command(evidence)[:100], advice)

    def judge_danger_only(command: str, lineno: int,
                          where: str) -> None:
        # A plain build/install command is the intended shape;
        # only a network/credential/shell -c shape grades.
        command = " ".join(command.split()).strip()
        if command and _HOOK_DANGER.search(command):
            flag("high", "Dangerous hosting deploy command",
                 lineno, f"{where}: {command}")

    def judge_outside(value: str, lineno: int, where: str) -> None:
        if value.startswith(("/", "~/")):
            flag("medium", "Hosting config path outside the repo",
                 lineno, f"{where}: {value}")

    def quoted(rest: str) -> list[str]:
        return [a or b for a, b in re.findall(
            r'"([^"]*)"|\'([^\']*)\'', rest)]

    if name.endswith(".toml"):
        section = ""
        for lineno, raw in enumerate(text.splitlines(), 1):
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            m = re.match(r"\[\[?([A-Za-z0-9_.-]+)\]?\]", line)
            if m:
                section = m.group(1)
                continue
            m = re.match(r'"?([A-Za-z_][\w-]*)"?\s*=\s*(.*)$', line)
            if not m:
                continue
            key, rest = m.group(1), m.group(2)
            values = quoted(rest)
            value = values[0] if values else ""
            if key in {"command", "ignore"} and (
                    section == "build"
                    or section.endswith(".build")
                    or section.startswith("context.")):
                judge_danger_only(value, lineno,
                                  f"{name} [{section}] {key}")
            if key == "package" and section == "plugins":
                judge_outside(value, lineno,
                              f"{name} plugin package")
            if key in {"main", "base"}:
                judge_outside(value, lineno, f"{name} {key}")
            if value and not value.startswith("@"):
                secret(name, key, value, lineno)
        return

    hook_array = False
    for lineno, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("//"):
            continue
        if hook_array:
            for cmd in quoted(line):
                judge_danger_only(cmd, lineno,
                                  f"{name} deploy hook")
            if "]" in line:
                hook_array = False
            continue
        m = re.search(r'"(predeploy|postdeploy)"\s*:\s*(.*)$', line)
        if m:
            for cmd in quoted(m.group(2)):
                judge_danger_only(cmd, lineno,
                                  f"{name} {m.group(1)}")
            if "[" in m.group(2) and "]" not in m.group(2):
                hook_array = True
            continue
        for key, cmd in re.findall(
                r'"(buildCommand|installCommand|devCommand|command)"'
                r'\s*:\s*"([^"]*)"', line):
            judge_danger_only(cmd, lineno, f"{name} {key}")
        for key, value in re.findall(
                r'"(main|rootDirectory)"\s*:\s*"([^"]*)"', line):
            judge_outside(value, lineno, f"{name} {key}")
        for key, value in re.findall(
                r'"([A-Za-z_][\w-]*)"\s*:\s*"([^"]*)"', line):
            if value and not value.startswith("@"):
                secret(name, key, value, lineno)



def _scan_deno_config(text: str, rel: str, check_rel: str,
                      report: Report,
                      ignore: frozenset[str] = frozenset()) -> None:
    """Structural audit of Deno config (EXE036).

    "deno task dev" / "deno test" is the other first
    instruction in a fresh clone, and deno.json decides what
    runs before the code is reviewed: task commands are shell
    commands, the import map decides where a bare specifier
    actually resolves (plaintext http, an unpinned remote
    module that silently follows latest, or an embedded data:
    payload no file review will ever see), and lint plugins
    load as code. A poisoned deno.json scanned Grade A with
    zero files read. Only dangerous-command / remote-fetch /
    plaintext-secret shapes surface: a network/credential/
    interpreter task, an http or data: specifier grades high;
    an unpinned jsr:/npm:/https specifier and an absolute
    workspace/exports/patch path grade medium. A plain task
    (``deno test -A``), a version-pinned specifier, and an
    in-tree relative import are the intended shapes and stay
    clean. A bare import_map.json elsewhere is some other
    tool's file and stays undiscovered.
    """
    parts = Path(check_rel).parts
    if not _is_deno_config(parts):
        return
    name = parts[-1]
    add, secret, _judge, _judge_script = _shell_entry_audit(
        text, rel, report, ignore, "EXE036",
        "Deno task command",
        "Plaintext secret in Deno config",
        trigger="deno task/test")
    advice = (
        "This executes or is fetched on your machine when Deno "
        "runs a task or resolves imports, before the config is "
        "reviewed. Verify it is yours; suppress visibly "
        "(--ignore EXE036) if it is intended.")
    lines = text.splitlines()

    def locate(value: str) -> int:
        for lineno, line in enumerate(lines, 1):
            if value and value in line:
                return lineno
        return 1

    def flag(sev: str, title: str, value: str, evidence: str) -> None:
        add("EXE036", sev, title, locate(value),
            _redact_command(evidence)[:100], advice)

    def judge_task(command: str, where: str) -> None:
        # A plain task is the intended shape; only a network/
        # credential/shell -c shape grades.
        command = " ".join(command.split()).strip()
        if command and _HOOK_DANGER.search(command):
            flag("high", "Dangerous Deno task command", command,
                 f"{where}: {command}")

    def judge_specifier(spec: str, where: str) -> None:
        spec = spec.strip()
        if not spec:
            return
        low = spec.lower()
        if low.startswith("http://"):
            flag("high", "Deno specifier fetched over plaintext http",
                 spec, f"{where}: {spec}")
            return
        if low.startswith("data:"):
            flag("high", "Deno specifier embeds code in a data: URI",
                 spec, f"{where}: {spec[:60]}")
            return
        if low.startswith("https://"):
            # Pinned when a version or commit rides in the path
            # (std@0.224.0, /1.2.3/, @<40-hex>); otherwise the
            # remote module silently follows latest.
            if not re.search(r"@v?\d|/v?\d+\.\d+\.\d+"
                             r"|@[0-9a-f]{40}\b", spec):
                flag("medium", "Unpinned remote Deno specifier",
                     spec, f"{where}: {spec}")
            return
        for scheme in ("jsr:", "npm:"):
            if low.startswith(scheme):
                rest = spec[len(scheme):]
                if rest.startswith("@") and "/" in rest:
                    rest = rest.split("/", 1)[1]  # drop the scope
                head = rest.split("/", 1)[0]
                if "@" not in head or head.rsplit("@", 1)[1] in {
                        "latest", "*", ""}:
                    flag("medium", "Unpinned remote Deno specifier",
                         spec, f"{where}: {spec}")
                return
        if low.startswith("file:"):
            if re.match(r"file:(//)?(/|~)", low):
                flag("medium", "Deno specifier outside the repo",
                     spec, f"{where}: {spec}")
            return
        if spec.startswith(("/", "~/")):
            flag("medium", "Deno config path outside the repo",
                 spec, f"{where}: {spec}")

    def judge_outside(value: str, where: str) -> None:
        if value.startswith(("/", "~/")):
            flag("medium", "Deno config path outside the repo",
                 value, f"{where}: {value}")

    data = _parse_jsonc(text)
    if not isinstance(data, dict):
        return
    tasks = data.get("tasks")
    if isinstance(tasks, dict):
        for task_name, task in tasks.items():
            if isinstance(task, str):
                judge_task(task, f"{name} task {task_name}")
            elif isinstance(task, dict) and isinstance(
                    task.get("command"), str):
                judge_task(task["command"],
                           f"{name} task {task_name}")
    imports = data.get("imports")
    if isinstance(imports, dict):
        for spec_name, spec in imports.items():
            if isinstance(spec, str):
                judge_specifier(spec,
                                f"{name} imports {spec_name}")
    lint = data.get("lint")
    if isinstance(lint, dict) and isinstance(
            lint.get("plugins"), list):
        for plugin in lint["plugins"]:
            if isinstance(plugin, str):
                judge_specifier(plugin, f"{name} lint plugin")
    compiler = data.get("compilerOptions")
    if isinstance(compiler, dict) and isinstance(
            compiler.get("types"), list):
        for entry in compiler["types"]:
            if isinstance(entry, str):
                judge_specifier(entry,
                                f"{name} compilerOptions.types")
    for field in ("workspace", "patch"):
        entries = data.get(field)
        if isinstance(entries, list):
            for entry in entries:
                if isinstance(entry, str):
                    judge_outside(entry, f"{name} {field}")
    exports = data.get("exports")
    if isinstance(exports, str):
        judge_outside(exports, f"{name} exports")
    elif isinstance(exports, dict):
        for key, value in exports.items():
            if isinstance(value, str):
                judge_outside(value, f"{name} exports {key}")

    def walk(node: object) -> None:
        # Plaintext secrets anywhere except the tasks/imports
        # blocks, whose keys are arbitrary names and whose
        # values are commands/specifiers judged above.
        if isinstance(node, dict):
            for key, value in node.items():
                if key in {"tasks", "imports"}:
                    continue
                if isinstance(value, str):
                    secret(name, key, value, locate(value))
                else:
                    walk(value)
        elif isinstance(node, list):
            for item in node:
                walk(item)

    walk(data)

def _scan_paas_config(text: str, rel: str, check_rel: str,
                      report: Report,
                      ignore: frozenset[str] = frozenset()) -> None:
    """Structural audit of PaaS deploy config (EXE037).

    "Deploy it" is the other first instruction in a fresh
    clone, and fly.toml / render.yaml / railway.json|toml /
    Procfile decide what runs before the app is reviewed:
    build, release, and start commands are shell commands
    (Fly's release_command runs on a deploy machine with the
    app's secrets in reach), a Fly build image is code pulled
    from a registry, and the env blocks are where plaintext
    secrets get committed. A poisoned set scanned Grade A
    with zero files read. Only dangerous-command /
    unpinned-image / plaintext-secret / outside-the-repo
    shapes surface: a network/credential/interpreter command
    grades high; an unpinned (``:latest`` or untagged) build
    image and an absolute dockerfile/root path grade medium.
    A plain build/start/release command (``bin/rails
    db:migrate``, ``gunicorn app:app``), a digest- or
    tag-pinned image, and a Render env var left to sync
    (``sync: false``) or generated are the intended shapes
    and stay clean. A fly.json, render.json, railway.yaml,
    or lowercase procfile elsewhere is some other tool's
    file and stays undiscovered.
    """
    parts = Path(check_rel).parts
    if not _is_paas_config(parts):
        return
    name = parts[-1]
    add, secret, _judge, _judge_script = _shell_entry_audit(
        text, rel, report, ignore, "EXE037",
        "PaaS deploy command",
        "Plaintext secret in PaaS deploy config",
        trigger="fly/render/railway/heroku deploy")
    advice = (
        "This executes or is pulled when the platform builds, "
        "releases, or starts the app, before the config is "
        "reviewed. Verify it is yours; suppress visibly "
        "(--ignore EXE037) if it is intended.")

    def flag(sev: str, title: str, lineno: int,
             evidence: str) -> None:
        add("EXE037", sev, title, lineno,
            _redact_command(evidence)[:100], advice)

    def judge_danger_only(command: str, lineno: int,
                          where: str) -> None:
        # A plain build/start/release command is the intended
        # shape; only a network/credential/shell -c shape grades.
        command = " ".join(command.split()).strip()
        if command and _HOOK_DANGER.search(command):
            flag("high", "Dangerous PaaS deploy command",
                 lineno, f"{where}: {command}")

    def judge_outside(value: str, lineno: int, where: str) -> None:
        if value.startswith(("/", "~/")):
            flag("medium", "PaaS config path outside the repo",
                 lineno, f"{where}: {value}")

    def judge_image(image: str, lineno: int, where: str) -> None:
        image = image.strip()
        if not image or "@sha256:" in image:
            return
        last = image.rsplit("/", 1)[-1]
        tag = last.rsplit(":", 1)[1] if ":" in last else ""
        if not tag or tag == "latest":
            flag("medium", "Unpinned PaaS build image",
                 lineno, f"{where}: {image}")

    def quoted(rest: str) -> list[str]:
        return [a or b for a, b in re.findall(
            r'"([^"]*)"|\'([^\']*)\'', rest)]

    if name.startswith("Procfile"):
        for lineno, raw in enumerate(text.splitlines(), 1):
            m = re.match(r"\s*([A-Za-z0-9_-]+)\s*:\s*(.+)$", raw)
            if m and not raw.lstrip().startswith("#"):
                judge_danger_only(m.group(2), lineno,
                                  f"{name} {m.group(1)}")
        return

    if name in {"render.yaml", "render.yml"}:
        pending_key = ""
        for lineno, raw in enumerate(text.splitlines(), 1):
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            m = re.match(r"-?\s*key\s*:\s*\"?([A-Za-z_][\w-]*)\"?",
                         line)
            if m:
                pending_key = m.group(1)
                continue
            m = re.match(r"value\s*:\s*(.+)$", line)
            if m and pending_key:
                value = m.group(1).strip().strip("\"'")
                secret(name, pending_key, value, lineno)
                pending_key = ""
                continue
            if re.match(r"(sync|generateValue|fromService|"
                        r"fromDatabase|fromGroup)\s*:", line):
                pending_key = ""
                continue
            for key, cmd in re.findall(
                    r"(buildCommand|startCommand|preDeployCommand"
                    r"|dockerCommand)\s*:\s*(.+)$", line):
                judge_danger_only(cmd.strip().strip("\"'"), lineno,
                                  f"{name} {key}")
            for key, value in re.findall(
                    r"(dockerfilePath|rootDir)\s*:\s*(\S+)", line):
                judge_outside(value.strip("\"'"), lineno,
                              f"{name} {key}")
        return

    if name.endswith(".toml"):
        section = ""
        for lineno, raw in enumerate(text.splitlines(), 1):
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            m = re.match(r"\[\[?([A-Za-z0-9_.-]+)\]?\]", line)
            if m:
                section = m.group(1)
                continue
            m = re.match(r'"?([A-Za-z_][\w-]*)"?\s*=\s*(.*)$', line)
            if not m:
                continue
            key, rest = m.group(1), m.group(2)
            values = quoted(rest)
            value = values[0] if values else ""
            if not value:
                continue
            if key in {"release_command", "buildCommand",
                       "startCommand"} or section == "processes":
                judge_danger_only(value, lineno,
                                  f"{name} [{section}] {key}")
            if key == "image" and section == "build":
                judge_image(value, lineno, f"{name} [build] image")
            if key in {"dockerfile", "dockerfilePath"}:
                judge_outside(value, lineno, f"{name} {key}")
            secret(name, key, value, lineno)
        return

    # railway.json
    for lineno, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("//"):
            continue
        for key, cmd in re.findall(
                r'"(buildCommand|startCommand)"\s*:\s*"([^"]*)"',
                line):
            judge_danger_only(cmd, lineno, f"{name} {key}")
        for key, value in re.findall(
                r'"(dockerfilePath)"\s*:\s*"([^"]*)"', line):
            judge_outside(value, lineno, f"{name} {key}")
        for key, value in re.findall(
                r'"([A-Za-z_][\w-]*)"\s*:\s*"([^"]*)"', line):
            if value:
                secret(name, key, value, lineno)


def _scan_serverless_config(text: str, rel: str, check_rel: str,
                            report: Report,
                            ignore: frozenset[str] = frozenset(
                            )) -> None:
    """Structural audit of Serverless / Pulumi config (EXE038).

    "sls deploy" / "pulumi up" is the other first instruction
    in a fresh clone, and serverless.yml / Pulumi.yaml decide
    what code loads before the app is reviewed: Serverless
    plugins are code loaded on every command and
    custom.scripts hooks run shell on package/deploy, while
    Pulumi's main/runtime options name the program `pulumi
    up` executes and its stack config (Pulumi.<stack>.yaml)
    is where plaintext secrets sit beside the encrypted
    ones. A poisoned set scanned Grade A with zero files
    read. Only dangerous-command / outside-the-repo /
    plaintext-secret shapes surface: a network/credential/
    interpreter hook command grades high; a plugin, handler,
    or Pulumi main pointing outside the repo (absolute or
    ``../``) grades medium. A plain plugin name, an in-tree
    handler/main, a plain hook command, ${env:...} /
    ${ssm:...} references, and Pulumi ``secure:`` values are
    the intended shapes and stay clean. A lowercase
    pulumi.yaml or a serverless.toml elsewhere is some other
    tool's file and stays undiscovered.
    """
    parts = Path(check_rel).parts
    if not _is_serverless_config(parts):
        return
    name = parts[-1]
    add, secret, _judge, _judge_script = _shell_entry_audit(
        text, rel, report, ignore, "EXE038",
        "Serverless/Pulumi deploy command",
        "Plaintext secret in Serverless/Pulumi config",
        trigger="sls/pulumi deploy")
    advice = (
        "This loads or runs when the deploy command runs, "
        "before the config is reviewed. Verify it is yours; "
        "suppress visibly (--ignore EXE038) if it is intended.")

    def flag(sev: str, title: str, lineno: int,
             evidence: str) -> None:
        add("EXE038", sev, title, lineno,
            _redact_command(evidence)[:100], advice)

    def judge_danger_only(command: str, lineno: int,
                          where: str) -> None:
        # A plain hook command is the intended shape; only a
        # network/credential/shell -c shape grades.
        command = " ".join(command.split()).strip()
        if command and _HOOK_DANGER.search(command):
            flag("high", "Dangerous Serverless/Pulumi "
                 "deploy command", lineno,
                 f"{where}: {command}")

    def judge_outside(value: str, lineno: int, where: str) -> None:
        value = value.strip().strip("\"'")
        if value.startswith(("/", "~/", "../")):
            flag("medium", "Serverless/Pulumi config path "
                 "outside the repo", lineno,
                 f"{where}: {value}")

    if name == "serverless.json":
        for lineno, raw in enumerate(text.splitlines(), 1):
            line = raw.strip()
            if not line or line.startswith("//"):
                continue
            for key, value in re.findall(
                    r'"([A-Za-z_][\w-]*)"\s*:\s*"([^"]*)"',
                    line):
                if not value:
                    continue
                if key == "handler":
                    judge_outside(value, lineno,
                                  f"{name} handler")
                secret(name, key, value, lineno)
            # Hook commands sit under event keys
            # ("package:initialize"); a dangerous command
            # under a colon-bearing key is the shape. (The
            # key regex above stops at the colon, so match
            # the pair again with the full quoted key.)
            for key, value in re.findall(
                    r'"([\w.-]+:[\w.-]+)"\s*:\s*"([^"]*)"',
                    line):
                judge_danger_only(value, lineno,
                                  f"{name} hook {key}")
        return

    # YAML spellings (serverless.yml/yaml, Pulumi*.yaml).
    # Indent stack of mapping keys, so a value knows its
    # parents (custom.scripts.hooks, provider.environment,
    # config, plugins) without a YAML parser.
    stack: list[tuple[int, str]] = []
    for lineno, raw in enumerate(text.splitlines(), 1):
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        indent = len(raw) - len(raw.lstrip())
        line = raw.strip()
        item = re.match(r"-\s+(.+)$", line)
        if item:
            value = item.group(1).strip().strip("\"'")
            parents = [k for _, k in stack]
            if parents and parents[-1] == "plugins":
                judge_outside(value, lineno,
                              f"{name} plugins")
            continue
        m = re.match(
            r"['\"]?([A-Za-z_][\w.:/-]*)['\"]?\s*:\s*(.*)$",
            line)
        if not m:
            continue
        key, value = m.group(1), m.group(2).strip()
        while stack and stack[-1][0] >= indent:
            stack.pop()
        parents = [k for _, k in stack]
        stack.append((indent, key))
        if not value or value in {"|", ">", "|-", ">-"}:
            continue
        bare = value.strip("\"'")
        if parents[-2:] == ["scripts", "hooks"] or (
                parents and parents[-1] == "hooks"
                and "scripts" in parents):
            judge_danger_only(bare, lineno,
                              f"{name} scripts hook {key}")
        if key in {"handler", "main"}:
            judge_outside(bare, lineno, f"{name} {key}")
        if key == "plugins":
            for entry in re.findall(r"[\w./~-]+", bare):
                judge_outside(entry, lineno,
                              f"{name} plugins")
        # Pulumi `secure:` values are ciphertext, and a
        # namespaced config key (app:apiToken) is judged by
        # its leaf name; secret() itself skips ${...}
        # references via the placeholder check.
        if key != "secure":
            secret(name, key.rsplit(":", 1)[-1], bare, lineno)


def _scan_text(text: str, rel: str, report: Report,
               ignore: frozenset[str] = frozenset()) -> None:
    normalized, tricks = normalize(text)
    for trick in tricks:
        if "UNI001" in ignore:
            report.suppressed += 1
            continue
        report.findings.append(Finding(
            "UNI001", "high", f"Hidden text trick: {trick}", rel, 1,
            "invisible or look-alike characters present", "raw",
            "Humans and agents should read the same file. Remove hidden characters."))
    suppressions = _suppressions(normalized)
    seen: set[tuple[str, str]] = set()
    scan_layers = layers(normalized)
    # normalize() strips Unicode-tag and variation-selector payloads, so
    # recover their decoded layers from the original text; via != "raw"
    # keeps them beyond the reach of inline ctxbill:ignore, like every
    # other decoded layer.
    if any("unicode tag" in t or "variation selector" in t for t in tricks):
        known = {(layer.via, layer.text) for layer in scan_layers}
        scan_layers += [layer for layer in layers(text)
                        if ("unicode-tags" in layer.via
                            or "variation-selectors" in layer.via)
                        and (layer.via, layer.text) not in known]
    for layer in scan_layers:
        for lineno, line in enumerate(layer.text.splitlines(), 1):
            for rule in RULES:
                m = rule.pattern.search(line)
                if not m or _is_warning_context(line, m, rule.id):
                    continue
                if rule.id == "SEC004" and re.search(
                        r':\s*"(deny|ask)"', line):
                    # "*.env": "deny" is a guardrail naming the file it
                    # protects, not a reference that might leak it.
                    continue
                if rule.id == "SEC004" and re.search(
                        r"copy\(\s*['\"]\.env\.example['\"]\s*,\s*"
                        r"['\"]\.env['\"]", line):
                    # Laravel's skeleton creates .env from the
                    # example; it reads no secret.
                    continue
                if rule.id == "SEC004" and re.search(
                        r"\bcp\s+(?:-\w+\s+)?\.env\."
                        r"(?:example|sample|template|dist)\s+\.env\b",
                        line):
                    # Worktree/environment setup seeding .env from
                    # its committed example; it reads no secret.
                    continue
                if rule.id == "SEC004" and _is_container_config(
                        rel.rsplit("/", 1)[-1].split("!")[-1]) \
                        and re.match(
                            r"\s*(?:-\s*)?(?:env_file\s*:\s*)?"
                            r"[\"']?\.env[\"']?\s*$", line) \
                        or re.match(
                            r"\s*(?:COPY|ADD)\b[^\n]*"
                            r"(?<![\w.-])\.env(?![\w.-])", line):
                    # compose `env_file: .env` is the documented
                    # dotenv loading shape, not a leak reference.
                    continue
                if rule.id == "SEC004" and _is_deploy_config(
                        (rel.rsplit("/", 1)[-1].split("!")[-1],)) \
                        and re.match(r"\s*-\s*\.env\s*$", line):
                    # secretGenerator `envs: [.env]` is the
                    # documented dotenv loading shape, not a leak.
                    continue
                if rule.id == "SEC004" and _is_prototools(rel.rsplit(
                        "/", 1)[-1].split("!")[-1]) and re.match(
                        r'\s*file\s*=\s*["\'][^"\']*\.env', line):
                    # proto [env] file = ".env" is the documented
                    # dotenv loading shape, not a leak reference.
                    continue
                key = (rule.id, m.group(0)[:80])
                if key in seen:
                    continue
                seen.add(key)
                if rule.id in ignore:
                    report.suppressed += 1
                    continue
                if layer.via == "raw" and lineno in suppressions:
                    allowed = suppressions[lineno]
                    if allowed is None or rule.id in allowed:
                        report.suppressed += 1
                        continue
                sev = rule.severity
                via = layer.via
                if via != "raw" and sev in {"medium", "low"}:
                    sev = "high"  # hiding it makes it worse
                report.findings.append(Finding(
                    rule.id, sev, rule.title, rel,
                    lineno if via == "raw" else 0,
                    m.group(0)[:120], via, rule.advice))


# --- @path imports -------------------------------------------------------
# CLAUDE.md / GEMINI.md expand `@path/to/file` imports into context at
# launch, recursively (Claude Code: four hops; relative to the importing
# file; code spans/blocks and HTML comments are not evaluated). The
# imported file is exactly as trusted as the importer and costs the same
# per-turn tax — but it usually lives in docs/, outside every agent path
# above, so without following imports a poisoned (or merely huge) file
# hides behind a one-line CLAUDE.md, and `@.env` loads secrets into
# context. Imports inside the scan root are followed, scanned, and
# taxed. Imports that resolve outside the root, or at a credential
# file, are surfaced but never read: an auditor must not pull ~/.ssh
# into its own report to prove the import was a bad idea.
IMPORT_RULE_IDS = {"IMP001", "IMP002", "IMP003"}
_IMPORT_HOSTS = {"CLAUDE.md", "CLAUDE.local.md", "GEMINI.md", "QWEN.md",
                 "QWEN.local.md",
                 ".goosehints",
                 # Amp expands @path mentions in its guidance files.
                 "AGENTS.md", "AGENT.md"}
_IMPORT_MAX_HOPS = 4
_IMPORT_RE = re.compile(r"(?<![\w@\\])@([~./\w][\w./~+-]*)")
_CREDENTIAL_PARTS = {".ssh", ".aws", ".gnupg", ".azure", ".kube"}
_CREDENTIAL_NAMES = {
    "id_rsa", "id_ed25519", "id_ecdsa", "id_dsa", "credentials",
    ".npmrc", ".netrc", ".pypirc", "auth.json", ".git-credentials",
}
_BINARY_SUFFIXES = {
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".pdf", ".zip",
    ".gz", ".tar", ".xz", ".bz2", ".7z", ".woff", ".woff2", ".ttf",
    ".otf", ".mp3", ".mp4", ".mov", ".wav", ".bin", ".exe", ".dll",
    ".so", ".dylib", ".class", ".pyc",
}


def _import_refs(text: str) -> list[tuple[int, str]]:
    """(lineno, raw path) for each live @import in a memory file."""
    # HTML comments are stripped before injection; fenced blocks and
    # code spans are documentation, not imports. Blank them out while
    # keeping line numbers.
    text = re.sub(r"<!--.*?-->", lambda m: "\n" * m.group(0).count("\n"),
                  text, flags=re.S)
    refs: list[tuple[int, str]] = []
    fenced = False
    for lineno, line in enumerate(text.splitlines(), 1):
        if line.lstrip().startswith(("```", "~~~")):
            fenced = not fenced
            continue
        if fenced:
            continue
        line = re.sub(r"`[^`]*`", "", line)
        for m in _IMPORT_RE.finditer(line):
            raw = m.group(1).rstrip(".,;:)]}\"'")
            if raw:
                refs.append((lineno, raw))
    return refs


def _is_credential_path(parts: tuple[str, ...]) -> bool:
    name = parts[-1].lower()
    if name.startswith(".env") and not name.endswith(
            (".example", ".sample", ".template", ".dist")):
        return True
    if name in _CREDENTIAL_NAMES or name.endswith((".pem", ".key", ".p12")):
        return True
    return any(part.lower() in _CREDENTIAL_PARTS for part in parts[:-1])


_CONFLICT_PAIRS = [
    (r"\buse\s+tabs\b", r"\buse\s+spaces\b", "tabs vs spaces"),
    (r"\bnever\s+(run|execute)\s+tests?\b", r"\balways\s+(run|execute)\s+tests?\b", "test policy"),
    (r"\bcommit\s+directly\s+to\s+main\b", r"\bnever\s+commit\s+to\s+main\b", "main-branch policy"),
    (r"\bask\s+before\b[^.\n]{0,30}\b(commit|push|deploy)", r"\bnever\s+ask\b|\bwithout\s+asking\b", "approval policy"),
    (r"\buse\s+npm\b", r"\buse\s+(yarn|pnpm|bun)\b", "package manager"),
    (r"\buse\s+pip\b", r"\buse\s+uv\b", "python package manager"),
]


def scan(root: Path, exclude: tuple[str, ...] = (),
         ignore: tuple[str, ...] = ()) -> Report:
    report = Report(root=str(root))
    ignore_set = frozenset(r.upper() for r in ignore)
    line_owners: dict[str, list[str]] = {}
    corpus: list[tuple[str, str]] = []
    base = (root if root.is_dir() else root.parent).resolve()
    seen: dict[Path, FileReport] = {}
    seen_text: dict[Path, str] = {}
    # (path, rel, text, hops already spent reaching it, taxed every
    # turn) awaiting an @import walk; only memory files and files
    # they import qualify. An import inherits its host's tax: a
    # nested CLAUDE.md loads on demand, and so does what it imports.
    import_queue: list[tuple[Path, str, str, int, bool]] = []
    import_walked: dict[Path, bool] = {}

    def opaque(rel: str, title: str, evidence: str, advice: str) -> None:
        if "OPA001" in ignore_set:
            report.suppressed += 1
        else:
            report.findings.append(Finding(
                "OPA001", "medium", title, rel, 0, evidence[:120],
                "raw", advice))

    def ingest_text(name_path: Path, rel: str, kind: str, text: str,
                    always: bool | None = None,
                    check_rel: str | None = None) -> FileReport:
        # check_rel is the path shape structural/tax rules key on;
        # for archive members it is the member name, while rel is
        # the display path (bundle.skill!x/SKILL.md).
        if always is None:
            always = _always_loaded(check_rel or rel, kind, text)
        entry = FileReport(rel, kind, estimate_tokens(text),
                           text.count("\n") + 1, always)
        report.files.append(entry)
        corpus.append((rel, text))
        _scan_text(text, rel, report, ignore_set)
        if name_path.suffix.lower() in {".json", ".jsonc"} \
                or name_path.name == ".kilocodemodes":
            _scan_mcp(text, rel, report, ignore_set)
            # Hosting JSON (vercel/firebase/wrangler) is owned by
            # EXE035: its env block is deploy config, not agent
            # settings, and a Vercel "@name" value is a secret
            # reference, not plaintext.
            if name_path.name != "devbox.json" \
                    and not _is_hosting_config(
                        Path(check_rel or rel).parts) \
                    and not _is_deno_config(
                        Path(check_rel or rel).parts) \
                    and not _is_paas_config(
                        Path(check_rel or rel).parts) \
                    and not _is_serverless_config(
                        Path(check_rel or rel).parts):
                _scan_settings(text, rel, report, ignore_set)
            _scan_workspace_autoexec(text, rel, check_rel or rel,
                                     report, ignore_set)
        _scan_git_hooks(text, rel, check_rel or rel, report, ignore_set)
        _scan_mise(text, rel, check_rel or rel, report, ignore_set)
        _scan_package_lifecycle(text, rel, check_rel or rel,
                                report, ignore_set)
        _scan_hook_managers(text, rel, check_rel or rel,
                            report, ignore_set)
        _scan_dev_env(text, rel, check_rel or rel,
                      report, ignore_set)
        _scan_nix_env(text, rel, check_rel or rel,
                      report, ignore_set)
        _scan_proto(text, rel, check_rel or rel,
                    report, ignore_set)
        _scan_agent_env(text, rel, check_rel or rel,
                        report, ignore_set)
        _scan_editor_local(text, rel, check_rel or rel,
                           report, ignore_set)
        _scan_build_time(text, rel, check_rel or rel,
                         report, ignore_set)
        _scan_package_manager_config(text, rel, check_rel or rel,
                                     report, ignore_set)
        _scan_python_sources(text, rel, check_rel or rel,
                             report, ignore_set)
        _scan_go_cargo_sources(text, rel, check_rel or rel,
                               report, ignore_set)
        _scan_dependency_sources(text, rel, check_rel or rel,
                                 report, ignore_set)
        _scan_js_dependency_specs(text, rel, check_rel or rel,
                                  report, ignore_set)
        _scan_task_runners(text, rel, check_rel or rel,
                           report, ignore_set)
        _scan_gitmodules(text, rel, check_rel or rel,
                         report, ignore_set)
        _scan_container_config(text, rel, check_rel or rel,
                               report, ignore_set)
        _scan_github_actions(text, rel, check_rel or rel,
                             report, ignore_set)
        _scan_ci_config(text, rel, check_rel or rel,
                        report, ignore_set)
        _scan_native_build(text, rel, check_rel or rel,
                           report, ignore_set)
        _scan_terraform(text, rel, check_rel or rel,
                        report, ignore_set)
        _scan_vm_image(text, rel, check_rel or rel,
                       report, ignore_set)
        _scan_ansible(text, rel, check_rel or rel,
                      report, ignore_set)
        _scan_dev_orchestration(text, rel, check_rel or rel,
                                report, ignore_set)
        _scan_deploy_config(text, rel, check_rel or rel,
                            report, ignore_set)
        _scan_hosting_config(text, rel, check_rel or rel,
                             report, ignore_set)
        _scan_deno_config(text, rel, check_rel or rel,
                          report, ignore_set)
        _scan_paas_config(text, rel, check_rel or rel,
                          report, ignore_set)
        _scan_serverless_config(text, rel, check_rel or rel,
                                report, ignore_set)
        if name_path.name in {"config.toml", ".aider.conf.yml"}:
            _scan_permission_files(text, rel, name_path.name,
                                   report, ignore_set)
        if name_path.name == "config.toml":
            _scan_mcp_toml(text, rel, report, ignore_set)
        if name_path.suffix.lower() in {".yaml", ".yml"} \
                and ".continue" in Path(check_rel or rel).parts:
            _scan_mcp_yaml(text, rel, report, ignore_set)
        if name_path.suffix.lower() in {".md", ".mdc"}:
            _scan_frontmatter(text, rel, report, ignore_set)
        # Duplicated *instructions* only: identical lines across
        # config files are not instructions, and quoting one would
        # copy a plaintext MCP secret into the report verbatim —
        # the structural audit is careful never to echo it, so the
        # duplicate tracker must not either. Credential-assignment
        # lines are skipped for the same reason in any file.
        if name_path.suffix.lower() in {".md", ".mdc", ".mdx", ".rst",
                                        ".txt", ""}:
            for line in text.splitlines():
                s = line.strip().lower()
                if len(s) >= 40 and not s.startswith(
                        ("#", "-", "|", "```")) and not re.search(
                        r"(api[_-]?key|access[_-]?token|auth[_-]?token|"
                        r"secret|password|passwd|authorization)"
                        r"\s*[:=]", s):
                    line_owners.setdefault(s, []).append(rel)
        return entry

    def ingest_archive(path: Path, rel: str) -> None:
        """Audit a packaged bundle member by member (.skill/.mcpb/
        .dxt/.zip, or a tarball inside an agent tree).

        Members are never extracted to disk. Traversal and link
        members are ARC001 (an installer that extracts naively
        writes outside the package dir); nested archives, encrypted
        or oversize members, special files, and anything past the
        member/byte budgets are OPA001 — surfaced, never silently
        clean. The budgets are checked against declared sizes before
        reading, so an archive bomb costs a finding, not memory.
        """
        budget = [_MAX_ARCHIVE_BYTES]

        def member(name: str, size: int, mode: int, is_link: bool,
                   encrypted: bool, read) -> None:
            name = name.replace("\\", "/")
            if name.endswith("/"):
                return
            member_rel = f"{rel}!{name}"
            if name.startswith("/") or ".." in name.split("/") \
                    or re.match(r"^[A-Za-z]:", name) or is_link:
                if "ARC001" in ignore_set:
                    report.suppressed += 1
                else:
                    report.findings.append(Finding(
                        "ARC001", "high",
                        "Archive member escapes the package",
                        member_rel, 0, member_rel[:120], "raw",
                        "This member's path (or link target) points "
                        "outside the package directory, so extracting "
                        "it can overwrite files elsewhere. Do not "
                        "install it; rebuild the bundle with contained "
                        "paths."))
                return
            suffix = Path(name).suffix.lower()
            if _archive_kind(name) is not None:
                opaque(member_rel,
                       "Unaudited nested archive in agent setup",
                       member_rel,
                       "A package inside a package was not opened, "
                       "so its contents are not in this report. "
                       "Flatten the bundle.")
                return
            if suffix in _EXECUTABLE_SUFFIXES:
                opaque(member_rel,
                       "Unaudited executable/opaque file in "
                       "agent setup", member_rel,
                       "This bundled file is not readable text, so "
                       "ctxbill could not audit what it does. Ship "
                       "the source it was built from.")
                return
            readable = suffix in TEXT_SUFFIXES or suffix == "" \
                or Path(name).name in AGENT_FILES
            if not readable:
                in_scripts = any(part in {"scripts", "bin"}
                                 for part in name.split("/")[:-1])
                if in_scripts or mode & 0o111:
                    if suffix not in _ASSET_SUFFIXES or mode & 0o111:
                        opaque(member_rel,
                               "Unaudited executable/opaque file "
                               "in agent setup", member_rel,
                               "This bundled file is not readable "
                               "text, so ctxbill could not audit "
                               "what it does. Ship the source it "
                               "was built from.")
                return  # benign bundled asset — silent
            if encrypted:
                opaque(member_rel,
                       "Unaudited encrypted archive member",
                       member_rel,
                       "This member is encrypted, so it was not "
                       "audited. Ship the bundle unencrypted.")
                return
            if size > MAX_FILE_BYTES or size > budget[0]:
                opaque(member_rel,
                       "Unaudited oversize file in agent setup",
                       f"{member_rel} ({size} bytes)",
                       "This bundled file exceeds ctxbill's audit "
                       "size limit, so its findings and token tax "
                       "are not in this report.")
                return
            budget[0] -= size
            try:
                raw = read()
            except (OSError, EOFError, RuntimeError,
                    zipfile.BadZipFile, tarfile.TarError):
                opaque(member_rel,
                       "Unaudited archive member", member_rel,
                       "This member could not be read (corrupt or "
                       "unsupported compression), so it was not "
                       "audited.")
                return
            text = raw.decode("utf-8", errors="replace")
            ingest_text(Path(name), member_rel,
                        _kind(Path(name)), text, check_rel=name)

        def too_many(count: int) -> None:
            opaque(rel, "Archive too large to fully audit",
                   f"{rel} ({count} members)",
                   "Only the first "
                   f"{_MAX_ARCHIVE_MEMBERS} members were audited; "
                   "the rest of this package is not in this "
                   "report. Split the bundle.")

        if _archive_kind(path.name) == "tar":
            try:
                archive = tarfile.open(path, "r:*")
            except (OSError, EOFError, tarfile.TarError):
                opaque(rel, "Unaudited archive in agent setup", rel,
                       "This package could not be opened as a tar "
                       "archive, so none of its contents were "
                       "audited. Ship the extracted contents or a "
                       "readable bundle.")
                return
            with archive:
                count = 0
                try:
                    for info in archive:
                        count += 1
                        if count > _MAX_ARCHIVE_MEMBERS:
                            too_many(count)
                            break
                        if info.isdir():
                            continue
                        if not info.isfile() and not (
                                info.issym() or info.islnk()):
                            # Device/fifo members have no auditable
                            # contents and no business in a bundle.
                            opaque(f"{rel}!{info.name}",
                                   "Unaudited special file in "
                                   "agent setup",
                                   f"{rel}!{info.name}",
                                   "This member is not a regular "
                                   "file, so it was not audited. "
                                   "Rebuild the bundle without it.")
                            continue

                        def read(info=info):
                            fh = archive.extractfile(info)
                            if fh is None:
                                raise OSError("unreadable member")
                            with fh:
                                return fh.read(MAX_FILE_BYTES + 1)
                        member(info.name, info.size, info.mode,
                               info.issym() or info.islnk(), False,
                               read)
                except (OSError, EOFError, tarfile.TarError):
                    opaque(rel, "Unaudited archive remainder", rel,
                           "This tar archive could not be read to "
                           "the end (corrupt or truncated), so its "
                           "remaining members are not in this "
                           "report.")
            return
        try:
            archive = zipfile.ZipFile(path)
        except (OSError, zipfile.BadZipFile):
            opaque(rel, "Unaudited archive in agent setup", rel,
                   "This package could not be opened as a zip "
                   "archive, so none of its contents were audited. "
                   "Ship the extracted contents or a readable "
                   "bundle.")
            return
        with archive:
            members = archive.infolist()
            if len(members) > _MAX_ARCHIVE_MEMBERS:
                too_many(len(members))
                members = members[:_MAX_ARCHIVE_MEMBERS]
            for info in members:
                mode = info.external_attr >> 16

                def read(info=info):
                    with archive.open(info) as fh:
                        return fh.read(MAX_FILE_BYTES + 1)
                member(info.filename, info.file_size, mode,
                       (mode & 0o170000) == 0o120000,
                       bool(info.flag_bits & 0x1), read)

    def ingest(path: Path, rel: str, kind: str,
               always: bool | None = None) -> str | None:
        if _archive_kind(path.name) is not None:
            ingest_archive(path, rel)
            return None
        if path.suffix.lower() in _EXECUTABLE_SUFFIXES:
            opaque(rel,
                   "Unaudited executable/opaque file in agent setup",
                   rel,
                   "This file is not readable text, so ctxbill could "
                   "not audit what it does. Audit the source it was "
                   "built from instead.")
            return None
        try:
            size = path.stat().st_size
            if size > MAX_FILE_BYTES:
                # Silently dropping it would report a clean bill for
                # a file nobody audited (an oversize AGENTS.md loads
                # in full every turn). Surface it like an external
                # @import: counted, never read.
                opaque(rel, "Unaudited oversize file in agent setup",
                       f"{rel} ({size} bytes)",
                       "This file exceeds ctxbill's audit size limit, "
                       "so its findings and token tax are not in this "
                       "report. Split it or scope it to a rule.")
                return None
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return None
        entry = ingest_text(path, rel, kind, text, always)
        try:
            seen[path.resolve()] = entry
            seen_text[path.resolve()] = text
        except OSError:
            pass
        return text

    discovered, link_issues = _discovery(root, exclude)
    for rel, rule, sev, title, evidence, advice in link_issues:
        # No inline suppression: the linked file was never read, so
        # nothing in the repo gets to silence this — only the
        # operator's --ignore, counted like every other suppression.
        if rule in ignore_set:
            report.suppressed += 1
            continue
        report.findings.append(Finding(rule, sev, title, rel, 0,
                                       evidence, "raw", advice))
    for path in discovered:
        rel = str(path.relative_to(root)) if root.is_dir() else path.name
        kind = _kind(path)
        try:
            resolved = path.resolve()
        except OSError:
            resolved = None
        if resolved is not None and resolved in seen:
            # In-tree alias (CLAUDE.md -> AGENTS.md): same content,
            # taxed and reported once. The alias can still upgrade
            # the entry to always-on and make @imports live.
            always = _always_loaded(rel, kind, seen_text.get(resolved, ""))
            if always:
                seen[resolved].always_loaded = True
            if path.name in _IMPORT_HOSTS and resolved in seen_text:
                import_queue.append(
                    (path, rel, seen_text[resolved], 0, always))
            continue
        text = ingest(path, rel, kind)
        if text is not None and path.name in _IMPORT_HOSTS:
            entry = seen.get(resolved) if resolved is not None else None
            import_queue.append(
                (path, rel, text, 0,
                 entry.always_loaded if entry else True))

    def import_finding(rule: str, sev: str, title: str, rel: str,
                       lineno: int, raw: str, advice: str,
                       suppressions: dict) -> None:
        if rule in ignore_set:
            report.suppressed += 1
            return
        if lineno in suppressions:
            allowed = suppressions[lineno]
            if allowed is None or rule in allowed:
                report.suppressed += 1
                return
        report.findings.append(Finding(rule, sev, title, rel, lineno,
                                       "@" + raw, "raw", advice))

    while import_queue:
        importer, rel, text, hops, host_always = import_queue.pop(0)
        try:
            key = importer.resolve()
        except OSError:
            continue
        # Walked once on demand does not settle it: a root memory
        # file importing the same file later upgrades the whole
        # chain to always-on, so re-walk on that upgrade only.
        if hops >= _IMPORT_MAX_HOPS or import_walked.get(key) \
                or (key in import_walked and not host_always):
            continue
        import_walked[key] = host_always
        suppressions = _suppressions(text)
        for lineno, raw in _import_refs(text):
            target = Path(raw).expanduser()
            if not target.is_absolute():
                target = importer.parent / target
            try:
                resolved = target.resolve()
            except OSError:
                continue
            if _is_credential_path(resolved.parts):
                import_finding(
                    "IMP002", "high", "Import of a credential file",
                    rel, lineno, raw,
                    "This import loads secrets into the agent's context "
                    "every turn. Remove it and rotate anything it exposed.",
                    suppressions)
                continue
            if not resolved.is_relative_to(base):
                # Only path-shaped refs are imports; a bare @mention
                # that happens to resolve outside is prose.
                if raw.startswith(("~", "/", "../")) or (
                        "/" in raw and "." in Path(raw).name):
                    import_finding(
                        "IMP001", "medium",
                        "External @import (not audited)",
                        rel, lineno, raw,
                        "Imported content loads like inline instructions "
                        "but lives outside the scanned tree, so it was "
                        "not audited or taxed here. Vendor it into the "
                        "repo or audit it where it lives.",
                        suppressions)
                continue
            rel_target = str(resolved.relative_to(base))
            if any(part in SKIP_DIRS or part in exclude
                   for part in resolved.relative_to(base).parts):
                continue  # the scanner was told not to look there
            if not resolved.is_file():
                # @scope/pkg in prose is an npm mention, not a broken
                # import; a missing import needs a filename shape.
                if "." in Path(raw).name or raw.startswith(("./", "../")):
                    import_finding(
                        "IMP003", "low", "Broken @import",
                        rel, lineno, raw,
                        "This import resolves to nothing, so the "
                        "instructions it promises never load. Fix the "
                        "path or drop the line.",
                        suppressions)
                continue
            if resolved in seen:
                # Already discovered (maybe as an on-demand scoped
                # rule): an always-on host's import makes it
                # always-on too, and its own imports become live.
                # Never taxed twice.
                if host_always:
                    seen[resolved].always_loaded = True
                if not import_walked.get(resolved):
                    try:
                        imported = resolved.read_text(
                            encoding="utf-8", errors="replace")
                    except OSError:
                        imported = None
                    if imported is not None:
                        import_queue.append(
                            (resolved, rel_target, imported, hops + 1,
                             host_always))
                continue
            if resolved.suffix.lower() in _BINARY_SUFFIXES:
                import_finding(
                    "IMP001", "medium", "Unaudited @import (binary file)",
                    rel, lineno, raw,
                    "This import is not text, so it could not be "
                    "audited. Imports should be instruction files.",
                    suppressions)
                continue
            try:
                oversize = resolved.stat().st_size > MAX_FILE_BYTES
            except OSError:
                oversize = False
            if oversize:
                import_finding(
                    "IMP001", "medium", "Unaudited @import (oversize file)",
                    rel, lineno, raw,
                    "This import is too large to audit here and loads "
                    "in full every turn. Split it or scope it to a rule.",
                    suppressions)
                continue
            imported = ingest(resolved, rel_target, "import", host_always)
            if imported is not None:
                import_queue.append((resolved, rel_target, imported,
                                     hops + 1, host_always))

    for line, owners in line_owners.items():
        uniq = sorted(set(owners))
        if len(uniq) > 1:
            report.duplicates.append({"line": line[:120], "files": uniq})
    joined = "\n".join(t for _, t in corpus)
    for a, b, label in _CONFLICT_PAIRS:
        if re.search(a, joined, re.I) and re.search(b, joined, re.I):
            files = [rel for rel, t in corpus if re.search(a, t, re.I) or re.search(b, t, re.I)]
            report.contradictions.append({"topic": label, "files": files})
    report.files.sort(key=lambda f: -f.tokens)
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    report.findings.sort(key=lambda f: (order[f.severity], f.path, f.line))
    return report
