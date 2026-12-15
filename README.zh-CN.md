# policywhy

**面向 Claude Code、Codex CLI 与 Cursor 的只读权限与 Hook 溯源解释器、23 类静默陷阱审计器、声明式 Hook 回归套件、跨端迁移对照与 GitHub Action。**

[![CI](https://github.com/xudukongju/policywhy/actions/workflows/ci.yml/badge.svg)](https://github.com/xudukongju/policywhy/actions/workflows/ci.yml)
[![Node >=20](https://img.shields.io/badge/node-%3E%3D20-brightgreen.svg)](https://nodejs.org)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](./LICENSE)

[English](./README.md) · [简体中文](./README.zh-CN.md)

---

当你同时使用 Claude Code、Codex CLI 和 Cursor 时，每一家的多层配置文件、优先级顺序与静默失效规则各不相同：`.claude/settings.json` 里按直觉写下的 `Write(.env)` deny 在运行时**永不匹配**；`PreToolUse` Hook 返回的 `permissionDecision: "ask"` 在 `bypassPermissions` 模式下会被**静默折叠为放行**（`anthropics/claude-code#77212`）；`Read(.env)` deny 仍可被 `Bash(cd /repo && cat .env)` 跨工具绕过；`sandbox.filesystem.allowWrite: [".git/hooks"]` 会被内置 `denyWithinAllow` 静默覆盖（`#61909`）；未标记信任的仓库 `.codex/` 整层失效；`approval_policy = "never"` 叠加 `sandbox_mode = "danger-full-access"` 会彻底撤掉安全边界（`openai/codex#59060`）。

`policywhy` 只读解析三端本地配置层与 MCP 端点，按引号与转义安全边界拆分复合 Shell 命令，精准定位**最终生效与被静默跳过的 `file:line`**，扫描 **23 类高频静默陷阱** 与 **11 项高危动作探针矩阵**，提供声明式 **Hook 回归测试套件（`hook-suite`）**、跨工具 **策略迁移对照表（`migrate`）**、**最小权限基线生成（`baseline`）** 与 **GitHub Marketplace Action（`action.yml`）**。

零运行时依赖 · 纯 Node.js（`>=20`）· 默认纯只读。

<p align="center">
  <img src="https://raw.githubusercontent.com/xudukongju/policywhy/main/docs/preview-light.png" alt="policywhy v0.2.0 审计总览与三端高危动作防护矩阵" width="100%" />
</p>

<p align="center">
  <img src="https://raw.githubusercontent.com/xudukongju/policywhy/main/docs/preview-why.png" alt="policywhy v0.2.0 Why 解释器三端并排溯源 Write(.env)" width="100%" />
</p>

---

## 60 秒上手

无需任何真实配置，直接用内置临时沙盒体验核心能力（绝不触碰你本机的真实 Agent 配置）：

```bash
# 1. 60 秒跑出高对比红绿 Hook 回归矩阵（直观对比 bypassPermissions 下 ask 静默放行 vs deny 稳健拦截）
npx policywhy hook-suite --demo

# 2. 启动仅监听 127.0.0.1 的本地 Web 工作台（演示沙盒）
npx policywhy ui --demo

# 3. 审计当前项目仓库（终端文本、JSON 或 GitHub Step Summary 安全 Markdown）
npx policywhy audit .
npx policywhy audit --demo --format md

# 4. 追问具体动作在三端为何放行、弹窗、拦截或被静默跳过
npx policywhy why "Write(.env)" --demo
npx policywhy why "Bash(cd /repo && cat .env)" --demo

# 5. 跨工具策略迁移对照表与最小权限基线（默认纯只读输出到 stdout）
npx policywhy migrate --demo --from claude --to codex
npx policywhy baseline --target claude --profile standard-dev
```

---

## 声明式 Hook 回归套件（`hook-suite`）

把 `PreToolUse` / `beforeShellExecution` 守卫与权限规则纳入自动化回归测试，全部通过返回退出码 `0`，任意断言失败返回 `1`，可直接接入 CI 门禁：

```bash
# 默认安全仿真模式（绝不执行 Hook 脚本）
npx policywhy hook-suite ./policywhy-hooks.json --cwd .

# 显式传入 --run 在脱敏沙盒中执行项目级已注册的匹配安全 Hook
# 安全提示：--run 仅限在可信仓库启用，严禁在不可信 PR 中开启 hook-suite-run
npx policywhy hook-suite ./policywhy-hooks.json --cwd . --run

# 输出适配 GitHub Step Summary / PR 评论的安全 Markdown 矩阵
npx policywhy hook-suite --demo --format md
```

---

## 跨工具迁移对照与最小权限基线

```bash
# 逐条输出 lossless（无损）/ degraded（语义降级）/ untranslatable（目标无等价能力）对照表与目标草稿
npx policywhy migrate --from claude --to codex .
npx policywhy migrate --from claude --to cursor . --format md

# 生成开箱即用的最小权限安全基线（默认只输出到 stdout，支持别名 standard / strict）
npx policywhy baseline --target claude --profile safe-readonly
npx policywhy baseline --target codex --profile standard-dev
npx policywhy baseline --target all --profile ci-strict --format md

# 显式传入 --out 写入新草稿文件（原子 wx 拒覆盖已有文件，拒绝符号链接、路径穿越与 .claude/.codex/.cursor 写入）
npx policywhy baseline --target claude --profile standard-dev --out ./policy-draft.json
```

> **平台原生能力缺口提示**：Codex CLI 的 `sandbox_mode = "read-only"` 仅限制写入、不阻止读取工作区内的 `.env` 等文件（请勿将生产密钥留在仓内）；Cursor `.cursor/cli.json` 仅有 `deny` / `allow`（无 `ask` 分桶），且 `.cursorignore` 不约束终端 `Shell` 与 MCP 工具。

---

## GitHub Actions 集成（`action.yml`）

在 CI 中直接接入 `policywhy` 策略审计与 Hook 回归门禁，自动写入安全转义的 `$GITHUB_STEP_SUMMARY`：

```yaml
name: Agent Policy Audit
on: [pull_request]

permissions:
  contents: read

jobs:
  policywhy:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
        with:
          node-version: 20
      - id: audit
        uses: xudukongju/policywhy@v0.2.0
        with:
          path: '.'
          fail-on: 'high'
          hook-suite: './policywhy-hooks.json'
          step-summary: 'true'
```

暴露输出：`findings-count`、`critical-count`、`high-count`、`hook-suite-passed`、`hook-suite-failed`、`exit-code`。所有输入均经 `env:` 传入 `src/action-runner.mjs`，杜绝 bash 命令拼接注入。

---

## 覆盖的 23 类静默陷阱

| 编号 | 目标端 | 静默陷阱说明 |
| --- | --- | --- |
| `CC-001` | Claude Code | 死路径规则 `Write(path)`、`Glob(path)`、`Grep(path)`（参数非 `*`）：配置可解析但运行时永不匹配，应改用 `Edit(path)` / `Read(path)` |
| `CC-002` | Claude Code | `mcp__server__tool(...)` 带非法括号后缀导致规则被静默跳过 |
| `CC-003` | Claude Code | 目录路径规则缺少 `/**` 导致子目录文件未被覆盖 |
| `CC-004` | Claude Code | 共享 `.claude/settings.json` 包含绑定个人机器的绝对家目录路径（`#91270`） |
| `CC-005` | Claude Code | 过宽的 allow 规则（如裸 `Bash` / `Bash(*)` / `Edit` / `Write` / `Read`）、`defaultMode: "bypassPermissions"` 或未配 `disableAutoMode` 的 `defaultMode: "auto"` |
| `CC-006` | Claude Code | 被更高优先级层或更早 `deny > ask > allow` 规则遮蔽（shadowed）的冗余/失效规则 |
| `CC-007` | Claude Code | `PreToolUse` Hook 缺少 `onFailure: "block"`（崩溃或超时时 fail-open 放行），或脚本缺失/不可执行 |
| `CC-008` | Claude Code | Hook 脚本标准输出 JSON 结构或 `hookSpecificOutput` 嵌套字段误用 |
| `CC-009` | Claude Code | 敏感文件 `Read`/`Edit` deny 被 `Bash` 跨工具绕过（`#87971`、`#16561`） |
| `CC-010` | Claude Code | 跨平台 / Git Bash 路径与复合 `cd` 隐患（单斜杠 `/`、Windows 盘符/反斜杠，或 `Bash(cd *)` 与 `Read` deny 共存；`#91650`） |
| `CC-011` | Claude Code | `defaultMode: "bypassPermissions"` 下 `PreToolUse` / `PermissionRequest` 返回 `permissionDecision: "ask"` 被静默折叠为放行，而 `deny` 仍有效（`#77212`） |
| `CC-012` | Claude Code | 宽泛 `permissions.allow` 或 `PreToolUse` `allow` Hook 叠加绕沙箱配置（`dangerouslyDisableSandbox`、`sandbox.enabled: false`、`allowUnsandboxedCommands: true` 或宽泛 `excludedCommands`；`#51798`） |
| `CC-013` | Claude Code | `sandbox.filesystem.allowWrite` 与显式 `denyWithinAllow`/`denyWrite` 或 `.git/hooks` 等内置受保护路径冲突失效（`#61909`） |
| `CDX-001` | Codex CLI | 项目级 `.codex/config.toml` 或 `.codex/rules/*.rules` 因未配置 `trust_level = "trusted"` 而被静默忽略 |
| `CDX-002` | Codex CLI | `approval_policy = "never"` 叠加 `sandbox_mode = "danger-full-access"` 同时关闭审批与系统沙盒（对应 `openai/codex#59060`，附 `relatedIds: ["CDX-005"]` 不重复计数） |
| `CDX-003` | Codex CLI | `.codex/rules/*.rules` 中内联 `match`/`not_match` 自测失败、空 `prefix_rule(pattern=[])` 或被更严规则遮蔽的死规则 |
| `CDX-004` | Codex CLI | TOML 语法错误（重复键/重复表）导致 Codex 运行时拒绝整份 `config.toml` |
| `CDX-005` | Codex CLI | 仓库 `.codex/config.toml` 声明了高危 `never + danger-full-access`（CI 无本机信任表时仍可检出）、单独 `sandbox_mode = "danger-full-access"` 或 `never + workspace-write + network_access = true`（`openai/codex#59060`） |
| `CUR-001` | Cursor | `.cursor/hooks.json` 误用 Claude 的 PascalCase 事件名（如 `PreToolUse`），被 Cursor 静默忽略（需改为 camelCase） |
| `CUR-002` | Cursor | 过宽短子串 Hook matcher、安全 Hook 缺少 `failClosed: true`，或 `.cursorindexingignore` 误用于敏感文件 |
| `CUR-003` | Cursor | 敏感文件 `Read(...)` deny 或 `.cursorignore` 被 `Shell` 跨工具绕过 |
| `MCP-001` | Claude / Codex / Cursor | 通配 MCP 工具放行（`mcp__*`、`mcp__<server>__*`、`Mcp(*)`）或远端明文 HTTP / 未鉴权 MCP Server URL（自动放行 `127.0.0.1` / `localhost` / `[::1]` 本地回环，严禁输出任何真实密钥值） |
| `CROSS-001` | 跨端断层 | 11 项高危动作探针在三端防护不一致 |

---

## 命令行参考

```bash
policywhy [ui] [dir] [options]                 # 启动本地 127.0.0.1 交互工作台（默认端口 4319）
policywhy audit|scan [dir] [options]           # 审计配置层、23 类静默陷阱、MCP 端点与 11 探针矩阵
policywhy why <action> [dir] [options]         # 逐端溯源命中与跳过规则（精确到 file:line）
policywhy hook-test [dir] [options]            # 预览 2026 官方 Hook 输入载荷（加 --run 沙盒干跑）
policywhy hook-suite [suite.json] [options]    # 声明式 Hook 回归套件（--demo 60 秒红绿矩阵）
policywhy migrate --from A --to B [options]    # 只读跨工具迁移对照表（lossless / degraded / untranslatable）
policywhy baseline [options]                   # 最小权限安全基线生成（默认输出到 stdout）
policywhy report [dir] --out <file>            # 导出脱敏、零脚本、自带 CSP 的单文件 HTML 报告
```

---

## 安全与隐私边界

- **默认严格只读、零外联**：`audit`、`why`、`migrate`、`ui` 以及默认 `baseline` / `hook-test` / `hook-suite` 绝不修改用户配置、默认零 Hook 执行、零外网请求。（只读 `audit` 在检测共享 `.claude/settings.json` 是否被 Git 追踪时会调用固定参数的 `git ls-files`。）
- **统一原子防覆盖写入**：`baseline --out`、`report --out` 与 Action `report-out` 共用安全写入器：原子 `wx`（`O_CREAT | O_EXCL`）拒绝覆盖已有文件，逐级检查至根目录防符号链接穿越，拒绝 `..`、UNC 与尾点/空格别名，严禁写入 `.claude/`、`.codex/`、`.cursor/`；Action `report-out` 额外限定在工作区目录内。
- **`--run` 信任边界**：`hook-test --run` 与 `hook-suite --run` 在脱敏环境变量与超时上限下通过 `shell: true` 真实执行本地命令 Hook；`hook-suite --run` 仅允许执行项目级且匹配事件与 matcher 的安全 Hook，仅限可信仓库使用，不可在不可信 PR 中开启。
- **绝不泄露密钥**：MCP 扫描在读取瞬间剥离 URL userinfo、整段 query（`?[REDACTED]`）与鉴权 Header 值；TOML 解析错误仅报错误类别与行列号，不透传原始 token。
- **回环防护与上下文防注入**：Web UI 严格绑定 `127.0.0.1` 并校验 `Host` / `Origin` / `Sec-Fetch-Site` 与 `crypto.timingSafeEqual` CSRF Token；离线 HTML 报告零 `<script>` 且内嵌 `default-src 'none'` CSP；`--format md` 严格区分普通文本转义与 GFM code span（代码段保留原始 `&&` 且动态反引号围栏）；`action.yml` 经 `env:` 隔离输入并仅向 runner stdout 输出简洁可信计数。

---

## 已知边界（v0.2.0）

- 仅做本地磁盘配置静态解析与受控本地命令 Hook 干跑，不挂载运行中的 Agent 会话，不读取未落盘的云端/MDM 策略。
- 文件权限规则中的 `!` 否定排除（carve-out）暂未求值。
- `hook-test --run` 与 `hook-suite --run` 仅干跑本地 `command` 类型 Hook（HTTP / prompt 型 Hook 仅做清单展示，不发网络请求），且 `--run` 仅限可信仓库。
- `hook-suite` 未传 `--run` 时默认继承工作区生效权限模式（显式指定 `mode` 时独立标注覆盖），条件式或无法静态判定的脚本一律返回 `unknown`（绝不给安全断言假绿）。
- 含嵌套量词或反向引用的危险 matcher 正则会被安全闸门保守跳过并标记为 `regexUnsafe`。
- npm 自动发版（`.github/workflows/publish-npm.yml`）由 GitHub Release `published` 或手动 `workflow_dispatch` 经 OIDC Trusted Publishing 触发。

---

## 协议

[MIT](./LICENSE) © 2026 xudukongju
