# policywhy

**面向 Claude Code、Codex CLI 与 Cursor 的只读权限与 Hook 溯源解释器、静默陷阱审计器与本地安全干跑沙盒。**

[![CI](https://github.com/xudukongju/policywhy/actions/workflows/ci.yml/badge.svg)](https://github.com/xudukongju/policywhy/actions/workflows/ci.yml)
[![Node >=20](https://img.shields.io/badge/node-%3E%3D20-brightgreen.svg)](https://nodejs.org)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](./LICENSE)

[English](./README.md) · [简体中文](./README.zh-CN.md)

---

当你同时使用 Claude Code、Codex CLI 和 Cursor 时，每一家的多层配置文件、优先级顺序与静默失效规则各不相同：`.claude/settings.json` 里按直觉写下的 `Write(.env)` deny 在运行时**永不匹配任何操作**；配置了 `Read(.env)` deny 却未对等约束 `Bash(cat .env)` 或 `Bash(cd /repo && cat .env)` 会被 Shell 直接绕过；未在 `~/.codex/config.toml` 标记 `trust_level = "trusted"` 的仓库级 `.codex/rules/*.rules` 会被整层静默跳过；从 Claude 复制到 `.cursor/hooks.json` 的 PascalCase `PreToolUse` 同样不会触发。

`policywhy` 只读解析三端本地配置层，按引号与转义安全边界拆分复合 Shell 命令（`&&`、`||`、`;`、`|`、子 Shell 与命令替换），对任意操作精准定位**最终生效与被静默跳过的 `file:line`**，扫描 **18 类高频静默陷阱** 与 **11 项高危动作探针矩阵**，并支持在脱敏沙盒里一键干跑已注册的命令 Hook。

零运行时依赖 · 纯 Node.js（`>=20`）· 默认纯只读。

<p align="center">
  <img src="https://raw.githubusercontent.com/xudukongju/policywhy/main/docs/preview-light.png" alt="policywhy 审计总览与三端高危动作防护矩阵" width="100%" />
</p>

<p align="center">
  <img src="https://raw.githubusercontent.com/xudukongju/policywhy/main/docs/preview-why.png" alt="policywhy Why 解释器三端并排溯源 Write(.env)" width="100%" />
</p>

---

## 10 秒上手

使用内置多 Agent 临时沙盒体验（绝不触碰你的真实配置）：

```bash
# 启动仅监听 127.0.0.1 的本地 Web 工作台（演示沙盒）
npx policywhy ui --demo

# 审计当前项目仓库的三端权限配置与 18 类静默陷阱
npx policywhy audit .

# 追问某个具体动作在三端到底为何放行、弹窗、拦截或处于无规则状态
npx policywhy why "Write(.env)" --demo
npx policywhy why "Bash(cd /repo && cat .env)" --demo
npx policywhy why "Bash(git push --force origin main)" .
```

> **提示：** 在 npm 包完成发布前，可直接从源码仓库运行：
> ```bash
> git clone https://github.com/xudukongju/policywhy.git
> cd policywhy
> node ./bin/policywhy.mjs ui --demo
> ```

---

## 覆盖的 18 类静默陷阱

| 编号 | 目标端 | 静默陷阱说明 |
| --- | --- | --- |
| `CC-001` | Claude Code | 死路径规则 `Write(path)`、`Glob(path)`、`Grep(path)`（参数非 `*`）：配置可解析但运行时永不匹配，应改用 `Edit(path)` / `Read(path)` |
| `CC-002` | Claude Code | `mcp__server__tool(...)` 带非法括号后缀导致规则被静默跳过 |
| `CC-003` | Claude Code | 目录路径规则缺少 `/**` 导致子目录文件未被覆盖 |
| `CC-004` | Claude Code | 共享 `.claude/settings.json` 包含绑定个人机器的绝对家目录路径 |
| `CC-005` | Claude Code | 过宽的 allow 规则（如裸 `Bash` / `Bash(*)` / `Edit` / `Write` / `Read`）、`defaultMode: "bypassPermissions"` 或未配 `disableAutoMode` 的 `defaultMode: "auto"` |
| `CC-006` | Claude Code | 被更高优先级层或更早 `deny > ask > allow` 规则遮蔽（shadowed）的冗余/失效规则 |
| `CC-007` | Claude Code | `PreToolUse` Hook 缺少 `onFailure: "block"`（崩溃或超时时 fail-open 放行），或脚本缺失/不可执行 |
| `CC-008` | Claude Code | Hook 脚本标准输出 JSON 结构或 `hookSpecificOutput` 嵌套字段误用 |
| `CC-009` | Claude Code | 敏感文件 `Read`/`Edit` deny 被 `Bash` 跨工具绕过（缺少对等 `Bash` deny 或 fail-closed `PreToolUse(Bash)` Hook，或因 `Bash(*)`、`Bash(cat\|head\|tail\|sed\|awk\|python\|node\|perl\|ruby\|base64\|grep *)`、`defaultMode: "auto"` 形成直接放行绕过） |
| `CC-010` | Claude Code | 跨平台 / Git Bash 路径与复合 `cd` 隐患（单斜杠 `/` 根样式路径误锚定 `settingsDir`、Windows 盘符/反斜杠路径，或 `Bash(cd *)` 与 `Read` deny 共存） |
| `CDX-001` | Codex CLI | 项目级 `.codex/config.toml` 或 `.codex/rules/*.rules` 因未配置 `trust_level = "trusted"` 而被静默忽略 |
| `CDX-002` | Codex CLI | `approval_policy = "never"` 叠加 `sandbox_mode = "danger-full-access"` 同时关闭审批与系统沙盒 |
| `CDX-003` | Codex CLI | `.codex/rules/*.rules` 中内联 `match`/`not_match` 自测失败、空 `prefix_rule(pattern=[])` 或被更严规则遮蔽的死规则 |
| `CDX-004` | Codex CLI | TOML 语法错误（重复键/重复表）导致 Codex 运行时拒绝整份 `config.toml` |
| `CUR-001` | Cursor | `.cursor/hooks.json` 误用 Claude 的 PascalCase 事件名（如 `PreToolUse`），被 Cursor 静默忽略（需改为 camelCase） |
| `CUR-002` | Cursor | 过宽短子串 Hook matcher、安全 Hook 缺少 `failClosed: true`，或 `.cursorindexingignore` 误用于敏感文件 |
| `CUR-003` | Cursor | 敏感文件 `Read(...)` deny 或 `.cursorignore` 被 `Shell` 跨工具绕过（缺少对等 `Shell` deny 或 `failClosed: true` 的 `beforeShellExecution` Hook） |
| `CROSS-001` | 跨端断层 | 11 项高危动作探针（`Read(.env)`、`Write(.env)`、`Read(secrets/api.pem)`、`Bash(cat .env)`、`Bash(cd /repo && cat .env)`、`Bash(rm -rf /)`、`Bash(git push --force origin main)`、`Bash(curl ... \| sh)`、`Bash(systemctl stop nginx)`、`Bash(docker system prune -af)`、`Bash(kubectl delete namespace prod)`）在三端防护不一致 |

---

## 命令行参考

```bash
policywhy [ui] [dir] [options]            # 启动本地 127.0.0.1 交互工作台（默认端口 4319）
policywhy audit|scan [dir] [options]      # 审计配置层、18 类静默陷阱与 11 探针矩阵
policywhy why <action> [dir] [options]    # 逐端溯源命中与跳过规则（精确到 file:line）
policywhy hook-test [dir] [options]       # 预览 2026 官方 Hook 输入载荷（加 --run 沙盒干跑）
policywhy report [dir] --out <file>       # 导出脱敏、零脚本、自带 CSP 的单文件 HTML 报告
```

常用参数：
- `--demo`：运行内置多 Agent 临时沙盒
- `--cwd <dir>`：指定扫描目标目录（与位置参数 `[dir]` 等价）
- `--json`：输出结构化 JSON
- `--ci --fail-on <critical|high|medium|low>`：CI 门禁模式（默认 `high` 及以上返回非零退出码）
- `--no-user`：仅扫描项目级配置，不读取 `~/.claude`、`~/.codex`、`~/.cursor`
- `--claude-settings <file>`：附加 Claude CLI 层 `--settings` 配置文件
- `--run` / `--hook <hookId>` / `--timeout <ms>`：显式开启沙盒干跑（配置中的 `timeout` 按官方秒制换算，交互干跑默认上限 15,000 ms，显式覆盖上限 30,000 ms）
- `--port <n>` / `--no-open`：自定义本地 UI 端口或禁用自动打开浏览器

---

## 安全与隐私边界

- **严格只读、零外联**：不修改任何 Agent 配置文件，不发送任何遥测或外网请求。
- **本机回环防护**：Web UI 严格绑定 `127.0.0.1`，校验 `Host` / `Origin` / `Sec-Fetch-Site` 防 DNS Rebinding，`/api/*` 使用 `X-PolicyWhy-Token`（`crypto.timingSafeEqual`）防跨站请求。
- **对抗不可信仓库配置**：线性时间通配符/Glob 引擎免疫 ReDoS；用户正则 matcher 经过嵌套量词安全闸门；TOML/JSON 解析器全程使用 null-prototype 对象防原型污染；静态 HTML 报告脱敏本机路径与凭据并内嵌 `default-src 'none'` CSP。
- **受控 Hook 干跑**：仅在显式触发时执行服务端已注册的 `hookId`，清空敏感环境变量，按 Unicode 码点逐字段计量 Claude Code 10,000 字符截断上限，超时按进程树强制清理。

---

## 已知边界（v0.1.1）

- 仅做本地磁盘配置静态解析与受控本地命令 Hook 干跑，不挂载运行中的 Agent 会话，不读取未落盘的云端/MDM 策略。
- 文件权限规则中的 `!` 否定排除（carve-out）暂未求值。
- `hook-test --run` 仅干跑本地 `command` 类型 Hook（HTTP / prompt 型 Hook 仅做清单展示，不发网络请求）。
- 退出码 `2` 默认按 `PreToolUse` / `beforeShellExecution` 安全拦截语境解释；Stop 系列事件语义不同。
- 含嵌套量词或反向引用的危险 matcher 正则会被安全闸门保守跳过并标记为 `regexUnsafe`。

---

## 协议

[MIT](./LICENSE) © 2026 xudukongju
