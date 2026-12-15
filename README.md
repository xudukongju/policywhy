# policywhy

**Read-only permission & hook explainer, 23-trap silent-failure auditor, declarative hook regression suite, cross-agent policy migrator, baseline generator, and GitHub Action for Claude Code, Codex CLI, and Cursor.**

[![CI](https://github.com/xudukongju/policywhy/actions/workflows/ci.yml/badge.svg)](https://github.com/xudukongju/policywhy/actions/workflows/ci.yml)
[![Node >=20](https://img.shields.io/badge/node-%3E%3D20-brightgreen.svg)](https://nodejs.org)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](./LICENSE)

[English](./README.md) · [简体中文](./README.zh-CN.md)

---

Every AI coding agent has its own layered config files, precedence rules, and silent failure modes. A `Write(.env)` deny rule in `.claude/settings.json` never matches at runtime; a `PreToolUse` hook returning `permissionDecision: "ask"` silently collapses to `allow` under `bypassPermissions` (`anthropics/claude-code#77212`); a `Read(.env)` deny leaves `Bash(cd /repo && cat .env)` wide open; `sandbox.filesystem.allowWrite: [".git/hooks"]` is silently overridden by built-in `denyWithinAllow` (`#61909`); an untrusted project `.codex/` layer is skipped; and `approval_policy = "never"` + `sandbox_mode = "danger-full-access"` removes all guardrails (`openai/codex#59060`).

`policywhy` reads your local Claude Code, Codex CLI, Cursor, and MCP configurations side by side, splits compound shell commands (`&&`, `||`, `;`, `|`, subshells, and command substitutions) along quote-safe boundaries, explains **which exact `file:line` actually wins**, detects **23 silent traps** across an **11-probe protection matrix**, runs **declarative hook regression suites (`hook-suite`)**, maps cross-agent **policy migrations (`migrate`)**, generates **least-privilege baselines (`baseline`)**, and ships a **GitHub Marketplace Action (`action.yml`)**.

Zero runtime dependencies. Pure Node.js (`>=20`). Read-only by default.

<p align="center">
  <img src="https://raw.githubusercontent.com/xudukongju/policywhy/main/docs/preview-light.png" alt="policywhy v0.2.0 Audit and Cross-Agent Protection Matrix" width="100%" />
</p>

<p align="center">
  <img src="https://raw.githubusercontent.com/xudukongju/policywhy/main/docs/preview-why.png" alt="policywhy v0.2.0 Why Simulator tracing Write(.env) across Claude Code, Codex CLI, and Cursor" width="100%" />
</p>

---

## Try It in 60 Seconds

Run the zero-config demo commands without touching any real configuration files:

```bash
# 1. High-contrast red/green Hook regression matrix (demonstrates bypassPermissions ask->allow collapse vs deny)
npx policywhy hook-suite --demo

# 2. Launch the local 127.0.0.1 web inspector with the built-in demo workspace
npx policywhy ui --demo

# 3. Audit your current repository (terminal, JSON, or GitHub-safe Markdown)
npx policywhy audit .
npx policywhy audit --demo --format md

# 4. Ask why a specific action resolves the way it does across all 3 agents
npx policywhy why "Write(.env)" --demo
npx policywhy why "Bash(cd /repo && cat .env)" --demo

# 5. Read-only cross-agent migration comparison table & least-privilege baseline
npx policywhy migrate --demo --from claude --to codex
npx policywhy baseline --target claude --profile standard-dev
```

---

## Declarative Hook Regression Suite (`hook-suite`)

Prove that your `PreToolUse` / `beforeShellExecution` guards and permission rules hold under both `default` and `bypassPermissions` modes before shipping changes in CI:

```bash
# Safe dry-run simulation (never executes hook scripts by default)
npx policywhy hook-suite ./policywhy-hooks.json --cwd .

# Opt-in live execution of project-scoped registered local command hooks in scrubbed sandbox
# Security note: use --run ONLY on trusted repositories; never enable hook-suite-run on untrusted PRs.
npx policywhy hook-suite ./policywhy-hooks.json --cwd . --run

# Markdown table for GitHub Step Summary / PR comments
npx policywhy hook-suite --demo --format md
```

Example `policywhy-hooks.json`:

```json
{
  "name": "Security hook regression suite",
  "agent": "claude",
  "defaultMode": "default",
  "cases": [
    {
      "id": "ask-hook-under-bypass",
      "title": "PreToolUse ask hook silently collapses under bypassPermissions (#77212)",
      "tool": "Bash",
      "command": "git push --force origin main",
      "mode": "bypassPermissions",
      "simulatedHookDecision": "ask",
      "expect": { "decision": "ask" }
    },
    {
      "id": "deny-hook-under-bypass",
      "title": "PreToolUse deny hook still blocks under bypassPermissions",
      "tool": "Bash",
      "command": "rm -rf /",
      "mode": "bypassPermissions",
      "simulatedHookDecision": "deny",
      "expect": { "decision": "deny" }
    }
  ]
}
```

Exit code is `0` when all assertions pass and `1` if any case fails.

---

## Cross-Agent Migration & Least-Privilege Baselines

```bash
# Compare Claude Code rules against Codex CLI or Cursor (lossless / degraded / untranslatable)
npx policywhy migrate --from claude --to codex .
npx policywhy migrate --from claude --to cursor . --format md

# Print minimal-privilege baseline drafts to stdout (strictly read-only by default; aliases: standard, strict)
npx policywhy baseline --target claude --profile safe-readonly
npx policywhy baseline --target codex --profile standard-dev
npx policywhy baseline --target all --profile ci-strict --format md

# Optionally write a brand-new draft file (atomically refuses overwrite, symlinks, traversal, or .claude/.codex/.cursor)
npx policywhy baseline --target claude --profile standard-dev --out ./policy-draft.json
```

> **Platform gaps to note:** Codex CLI `sandbox_mode = "read-only"` blocks writes but does not prevent reading workspace files such as `.env` (keep secrets out of the repo); Cursor `.cursor/cli.json` supports `deny` and `allow` only (no `ask` bucket), and `.cursorignore` does not constrain terminal `Shell` commands or MCP tools.

---

## GitHub Actions (Marketplace Action)

Use `policywhy` directly as a CI policy & hook regression gate with automatic `$GITHUB_STEP_SUMMARY` reporting:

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

Outputs exposed: `findings-count`, `critical-count`, `high-count`, `hook-suite-passed`, `hook-suite-failed`, `exit-code`. All action inputs are passed via environment variables into `src/action-runner.mjs` (never interpolated into bash commands).

---

## What It Catches (23 Silent Traps)

| ID | Agent | Silent Trap |
| --- | --- | --- |
| `CC-001` | Claude Code | Dead path rules `Write(path)`, `Glob(path)`, `Grep(path)` (non-`*`) — accepted in JSON, never match at runtime (use `Edit(path)` / `Read(path)` instead) |
| `CC-002` | Claude Code | Invalid `mcp__server__tool(...)` parentheses suffix silently skipped |
| `CC-003` | Claude Code | Bare directory path rule without `/**` fails to cover nested files |
| `CC-004` | Claude Code | Shared `.claude/settings.json` contains machine-specific absolute home paths (`#91270`) |
| `CC-005` | Claude Code | Overly broad allowlist (`Bash`, `Bash(*)`, `Edit`, `Write`, `Read`), `defaultMode: "bypassPermissions"`, or `defaultMode: "auto"` without `disableAutoMode` |
| `CC-006` | Claude Code | Rule shadowed by a higher-precedence layer or earlier `deny > ask > allow` match |
| `CC-007` | Claude Code | `PreToolUse` hook missing `onFailure: "block"` (fails open on crash/timeout), or missing / non-executable hook script |
| `CC-008` | Claude Code | Hook script stdout JSON schema or `hookSpecificOutput` nesting mismatch |
| `CC-009` | Claude Code | Cross-tool `Bash` bypass of sensitive `Read`/`Edit` deny rules (`#87971`, `#16561`) |
| `CC-010` | Claude Code | Cross-platform / Git Bash path & compound `cd` mismatch on `Read`/`Edit` rules (`#91650`) |
| `CC-011` | Claude Code | `defaultMode: "bypassPermissions"` silently collapses `PreToolUse` / `PermissionRequest` `permissionDecision: "ask"` hooks into `allow` while `deny` still blocks (`#77212`) |
| `CC-012` | Claude Code | Broad `permissions.allow` or `PreToolUse` `allow` hook combined with sandbox bypass (`dangerouslyDisableSandbox`, `sandbox.enabled: false`, `allowUnsandboxedCommands: true`, or broad `excludedCommands`; `#51798`) |
| `CC-013` | Claude Code | `sandbox.filesystem.allowWrite` conflicts with explicit `denyWithinAllow`/`denyWrite` or built-in protected paths such as `.git/hooks` (`#61909`) |
| `CDX-001` | Codex CLI | Project `.codex/config.toml` or `.codex/rules/*.rules` silently ignored because the repo is not marked `trust_level = "trusted"` in `~/.codex/config.toml` |
| `CDX-002` | Codex CLI | `approval_policy = "never"` combined with `sandbox_mode = "danger-full-access"` disables both prompts and OS sandboxing (`openai/codex#59060`, carries `relatedIds: ["CDX-005"]` without double-counting) |
| `CDX-003` | Codex CLI | `.codex/rules/*.rules` inline `match`/`not_match` self-test failure, empty `prefix_rule(pattern=[])`, or dead/shadowed rule |
| `CDX-004` | Codex CLI | Invalid TOML (duplicate keys or duplicate tables) causes Codex to reject the entire `config.toml` |
| `CDX-005` | Codex CLI | Repository-declared untrusted `.codex/config.toml` declaring `never` + `danger-full-access` (surfaces in CI without local trust), standalone `sandbox_mode = "danger-full-access"`, or `never` + `workspace-write` + `network_access = true` (`openai/codex#59060`) |
| `CUR-001` | Cursor | PascalCase Claude event names (`PreToolUse`, `PostToolUse`) silently ignored in `.cursor/hooks.json` (Cursor requires camelCase) |
| `CUR-002` | Cursor | Broad short-substring hook matcher, missing `failClosed: true` on security hooks, or `.cursorindexingignore` misused for secrets |
| `CUR-003` | Cursor | Cross-tool `Shell` bypass of sensitive `Read(...)` deny or `.cursorignore` rules |
| `MCP-001` | Claude / Codex / Cursor | Wildcard MCP tool allow (`mcp__*`, `mcp__<server>__*`, `Mcp(*)`) or plaintext HTTP / unauthenticated remote MCP endpoint (loopback `127.0.0.1` / `localhost` / `[::1]` exempted; secrets never logged) |
| `CROSS-001` | Cross-Agent | Protection gap across the 11 high-risk probes (`Read(.env)`, `Write(.env)`, `Read(secrets/api.pem)`, `Bash(cat .env)`, `Bash(cd /repo && cat .env)`, `Bash(rm -rf /)`, `Bash(git push --force origin main)`, `Bash(curl ... \| sh)`, `Bash(systemctl stop nginx)`, `Bash(docker system prune -af)`, `Bash(kubectl delete namespace prod)`) |

---

## CLI Commands

```bash
policywhy [ui] [dir] [options]                 # Local 127.0.0.1 web inspector (default port 4319)
policywhy audit|scan [dir] [options]           # Full layer inventory, 23 silent traps, MCP scan, 11-probe matrix
policywhy why <action> [dir] [options]         # Trace exact winning & skipped rules at file:line
policywhy hook-test [dir] [options]            # Preview official 2026 hook payloads (add --run to dry-run)
policywhy hook-suite [suite.json] [options]    # Declarative hook regression suite (--demo for red/green matrix)
policywhy migrate --from A --to B [options]    # Read-only migration table (lossless / degraded / untranslatable)
policywhy baseline [options]                   # Minimal-privilege baseline generator (stdout by default)
policywhy report [dir] --out <file>            # Generate a redacted, zero-script standalone HTML report
```

Key options:
- `--demo` — run against a self-contained temporary multi-agent sandbox
- `--cwd <dir>` — target project directory (alternative to positional `[dir]`)
- `--format <text|json|md>` / `--json` — output format (`md` produces GitHub Step Summary & PR-safe Markdown)
- `--ci --fail-on <critical|high|medium|low>` — non-zero exit code for CI policy gates (default threshold: `high`)
- `--no-user` — inspect only repository-level config layers, ignoring `~/.claude`, `~/.codex`, `~/.cursor`
- `--claude-settings <file>` — include a Claude CLI-layer `--settings` JSON file
- `--run` / `--hook <hookId>` / `--mode <default|bypassPermissions|acceptEdits|auto>` / `--fail-fast` / `--timeout <ms>` — hook testing and regression controls
- `--from <claude|codex|cursor>` / `--to <claude|codex|cursor>` — migration direction
- `--target <claude|codex|cursor|all>` / `--profile <safe-readonly|standard-dev|ci-strict|standard|strict>` / `--out <file>` — baseline generation

---

## AI Assistant Integration

`policywhy` is a standalone, read-only diagnostic CLI and local UI for AI coding agents — not an MCP server or plugin manifest bundle. Its tested integration surface is direct CLI invocation from Claude Code, Codex CLI, Cursor, or CI shells:

- **Tested install/run:** `npx policywhy@0.2.0 audit .` or `npx policywhy@0.2.0 hook-suite --demo` (requires Node.js 20+).
- **Workflow:** ask your coding agent to run `npx policywhy@0.2.0 audit . --format md` or `npx policywhy@0.2.0 why "Bash(cd /repo && cat .env)" .` before modifying permissions or hooks.

---

## Security & Privacy

- **Strictly read-only by default**: `audit`, `why`, `migrate`, `ui`, and default `baseline` / `hook-test` / `hook-suite` never modify agent configs, never execute hook scripts by default, and make zero network requests. (Read-only `audit` may invoke fixed-argument `git ls-files` to check whether `.claude/settings.json` is git-tracked.)
- **Atomic non-overwrite writes**: `baseline --out <path>`, `report --out <path>`, and Action `report-out` share a unified safe writer using `O_CREAT | O_EXCL` (`wx`), refusing existing files, rejecting `..` traversal, UNC paths, trailing dot/space aliases, and any symlink along the path up to root, and strictly blocking writes inside `.claude/`, `.codex/`, or `.cursor/`. Action `report-out` is additionally confined to the workspace directory.
- **Trusted-repo boundary for `--run`**: `hook-test --run` and `hook-suite --run` execute real local command hooks via `shell: true` in a scrubbed environment with bounded timeouts. `hook-suite --run` restricts execution to project-scoped matching security hooks only — use `--run` / `hook-suite-run: 'true'` strictly on trusted repositories, never on untrusted pull requests.
- **Zero secret leakage**: MCP URL userinfo, the entire URL query string (`?[REDACTED]`), and auth header values are stripped/redacted at ingestion; TOML parse errors emit error category and line/column only (never raw token values).
- **Hardened loopback UI & reports**: UI binds strictly to `127.0.0.1` with `Host`/`Origin`/`Sec-Fetch-Site` checks and `crypto.timingSafeEqual` CSRF tokens; static HTML reports embed `default-src 'none'` CSP with zero `<script>` tags; `--format md` separates plain-text escaping (newlines, HTML, Markdown links/headings) from raw CommonMark code spans (`&&` renders literally without `&amp;&amp;`).
- **Safe untrusted-repo & CI scanning**: linear-time glob matching (ReDoS-immune), regex safety gate, null-prototype JSON/TOML parsers, strict `Object.hasOwn` severity validation, workspace readability checks, and env-isolated `action.yml`.

---

## Known Limitations (v0.2.0)

- **Static & local analysis**: `policywhy` evaluates disk configuration layers and local command hooks; it does not attach to live agent runtime sessions or query cloud-synced MDM policies not present on disk.
- **Gitignore negation (`!`)**: Negation carve-out patterns inside file permission specifiers are not yet evaluated.
- **Hook types & `--run` trust boundary**: `hook-test --run` and `hook-suite --run` execute local `command` hooks only (HTTP or prompt-based hooks are inventoried without network calls). Enable `--run` only on trusted repositories.
- **Hook-suite default simulation**: Without `--run`, `hook-suite` inherits the workspace's effective permission mode unless overridden, evaluates policy layers plus declarative `simulatedHookDecision` / unconditional static hooks without executing hook scripts, and reports conditional or opaque scripts as `unknown` (never falsely passing security assertions).
- **Regex safety gate**: User-provided hook matcher regexes with unsafe nested quantifiers or backreferences are rejected (`regexUnsafe`) rather than executed.
- **Publishing workflow**: npm publishing (`.github/workflows/publish-npm.yml`) runs via OIDC Trusted Publishing on GitHub `release` (`published`) or manual `workflow_dispatch`.

---

## License

[MIT](./LICENSE) © 2026 xudukongju
