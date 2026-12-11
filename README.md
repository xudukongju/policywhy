# policywhy

**Read-only permission & hook explainer, silent-trap auditor, and sandboxed hook dry-runner for Claude Code, Codex CLI, and Cursor.**

[![CI](https://github.com/xudukongju/policywhy/actions/workflows/ci.yml/badge.svg)](https://github.com/xudukongju/policywhy/actions/workflows/ci.yml)
[![Node >=20](https://img.shields.io/badge/node-%3E%3D20-brightgreen.svg)](https://nodejs.org)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](./LICENSE)

[English](./README.md) · [简体中文](./README.zh-CN.md)

---

Every AI coding agent has its own layered config files, precedence rules, and silent failure modes. A `Write(.env)` deny rule in `.claude/settings.json` never matches at runtime, a `Read(.env)` deny leaves `Bash(cat .env)` or `Bash(cd /repo && cat .env)` wide open, a project `.codex/rules/*.rules` file in an untrusted directory is silently skipped, and a PascalCase `PreToolUse` hook copied into `.cursor/hooks.json` never fires.

`policywhy` reads your local Claude Code, Codex CLI, and Cursor configuration layers side by side, splits compound shell commands (`&&`, `||`, `;`, `|`, subshells, and command substitutions) along quote-safe boundaries, tells you **which exact `file:line` actually wins** for any action, surfaces **18 silent traps** across an **11-probe protection matrix**, and lets you dry-run discovered hooks locally in a scrubbed sandbox.

Zero runtime dependencies. Pure Node.js (`>=20`). Read-only by default.

<p align="center">
  <img src="https://raw.githubusercontent.com/xudukongju/policywhy/main/docs/preview-light.png" alt="policywhy Audit and Cross-Agent Protection Matrix" width="100%" />
</p>

<p align="center">
  <img src="https://raw.githubusercontent.com/xudukongju/policywhy/main/docs/preview-why.png" alt="policywhy Why Simulator tracing Write(.env) across Claude Code, Codex CLI, and Cursor" width="100%" />
</p>

---

## Try It in 10 Seconds

Inspect the built-in multi-agent demo sandbox (never touches your real configs):

```bash
# Launch the local 127.0.0.1 web inspector with the built-in demo workspace
npx policywhy ui --demo

# Or audit your current repository in the terminal
npx policywhy audit .

# Ask why a specific action is allowed, prompted, denied, or silently unruled across all 3 agents
npx policywhy why "Write(.env)" --demo
npx policywhy why "Bash(cd /repo && cat .env)" --demo
npx policywhy why "Bash(git push --force origin main)" .
```

> **Note:** Until `policywhy` is published on npm, run directly from a local checkout:
> ```bash
> git clone https://github.com/xudukongju/policywhy.git
> cd policywhy
> node ./bin/policywhy.mjs ui --demo
> ```

---

## AI Assistant Integration

`policywhy` is a standalone, read-only diagnostic CLI and local UI for AI coding agents — not an MCP server, plugin manifest bundle, or installable Agent Skill. Its tested integration surface is direct CLI invocation from Claude Code, Codex CLI, Cursor, or another agent shell while working inside a repository that uses those agents.

- **Tested install/run:** `npx policywhy@0.1.1 audit .` (requires Node.js 20+; no package installation into the target repo is needed).
- **Claude Code / Codex CLI / Cursor workflow:** ask the agent to run `npx policywhy@0.1.1 audit .`, `npx policywhy@0.1.1 why "Bash(cd /repo && cat .env)" .`, or `npx policywhy@0.1.1 hook-test . --json` in the project root, then inspect the exact winning `file:line` rule and silent traps before editing permission files. `npx policywhy@0.1.1 audit --demo` runs the self-contained demo workspace without touching real configs.
- **Agent Skills note:** this repository does not ship `SKILL.md`; if you maintain your own agent skills, they can invoke the commands above as ordinary shell commands.

---

## What It Catches (18 Silent Traps)

| ID | Agent | Silent Trap |
| --- | --- | --- |
| `CC-001` | Claude Code | Dead path rules `Write(path)`, `Glob(path)`, `Grep(path)` (non-`*`) — accepted in JSON, never match at runtime (use `Edit(path)` / `Read(path)` instead) |
| `CC-002` | Claude Code | Invalid `mcp__server__tool(...)` parentheses suffix silently skipped |
| `CC-003` | Claude Code | Bare directory path rule without `/**` fails to cover nested files |
| `CC-004` | Claude Code | Shared `.claude/settings.json` contains machine-specific absolute home paths |
| `CC-005` | Claude Code | Overly broad allowlist (`Bash`, `Bash(*)`, `Edit`, `Write`, `Read`), `defaultMode: "bypassPermissions"`, or `defaultMode: "auto"` without `disableAutoMode` |
| `CC-006` | Claude Code | Rule shadowed by a higher-precedence layer or earlier `deny > ask > allow` match |
| `CC-007` | Claude Code | `PreToolUse` hook missing `onFailure: "block"` (fails open on crash/timeout), or missing / non-executable hook script |
| `CC-008` | Claude Code | Hook script stdout JSON schema or `hookSpecificOutput` nesting mismatch |
| `CC-009` | Claude Code | Cross-tool `Bash` bypass of sensitive `Read`/`Edit` deny rules (missing equivalent `Bash` deny / fail-closed `PreToolUse(Bash)` hook, or active bypass via `Bash(*)` / `Bash(cat|head|tail|sed|awk|python|node|perl|ruby|base64|grep *)` / `defaultMode: "auto"`) |
| `CC-010` | Claude Code | Cross-platform / Git Bash path & compound `cd` mismatch on `Read`/`Edit` rules (single `/` root-like paths instead of `//`, Windows drive/backslash syntax, or `Bash(cd *)` coexisting with `Read` denies) |
| `CDX-001` | Codex CLI | Project `.codex/config.toml` or `.codex/rules/*.rules` silently ignored because the repo is not marked `trust_level = "trusted"` in `~/.codex/config.toml` |
| `CDX-002` | Codex CLI | `approval_policy = "never"` combined with `sandbox_mode = "danger-full-access"` disables both prompts and OS sandboxing |
| `CDX-003` | Codex CLI | `.codex/rules/*.rules` inline `match`/`not_match` self-test failure, empty `prefix_rule(pattern=[])`, or dead/shadowed rule |
| `CDX-004` | Codex CLI | Invalid TOML (duplicate keys or duplicate tables) causes Codex to reject the entire `config.toml` |
| `CUR-001` | Cursor | PascalCase Claude event names (`PreToolUse`, `PostToolUse`) silently ignored in `.cursor/hooks.json` (Cursor requires camelCase `preToolUse`, `beforeShellExecution`, etc.) |
| `CUR-002` | Cursor | Broad short-substring hook matcher, missing `failClosed: true` on security hooks, or `.cursorindexingignore` misused for secrets |
| `CUR-003` | Cursor | Cross-tool `Shell` bypass of sensitive `Read(...)` deny or `.cursorignore` rules (missing `Shell` deny or `failClosed: true` `beforeShellExecution` hook parity) |
| `CROSS-001` | Cross-Agent | Protection gap across the 11 high-risk probes (`Read(.env)`, `Write(.env)`, `Read(secrets/api.pem)`, `Bash(cat .env)`, `Bash(cd /repo && cat .env)`, `Bash(rm -rf /)`, `Bash(git push --force origin main)`, `Bash(curl ... \| sh)`, `Bash(systemctl stop nginx)`, `Bash(docker system prune -af)`, `Bash(kubectl delete namespace prod)`) |

---

## CLI Commands

```bash
policywhy [ui] [dir] [options]            # Local 127.0.0.1 web inspector (default port 4319)
policywhy audit|scan [dir] [options]      # Full layer inventory, 18 silent traps, 11-probe matrix
policywhy why <action> [dir] [options]    # Trace exact winning & skipped rules at file:line
policywhy hook-test [dir] [options]       # Preview official 2026 hook payloads (add --run to dry-run)
policywhy report [dir] --out <file>       # Generate a redacted, zero-script standalone HTML report
```

Key options:
- `--demo` — run against a self-contained temporary multi-agent sandbox
- `--cwd <dir>` — target project directory (alternative to positional `[dir]`)
- `--json` — machine-readable JSON output
- `--ci --fail-on <critical|high|medium|low>` — non-zero exit code for CI policy gates (default threshold: `high`)
- `--no-user` — inspect only repository-level config layers, ignoring `~/.claude`, `~/.codex`, `~/.cursor`
- `--claude-settings <file>` — include a Claude CLI-layer `--settings` JSON file
- `--run` / `--hook <hookId>` / `--timeout <ms>` — opt-in sandboxed hook dry-run (honors config `timeout` in seconds, capped by default at 15,000 ms for interactive runs, max override 30,000 ms)
- `--port <n>` / `--no-open` — configure the local `127.0.0.1` web UI server

---

## Configuration Layers Read

- **Claude Code**: managed settings, CLI `--settings`, `.claude/settings.local.json`, `.claude/settings.json`, `~/.claude/settings.json` (evaluating `deny -> ask -> allow`, `defaultMode` including `auto` and `bypassPermissions`, quote-safe compound shell splitting, `//`, `~/`, settings-relative `/`, gitignore bare-filename matching, and `dir/**` depth asymmetry).
- **Codex CLI**: `~/.codex/config.toml`, `~/.codex/rules/*.rules`, `.codex/config.toml`, `.codex/rules/*.rules` (evaluating `trust_level`, `approval_policy`, `sandbox_mode`, and compound-aware Starlark `prefix_rule` strictest-wins `forbidden > prompt > allow`).
- **Cursor**: `~/.cursor/cli-config.json`, `.cursor/cli.json`, `~/.cursor/hooks.json`, `.cursor/hooks.json`, `.cursorignore` (evaluating compound-aware `deny -> allow` and camelCase hook events).

---

## Security & Privacy

- **Strictly read-only**: `policywhy` never writes to your agent configs and makes zero network requests.
- **Hardened loopback UI**: binds strictly to `127.0.0.1`, enforces `Host`/`Origin`/`Sec-Fetch-Site` checks, and guards `/api/*` with a per-session `X-PolicyWhy-Token` (`crypto.timingSafeEqual`).
- **Safe untrusted-repo scanning**: linear-time glob matching (immune to ReDoS), regex safety gate against nested quantifiers, null-prototype TOML/JSON parsers (no prototype pollution), and redacted static HTML reports with `default-src 'none'` CSP.
- **Sandboxed hook dry-runs**: opt-in only, allowlisted by server-registered `hookId`, stripped of secret environment variables, Unicode code-point counting for per-field 10,000-char Claude Code truncation checks, and process-tree cleanup on timeout.

---

## Known Limitations (v0.1.1)

- **Static & local analysis**: `policywhy` evaluates disk configuration layers and local command hooks; it does not intercept live agent runtime sessions or query organization MDM/cloud-synced policies unless present on disk.
- **Gitignore negation (`!`)**: Negation carve-out patterns inside file permission specifiers are not yet evaluated.
- **Hook types**: `hook-test --run` executes local `command` hooks only (HTTP or prompt-based hooks are inventoried without network calls).
- **Exit code 2 nuance**: `hook-test` classifies exit code 2 as a blocking decision aligned with `PreToolUse` / `beforeShellExecution` security hooks; Stop-family events have event-specific semantics.
- **Regex safety gate**: User-provided hook matcher regexes with unsafe nested quantifiers or backreferences are intentionally rejected (`regexUnsafe`) rather than executed.

---

## License

[MIT](./LICENSE) © 2026 xudukongju
