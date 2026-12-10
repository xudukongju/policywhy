# policywhy

**Read-only permission & hook explainer, silent-trap auditor, and sandboxed hook dry-runner for Claude Code, Codex CLI, and Cursor.**

[![CI](https://github.com/xudukongju/policywhy/actions/workflows/ci.yml/badge.svg)](https://github.com/xudukongju/policywhy/actions/workflows/ci.yml)
[![Node >=20](https://img.shields.io/badge/node-%3E%3D20-brightgreen.svg)](https://nodejs.org)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](./LICENSE)

[English](./README.md) · [简体中文](./README.zh-CN.md)

---

Every AI coding agent has its own layered config files, precedence rules, and silent failure modes. A deny rule you put in `.claude/settings.json` (`Write(.env)`), a project `.codex/rules/*.rules` file in an untrusted directory, or a PascalCase `PreToolUse` hook copied into `.cursor/hooks.json` can all look valid on disk while doing **nothing** at runtime.

`policywhy` reads your local Claude Code, Codex CLI, and Cursor configuration layers side by side, tells you **which exact `file:line` actually wins** for any action, surfaces **15 silent traps**, and lets you dry-run discovered hooks locally in a scrubbed sandbox.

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

- **Tested install/run:** `npx policywhy@0.1.0 audit .` (requires Node.js 20+; no package installation into the target repo is needed).
- **Claude Code / Codex CLI / Cursor workflow:** ask the agent to run `npx policywhy@0.1.0 audit .`, `npx policywhy@0.1.0 why "Write(.env)" .`, or `npx policywhy@0.1.0 hook-test . --json` in the project root, then inspect the exact winning `file:line` rule and silent traps before editing permission files. `npx policywhy@0.1.0 audit --demo` runs the self-contained demo workspace without touching real configs.
- **Agent Skills note:** this repository does not ship `SKILL.md`; if you maintain your own agent skills, they can invoke the commands above as ordinary shell commands.

---

## What It Catches (15 Silent Traps)

| ID | Agent | Silent Trap |
| --- | --- | --- |
| `CC-001` | Claude Code | Dead path rules `Write(path)`, `Glob(path)`, `Grep(path)` (non-`*`) — accepted in JSON, never match at runtime (use `Edit(path)` / `Read(path)` instead) |
| `CC-002` | Claude Code | Legacy `Bash(cmd:*)` prefix syntax vs `Bash(cmd *)` word-boundary behavior |
| `CC-003` | Claude Code | Bare directory path rule without `/**` fails to cover nested files |
| `CC-004` | Claude Code | Invalid `mcp__server__tool(...)` parentheses suffix silently skipped |
| `CC-005` | Claude Code | Overly broad allowlist (`Bash`, `Bash(*)`, `Edit`, `Write`, `Read`) overriding safety expectations |
| `CC-006` | Claude Code | Rule shadowed by a higher-precedence layer or earlier deny/ask match |
| `CC-007` | Claude Code | Broad `additionalDirectories` grant exposing paths outside the repository |
| `CDX-001` | Codex CLI | Project `.codex/config.toml` or `.codex/rules/*.rules` silently ignored because the repo is not marked `trust_level = "trusted"` in `~/.codex/config.toml` |
| `CDX-002` | Codex CLI | `approval_policy = "never"` combined with `sandbox_mode = "danger-full-access"` disables both prompts and OS sandboxing |
| `CDX-003` | Codex CLI | Unpinned or empty `prefix_rule(pattern=[...])` in `.codex/rules/*.rules` |
| `CDX-004` | Codex CLI | Invalid TOML (duplicate keys or duplicate tables) causes Codex to reject the entire `config.toml` |
| `CUR-001` | Cursor | PascalCase Claude event names (`PreToolUse`, `PostToolUse`) silently ignored in `.cursor/hooks.json` (Cursor requires camelCase `preToolUse`, `beforeShellExecution`, etc.) |
| `CUR-002` | Cursor | `.cursorignore` blocks indexing and agent file reads, but does **not** constrain terminal `Shell` commands or MCP tools |
| `CUR-003` | Cursor | `failClosed: false` (or omitted) on security-critical hooks fails open on script crash or timeout |
| `CROSS-001` | Cross-Agent | Protection gap across the 6 high-risk probes (`Read(.env)`, `Write(.env)`, `Read(secrets/api.pem)`, `Bash(rm -rf /)`, `Bash(git push --force origin main)`, `Bash(curl ... \| sh)`) |

---

## CLI Commands

```bash
policywhy [ui] [dir] [options]            # Local 127.0.0.1 web inspector (default port 4319)
policywhy audit|scan [dir] [options]      # Full layer inventory, 15 silent traps, 6-probe matrix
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

- **Claude Code**: managed settings, CLI `--settings`, `.claude/settings.local.json`, `.claude/settings.json`, `~/.claude/settings.json` (evaluating `deny -> ask -> allow`, honoring `//`, `~/`, settings-relative `/`, gitignore bare-filename matching, and `dir/**` depth asymmetry).
- **Codex CLI**: `~/.codex/config.toml`, `~/.codex/rules/*.rules`, `.codex/config.toml`, `.codex/rules/*.rules` (evaluating `trust_level`, `approval_policy`, `sandbox_mode`, and Starlark `prefix_rule` strictest-wins `forbidden > prompt > allow`).
- **Cursor**: `~/.cursor/cli-config.json`, `.cursor/cli.json`, `~/.cursor/hooks.json`, `.cursor/hooks.json`, `.cursorignore` (evaluating `deny -> allow` and camelCase hook events).

---

## Security & Privacy

- **Strictly read-only**: `policywhy` never writes to your agent configs and makes zero network requests.
- **Hardened loopback UI**: binds strictly to `127.0.0.1`, enforces `Host`/`Origin`/`Sec-Fetch-Site` checks, and guards `/api/*` with a per-session `X-PolicyWhy-Token` (`crypto.timingSafeEqual`).
- **Safe untrusted-repo scanning**: linear-time glob matching (immune to ReDoS), regex safety gate against nested quantifiers, null-prototype TOML/JSON parsers (no prototype pollution), and redacted static HTML reports with `default-src 'none'` CSP.
- **Sandboxed hook dry-runs**: opt-in only, allowlisted by server-registered `hookId`, stripped of secret environment variables, Unicode code-point counting for per-field 10,000-char Claude Code truncation checks, and process-tree cleanup on timeout.

---

## Known Limitations (v0.1.0)

- **Static & local analysis**: `policywhy` evaluates disk configuration layers and local command hooks; it does not intercept live agent runtime sessions or query organization MDM/cloud-synced policies unless present on disk.
- **Gitignore negation (`!`)**: Negation carve-out patterns inside file permission specifiers are not yet evaluated in v0.1.0.
- **Hook types**: `hook-test --run` executes local `command` hooks only (HTTP or prompt-based hooks are inventoried without network calls).
- **Exit code 2 nuance**: `hook-test` classifies exit code 2 as a blocking decision aligned with `PreToolUse` / `beforeShellExecution` security hooks; Stop-family events have event-specific semantics.
- **Regex safety gate**: User-provided hook matcher regexes with unsafe nested quantifiers or backreferences are intentionally rejected (`regexUnsafe`) rather than executed.

---

## License

[MIT](./LICENSE) © 2026 xudukongju
