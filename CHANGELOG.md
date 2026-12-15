# Changelog

All notable changes to `policywhy` are documented in this file.

## [0.2.0] - 2026-12-15

### Added
- **2026 H2 Silent Trap Pack (+5 rules, 18 -> 23 total)**:
  - `CC-011` (Critical): Detects `PreToolUse` / `PermissionRequest` hooks returning `permissionDecision: "ask"` under `defaultMode: "bypassPermissions"`, where Claude Code silently collapses `ask` into `allow` while `deny` still blocks (`anthropics/claude-code#77212`). Evaluator and `hook-test` / `hook-suite` accurately model this collapse.
  - `CC-012` (High/Critical): Detects broad `permissions.allow` or `PreToolUse` `allow` hooks combined with sandbox-disabling configs (`dangerouslyDisableSandbox: true`, `sandbox.enabled: false`, `sandbox.allowUnsandboxedCommands: true`, or broad `sandbox.excludedCommands`; `anthropics/claude-code#51798`).
  - `CC-013` (Medium): Detects `sandbox.filesystem.allowWrite` conflicting with `denyWithinAllow` / `denyWrite` or built-in protected paths such as `.git/hooks` (`anthropics/claude-code#61909`).
  - `CDX-005` (Critical/High): Flags repository-declared untrusted `.codex/config.toml` declaring `never` + `danger-full-access` (catching CI hazards without opening the runner home directory), standalone `sandbox_mode = "danger-full-access"`, and unattended `never` + `workspace-write` + `network_access = true` (`openai/codex#59060`), while deduplicating effective `never` + `danger-full-access` under `CDX-002` (`relatedIds: ["CDX-005"]`).
  - `MCP-001` (High/Critical): Scans Claude `.mcp.json`/settings, Codex `config.toml` `[mcp_servers.*]` (both active and repo-declared untrusted), and Cursor `.cursor/mcp.json` / `cli.json` for wildcard MCP allows (`mcp__*`, `mcp__<server>__*`, `Mcp(*)`) and plaintext HTTP or unauthenticated/unknown-auth remote MCP URLs (exempting loopback `127.0.0.1` / `localhost` / `localhost.` / `[::1]` / `[::ffff:127.0.0.1]`, stripping entire URL query strings, and never exposing raw secrets or TOML parse tokens).
- **Declarative Hook Regression Suite (`policywhy hook-suite`)**:
  - `policywhy hook-suite <suite.json>` evaluates declarative JSON test cases, inheriting workspace effective permission mode when unspecified, rejecting zero-assertion / unknown-key / conflicting-alias cases, treating conditional scripts as `unknown` in simulation, and returning CI exit codes (`0` pass, `1` fail).
  - Default mode runs safe dry-run simulation (zero hook script execution); opt-in `--run` (trusted repositories only) restricts execution to project-scoped security hooks matching agent, event, and matcher before intersecting `hookId`, and merges strictly by effective runtime outcome (`fail_open` never passes as a block).
  - `policywhy hook-suite --demo` delivers a zero-config 8-case high-contrast red/green regression matrix demonstrating `bypassPermissions` `ask` -> `allow` silent collapse vs `deny` enforcement and compound shell bypasses.
- **Cross-Agent Migration & Least-Privilege Baselines (`policywhy migrate` & `policywhy baseline`)**:
  - `policywhy migrate --from claude --to codex|cursor` outputs a read-only per-rule equivalence table (`lossless`, `degraded`, `untranslatable`), never auto-emits broadened `allow` rules, enumerates Codex token alternatives for Cursor/Claude, and keeps mapping decisions synchronized with generated drafts on `stdout`.
  - `policywhy baseline --target claude|codex|cursor|all --profile safe-readonly|standard-dev|ci-strict` (with `standard` / `strict` aliases) generates minimal-privilege zero-trap baseline configs to `stdout` by default; `baseline --out`, `report --out`, and Action `report-out` share atomic `wx` non-overwrite creation with full root-chain symlink protection and `.claude/` / `.codex/` / `.cursor/` write refusal.
- **GitHub Marketplace Action (`action.yml`) & `--format md`**:
  - Added composite `action.yml` passing all inputs via `env:` to `src/action-runner.mjs` (immune to bash `${{ inputs.* }}` injection, strict `Object.hasOwn` `fail-on` validation, readable-path validation, workspace-confined `report-out`), appending context-escaped Markdown to `$GITHUB_STEP_SUMMARY` and emitting concise numeric counts to runner stdout.
  - Added `--format md` across `audit`, `why`, `hook-suite`, `migrate`, and `baseline` with separated plain-text escaping and raw CommonMark code spans (`&&` renders literally without `&amp;&amp;`).
  - Extended standalone zero-`<script>` HTML reports (`report.mjs`) to display discovered sanitized MCP servers and optional hook-suite / migration sections.

## [0.1.1] - 2026-12-11

### Added
- Quote-safe compound shell splitting (`&&`, `||`, `;`, `|`, subshells, command substitutions) across Claude Code, Codex CLI, and Cursor evaluators.
- Cross-tool shell bypass detectors (`CC-009`, `CC-010`, `CUR-003`) and expanded 11-probe cross-agent protection matrix.
- Hardened CI workflows, OIDC Trusted Publishing (`publish-npm.yml`), and Windows cross-platform test coverage.

## [0.1.0] - 2026-12-10

### Added
- Initial release: read-only multi-agent policy loader, `why` explainer, 15 silent traps, 6-probe matrix, loopback web inspector (`policywhy ui`), sandboxed `hook-test`, and redacted zero-script HTML report generator.
