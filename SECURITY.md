# Security Policy

## Local-First Security Model

`policywhy` is designed as a read-only local diagnostic tool:

- **No silent edits, no outbound telemetry**: `audit`, `why`, `migrate`, and `ui` read configuration files locally and never modify `.claude/`, `.codex/`, or `.cursor/` files or send data over the network. `baseline` and `report` print to `stdout` when `--out` is omitted; explicit `baseline --out <path>`, `report --out <path>`, and Action `report-out` share a unified safe writer using atomic `wx` (`O_CREAT | O_EXCL`) creation so existing files are never overwritten, walking all existing parent directories up to root to reject symlinks, rejecting `..` traversal, UNC paths, and Windows trailing dot/space segment aliases, and strictly refusing to write inside `.claude/`, `.codex/`, or `.cursor/`. Action `report-out` is additionally confined strictly inside the workspace directory.
- **Zero secret leakage on MCP & TOML parse errors**: MCP URL userinfo, the entire URL query string (`?[REDACTED]`), and authentication header values are stripped or redacted at ingestion; TOML parse errors report only error category and line/column (never raw token values).
- **Loopback-only local UI**: `policywhy ui` binds strictly to `127.0.0.1` (never `0.0.0.0`), validates `Host`, `Origin`, and `Sec-Fetch-Site` headers against DNS rebinding, and protects `/api/*` endpoints with a per-session CSRF token compared via `crypto.timingSafeEqual`.
- **Opt-in, allowlisted hook dry-runs (trusted repositories only)**: Hook scripts are never executed during `audit`, `why`, `migrate`, `baseline`, `report`, default `hook-test`, or default `hook-suite`. Execution requires explicit `--run` (CLI) or an explicit `POST /api/hook-test` with a server-registered `hookId` (arbitrary command strings are never accepted). `hook-suite --run` further restricts execution to project-scoped security hooks matching the case's agent, event, and matcher before intersecting `hookId`. Dry-runs execute via `shell: true` with a scrubbed environment (stripping secret/token variables), bounded timeouts (default 15s cap), and process-tree termination on timeout — enable `--run` / `hook-suite-run: 'true'` only on trusted repositories, never on untrusted PRs.
- **Untrusted config & CI hardening**: Glob matching uses a linear-time algorithm immune to ReDoS; user regex matchers are gated against catastrophic backtracking; TOML and JSON parsers construct null-prototype objects to prevent prototype pollution; `--format md` separates plain-text escaping from GFM code spans to prevent HTML/link/heading injection; static HTML reports strip user paths/secrets and embed a strict `default-src 'none'` Content-Security-Policy; `action.yml` passes all inputs through `env:` to Node (`src/action-runner.mjs`), validates `fail-on` with strict `Object.hasOwn` checks and validates target directory readability, and emits only concise numeric counts to runner stdout.

## Supported Versions

Security fixes are applied to the latest `0.2.x` release on `main`.

## Reporting a Vulnerability

Please report security issues privately through GitHub Security Advisories on `xudukongju/policywhy` (or open a minimal issue asking for a private channel without posting exploit details publicly). Include reproduction steps, Node.js version, and OS.
