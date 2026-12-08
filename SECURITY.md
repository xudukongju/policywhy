# Security Policy

## Local-First Security Model

`policywhy` is designed as a read-only local diagnostic tool:

- **No silent edits, no outbound telemetry**: `audit`, `why`, `report`, and `ui` read configuration files locally and never modify `.claude/`, `.codex/`, or `.cursor/` files or send data over the network.
- **Loopback-only local UI**: `policywhy ui` binds strictly to `127.0.0.1` (never `0.0.0.0`), validates `Host`, `Origin`, and `Sec-Fetch-Site` headers against DNS rebinding, and protects `/api/*` endpoints with a per-session CSRF token compared via `crypto.timingSafeEqual`.
- **Opt-in, allowlisted hook dry-runs**: Hooks are never executed during `audit`, `why`, `report`, or default `hook-test`. Execution requires explicit `--run` (CLI) or an explicit `POST /api/hook-test` with a server-registered `hookId` (arbitrary command strings are never accepted). Dry-runs execute with a scrubbed environment (stripping secret/token variables), bounded timeouts (default 15s cap), and process-tree termination on timeout.
- **Untrusted config hardening**: Glob matching uses a linear-time algorithm immune to ReDoS; user regex matchers are gated against catastrophic backtracking; TOML and JSON parsers construct null-prototype objects to prevent prototype pollution; static HTML reports strip user paths/secrets and embed a strict `default-src 'none'` Content-Security-Policy.

## Supported Versions

Security fixes are applied to the latest `0.1.x` release on `main`.

## Reporting a Vulnerability

Please report security issues privately through GitHub Security Advisories on `xudukongju/policywhy` (or open a minimal issue asking for a private channel without posting exploit details publicly). Include reproduction steps, Node.js version, and OS.
