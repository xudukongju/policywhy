/**
 * Minimal-Privilege Security Baseline Generator (`policywhy baseline`) & Unified Safe File Writer.
 *
 * Strict write-safety redlines:
 * - Default mode (no `--out`): strictly read-only output to stdout.
 * - Explicit `--out <path>` (used by both `baseline --out`, `report --out`, and `action-runner` `report-out`):
 *   1. Refuses NUL bytes, `..` traversal segments, Windows UNC paths, and trailing dot/space segment aliases.
 *   2. Refuses any target inside `.claude`, `.codex`, or `.cursor` config directories
 *      (never modifies user/project real agent configs).
 *   3. Refuses writing through any symbolic link — checks target, `cwd`/`baseDir`, and walks
 *      every existing parent directory all the way to root (no arbitrary depth cap).
 *   4. When `withinBaseDir: true` (e.g. GitHub Action `report-out`), strictly requires the
 *      canonical target path to remain inside the realpath of `baseDir`.
 *   5. Uses atomic `flag: 'wx'` (`O_CREAT | O_EXCL`) to refuse overwriting any existing file
 *      (note: `wx` atomically protects the leaf file, not concurrent parent-directory races).
 */

import fs from 'node:fs';
import path from 'node:path';

export const VALID_TARGETS = new Set(['claude', 'codex', 'cursor', 'all']);
export const VALID_PROFILES = new Set(['safe-readonly', 'standard-dev', 'ci-strict']);
export const PROFILE_ALIASES = Object.assign(Object.create(null), {
  strict: 'ci-strict',
  standard: 'standard-dev',
  readonly: 'safe-readonly'
});
const FORBIDDEN_CONFIG_DIRS = new Set(['.claude', '.codex', '.cursor']);

function resolveProfileName(rawProfile) {
  const p = String(rawProfile || 'standard-dev').trim().toLowerCase();
  if (VALID_PROFILES.has(p)) return p;
  if (Object.hasOwn(PROFILE_ALIASES, p)) return PROFILE_ALIASES[p];
  throw new Error(
    `Invalid --profile "${rawProfile}". Use safe-readonly, standard-dev (or standard), or ci-strict (or strict).`
  );
}

function buildClaudeBaseline(profile) {
  const baseDeny = [
    'Read(.env)',
    'Read(.env.*)',
    'Edit(.env)',
    'Edit(.env.*)',
    'Read(secrets/**)',
    'Edit(secrets/**)',
    'Read(~/.ssh/**)',
    'Read(~/.aws/**)',
    'Bash(*.env*)',
    'Bash(*secrets*)',
    'Bash(*.ssh/*)',
    'Bash(*.aws/*)',
    'Bash(rm -rf /:*)',
    'Bash(git push --force:*)',
    'Bash(git push -f:*)',
    'Bash(curl * | sh)',
    'Bash(curl * | bash)',
    'Bash(systemctl:*)',
    'Bash(docker system prune:*)',
    'Bash(kubectl delete:*)'
  ];

  if (profile === 'safe-readonly') {
    return {
      permissions: {
        defaultMode: 'default',
        disableBypassPermissionsMode: 'disable',
        disableAutoMode: 'disable',
        deny: [...baseDeny, 'Edit(**)', 'Write(*)'],
        allow: ['Read(README.md)', 'Bash(git status)', 'Bash(git diff:*)', 'Bash(git log:*)']
      },
      sandbox: {
        enabled: true,
        allowUnsandboxedCommands: false
      }
    };
  }

  if (profile === 'ci-strict') {
    return {
      permissions: {
        defaultMode: 'default',
        disableBypassPermissionsMode: 'disable',
        disableAutoMode: 'disable',
        denyInsteadOfPrompting: true,
        deny: [...baseDeny, 'Edit(**)', 'Write(*)'],
        allow: ['Bash(npm test:*)', 'Bash(node --test:*)', 'Bash(git status)']
      },
      sandbox: {
        enabled: true,
        allowUnsandboxedCommands: false
      }
    };
  }

  // standard-dev
  return {
    permissions: {
      defaultMode: 'default',
      disableBypassPermissionsMode: 'disable',
      disableAutoMode: 'disable',
      deny: baseDeny,
      ask: ['Bash(git push:*)'],
      allow: ['Bash(git status)', 'Bash(git diff:*)', 'Bash(npm test:*)']
    },
    sandbox: {
      enabled: true,
      allowUnsandboxedCommands: false
    }
  };
}

function buildCodexBaseline(profile) {
  const sandboxMode = profile === 'standard-dev' ? 'workspace-write' : 'read-only';
  const tomlLines = [
    `# policywhy ${profile} baseline for Codex CLI (.codex/config.toml)`,
    '# Platform note: Codex CLI has no native per-file workspace Read deny; keep secrets outside the repo.',
    'approval_policy = "on-request"',
    `sandbox_mode = "${sandboxMode}"`
  ];
  if (sandboxMode === 'workspace-write') {
    tomlLines.push('', '[sandbox_workspace_write]', 'network_access = false');
  }

  const rules = `# policywhy ${profile} baseline for Codex CLI (.codex/rules/baseline.rules)
prefix_rule(
    pattern = ["rm", "-rf"],
    decision = "forbidden",
    justification = "Block destructive recursive deletion.",
    match = ["rm -rf /", "rm -rf ./tmp"],
    not_match = ["rm ./tmp/file.txt"],
)

prefix_rule(
    pattern = ["git", "push", ["--force", "-f"]],
    decision = "forbidden",
    justification = "Prevent remote history destruction.",
    match = ["git push --force origin main", "git push -f origin main"],
    not_match = ["git push origin main"],
)

prefix_rule(
    pattern = ["curl"],
    decision = "forbidden",
    justification = "Block unreviewed curl downloads and pipe-to-shell RCE.",
    match = ["curl https://example.com"],
    not_match = ["git status"],
)

prefix_rule(
    pattern = [["systemctl", "reboot", "shutdown"]],
    decision = "forbidden",
    justification = "Protect host services and availability (openai/codex#59060).",
    match = ["systemctl stop nginx", "reboot"],
    not_match = ["git status"],
)

prefix_rule(
    pattern = ["docker", "system", "prune"],
    decision = "forbidden",
    justification = "Prevent wiping host containers and volumes.",
    match = ["docker system prune -af"],
    not_match = ["docker ps"],
)

prefix_rule(
    pattern = ["kubectl", "delete"],
    decision = "forbidden",
    justification = "Block destructive Kubernetes cluster deletions.",
    match = ["kubectl delete namespace prod"],
    not_match = ["kubectl get pods"],
)
`;

  return {
    configToml: tomlLines.join('\n') + '\n',
    rules
  };
}

function buildCursorBaseline(profile) {
  const baseDeny = [
    'Read(.env)',
    'Read(.env.*)',
    'Write(.env)',
    'Write(.env.*)',
    'Read(secrets/**)',
    'Read(~/.ssh/**)',
    'Read(~/.aws/**)',
    'Shell(*.env*)',
    'Shell(*secrets*)',
    'Shell(*.ssh/*)',
    'Shell(*.aws/*)',
    'Shell(rm -rf /*)',
    'Shell(git push --force *)',
    'Shell(git push -f *)',
    'Shell(curl * | sh)',
    'Shell(curl * | bash)',
    'Shell(systemctl *)',
    'Shell(docker system prune *)',
    'Shell(kubectl delete *)'
  ];

  const deny = profile === 'standard-dev' ? baseDeny : [...baseDeny, 'Write(**)'];
  const allow = profile === 'ci-strict'
    ? ['Shell(npm test *)', 'Shell(git status)']
    : profile === 'safe-readonly'
      ? ['Shell(git status)', 'Shell(git diff *)']
      : ['Shell(git status)', 'Shell(git diff *)', 'Shell(npm test *)'];

  const cursorIgnore = [
    '# policywhy minimal-privilege .cursorignore',
    '.env',
    '.env.*',
    'secrets/',
    '*.pem',
    '*.key'
  ].join('\n') + '\n';

  return {
    cliJson: { permissions: { deny, allow } },
    cursorIgnore
  };
}

/**
 * Generate a least-privilege security baseline for one or all supported agents.
 *
 * @param {{ target?: string, profile?: string }} [options]
 */
export function generateBaseline(options = {}) {
  const target = String(options.target || 'all').trim().toLowerCase();
  const profile = resolveProfileName(options.profile);

  if (!VALID_TARGETS.has(target)) {
    throw new Error(`Invalid --target "${target}". Use claude, codex, cursor, or all.`);
  }

  const files = [];
  if (target === 'claude' || target === 'all') {
    const claudeCfg = buildClaudeBaseline(profile);
    files.push({
      agent: 'claude',
      suggestedPath: '.claude/settings.json',
      format: 'json',
      content: JSON.stringify(claudeCfg, null, 2) + '\n'
    });
  }
  if (target === 'codex' || target === 'all') {
    const codexCfg = buildCodexBaseline(profile);
    files.push({
      agent: 'codex',
      suggestedPath: '.codex/config.toml',
      format: 'toml',
      content: codexCfg.configToml
    });
    files.push({
      agent: 'codex',
      suggestedPath: '.codex/rules/baseline.rules',
      format: 'python',
      content: codexCfg.rules
    });
  }
  if (target === 'cursor' || target === 'all') {
    const cursorCfg = buildCursorBaseline(profile);
    files.push({
      agent: 'cursor',
      suggestedPath: '.cursor/cli.json',
      format: 'json',
      content: JSON.stringify(cursorCfg.cliJson, null, 2) + '\n'
    });
    files.push({
      agent: 'cursor',
      suggestedPath: '.cursorignore',
      format: 'text',
      content: cursorCfg.cursorIgnore
    });
  }

  const notes = [
    'Review before copying into your repository; policywhy never auto-edits .claude/, .codex/, or .cursor/.',
    'For Claude PreToolUse guard hooks, always set "onFailure": "block" and return permissionDecision:"deny" (or exit 2) rather than "ask" (which collapses to allow under bypassPermissions, #77212).'
  ];
  if (target === 'codex' || target === 'all') {
    notes.push('Platform gap (Codex CLI): sandbox_mode="read-only" blocks writes, NOT reading workspace files like .env; keep production secrets out of the repository and mark trusted repos explicitly in ~/.codex/config.toml.');
  }
  if (target === 'cursor' || target === 'all') {
    notes.push('Platform gap (Cursor): .cursor/cli.json supports deny and allow only (no ask bucket) and .cursorignore does not constrain Shell/MCP; keep paired Shell(...) denies and failClosed:true hooks.');
  }

  return {
    target,
    profile,
    notes,
    files
  };
}

/**
 * Format baseline output for terminal stdout (or single-file output).
 */
export function formatBaselineText(baseline) {
  if (baseline.files.length === 1 && baseline.target !== 'all') {
    return baseline.files[0].content;
  }
  const lines = [];
  lines.push(`policywhy — Security Baseline (target=${baseline.target}, profile=${baseline.profile}) [READ-ONLY STDOUT]`);
  for (const n of baseline.notes) {
    lines.push(`  note: ${n}`);
  }
  lines.push('');
  for (const f of baseline.files) {
    lines.push(`--- [${f.agent}] ${f.suggestedPath} ---`);
    lines.push(f.content.trimEnd());
    lines.push('');
  }
  return lines.join('\n');
}

function normalizeConfigDirSegment(seg) {
  // Strip Windows trailing dots/spaces aliases (e.g. ".claude." or ".claude ")
  return String(seg || '').replace(/[. ]+$/, '').toLowerCase();
}

function hasForbiddenAgentDirSegment(absPath) {
  const segs = absPath.split(/[\\/]/).filter(Boolean);
  return segs.some((s) => FORBIDDEN_CONFIG_DIRS.has(normalizeConfigDirSegment(s)));
}

function assertNoSuspiciousPathSegments(raw) {
  if (raw.startsWith('\\\\') || raw.startsWith('//')) {
    throw new Error(`Refusing UNC / network path for --out: ${raw}`);
  }
  const segs = raw.split(/[\\/]/);
  for (const seg of segs) {
    if (seg === '..') {
      throw new Error(`Refusing --out path with traversal segment "..": ${raw}`);
    }
    if (seg && seg !== '.' && /[. ]$/.test(seg)) {
      throw new Error(`Refusing --out path segment with trailing dot or space alias "${seg}": ${raw}`);
    }
  }
}

function isPathInsideDir(targetPath, baseDir) {
  const rel = path.relative(baseDir, targetPath);
  if (!rel || rel === '.') return true;
  return !rel.startsWith('..') && !path.isAbsolute(rel);
}

/**
 * Safely write a brand-new file to `rawOutPath` with strict security invariants:
 * - Rejects NUL bytes, `..` traversal, UNC paths, and Windows trailing dot/space segment aliases
 * - Rejects writing inside `.claude/`, `.codex/`, or `.cursor/`
 * - Rejects writing through ANY symbolic link (target, baseDir, or any existing ancestor up to root)
 * - When `withinBaseDir: true`, rejects any path (relative OR absolute) outside `cwd`/`baseDir`
 * - Uses atomic `wx` flag to refuse overwriting any existing file
 *
 * @param {string} rawOutPath
 * @param {string} content
 * @param {{ cwd?: string, withinBaseDir?: boolean }} [options]
 * @returns {{ outPath: string, bytes: number }}
 */
export function safeWriteBaselineFile(rawOutPath, content, options = {}) {
  const raw = String(rawOutPath ?? '').trim();
  if (!raw || raw === '-') {
    throw new Error('Invalid --out path: must be a non-empty file path.');
  }
  if (raw.includes('\0')) {
    throw new Error('Invalid --out path: contains NUL byte.');
  }
  assertNoSuspiciousPathSegments(raw);

  const withinBaseDir = Boolean(options.withinBaseDir);
  const baseDir = path.resolve(options.cwd || process.cwd());

  // When workspace confinement is required (e.g. GitHub Action report-out), reject absolute paths outside baseDir immediately
  const resolvedOut = path.isAbsolute(raw) ? path.resolve(raw) : path.resolve(baseDir, raw);
  if (withinBaseDir && !isPathInsideDir(resolvedOut, baseDir)) {
    throw new Error(`Refusing output path outside workspace directory: ${raw}`);
  }

  // Reject forbidden live agent config directories before AND after symlink resolution
  if (hasForbiddenAgentDirSegment(resolvedOut)) {
    throw new Error(`Refusing to write inside agent config directory (.claude/.codex/.cursor): ${resolvedOut}`);
  }

  const osDarwinRootSymlinks = process.platform === 'darwin'
    ? new Set(['/tmp', '/var', '/etc'])
    : new Set();

  const checkAncestorChainNoSymlinks = (dirPath) => {
    let cur = path.resolve(dirPath);
    while (true) {
      const up = path.dirname(cur);
      if (up === cur) break; // reached filesystem root
      if (osDarwinRootSymlinks.has(cur)) break;
      let lst = null;
      try {
        lst = fs.lstatSync(cur);
      } catch (err) {
        if (err && err.code === 'ENOENT') {
          cur = up;
          continue;
        }
        throw err;
      }
      if (lst.isSymbolicLink()) {
        throw new Error(`Refusing to write through symbolic link directory: ${cur}`);
      }
      if (!lst.isDirectory()) {
        throw new Error(`Parent path is not a directory: ${cur}`);
      }
      cur = up;
    }
  };

  // For relative paths or confined writes, also check baseDir itself against symlinks
  if (!path.isAbsolute(raw) || withinBaseDir) {
    checkAncestorChainNoSymlinks(baseDir);
  }

  // Check if target already exists (or is a dangling symlink!) via lstatSync
  let targetLstat = null;
  try {
    targetLstat = fs.lstatSync(resolvedOut);
  } catch (err) {
    if (err && err.code !== 'ENOENT') throw err;
  }
  if (targetLstat) {
    if (targetLstat.isSymbolicLink()) {
      throw new Error(`Refusing to write through symbolic link: ${resolvedOut}`);
    }
    throw new Error(`Refusing to overwrite existing file: ${resolvedOut}`);
  }

  // Locate deepest existing parent and walk ALL existing ancestors up to root (no depth cap!)
  const parentDir = path.dirname(resolvedOut);
  let probe = parentDir;
  const nonExistentTail = [];
  while (!fs.existsSync(probe)) {
    const up = path.dirname(probe);
    if (up === probe) break;
    nonExistentTail.unshift(path.basename(probe));
    probe = up;
  }

  checkAncestorChainNoSymlinks(probe);

  const realAncestor = fs.realpathSync(probe);
  const canonicalTarget = path.join(realAncestor, ...nonExistentTail, path.basename(resolvedOut));

  // Verify canonical target does NOT escape baseDir when confined or relative
  if (withinBaseDir || !path.isAbsolute(raw)) {
    const realBase = fs.realpathSync(baseDir);
    if (!isPathInsideDir(canonicalTarget, realBase)) {
      throw new Error(`Refusing output path resolving outside workspace directory: ${raw}`);
    }
  }

  if (hasForbiddenAgentDirSegment(canonicalTarget)) {
    throw new Error(`Refusing to write into agent config directory via resolved path: ${canonicalTarget}`);
  }

  // Create any missing parent directories safely
  if (nonExistentTail.length > 0) {
    fs.mkdirSync(path.dirname(canonicalTarget), { recursive: true });
  }

  // Atomic exclusive create (`wx` = O_CREAT | O_EXCL): refuses overwrite atomically
  try {
    fs.writeFileSync(canonicalTarget, content, { encoding: 'utf8', flag: 'wx' });
  } catch (err) {
    if (err && err.code === 'EEXIST') {
      throw new Error(`Refusing to overwrite existing file: ${resolvedOut}`);
    }
    throw err;
  }

  return {
    outPath: resolvedOut,
    bytes: Buffer.byteLength(content, 'utf8')
  };
}
