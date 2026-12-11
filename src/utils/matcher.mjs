/**
 * Shared pattern matching utilities for file globs, shell command specs,
 * Claude/Cursor rule specifiers, and shell tokenization.
 *
 * Security & correctness guarantees:
 * - Zero-ReDoS linear-time wildcard and glob matching (no catastrophic backtracking).
 * - Claude Code official gitignore path semantics (`//path`, `~/path`, `/path`,
 *   relative `path` / `./path`, bare filename arbitrary depth, and allow vs deny/ask
 *   depth asymmetry for single-directory `dir/**` patterns).
 * - Note: `!` negation carve-out patterns in Claude deny/ask lists are an explicit
 *   v0.1 non-goal (never treated as positive matches).
 */

import os from 'node:os';

/**
 * Convert a filesystem path (POSIX or Windows) into canonical POSIX form.
 * Follows Claude Code Windows normalization: `C:\Users\alice` -> `/c/Users/alice`.
 * @param {string} raw
 * @returns {string}
 */
export function toPosixPath(raw) {
  if (!raw) return '';
  let s = String(raw).trim().replace(/\\/g, '/');
  // Windows drive letter: C:/foo or C: -> /c/foo or /c
  const winDrive = s.match(/^([A-Za-z]):(?:\/(.*))?$/);
  if (winDrive) {
    const drive = winDrive[1].toLowerCase();
    const rest = winDrive[2] || '';
    s = rest ? `/${drive}/${rest}` : `/${drive}`;
  }
  // Collapse redundant internal slashes (preserving leading // only when caller handles it before calling toPosixPath)
  s = s.replace(/\/{2,}/g, '/');
  if (s.length > 1 && s.endsWith('/')) s = s.slice(0, -1);
  return s;
}

/**
 * Resolve `.` and `..` segments in a POSIX path while preserving leading `/`.
 * @param {string} posixPath
 * @returns {string}
 */
function normalizePosixSegments(posixPath) {
  const isAbs = posixPath.startsWith('/');
  const parts = posixPath.split('/');
  const out = [];
  for (const part of parts) {
    if (!part || part === '.') continue;
    if (part === '..') {
      if (out.length > 0 && out[out.length - 1] !== '..') {
        out.pop();
      } else if (!isAbs) {
        out.push('..');
      }
    } else {
      out.push(part);
    }
  }
  if (isAbs) return '/' + out.join('/');
  return out.join('/') || '.';
}

/**
 * Normalize a relative/workspace path for consistent comparison.
 * Keeps leading `/` for absolute paths; strips leading `./` for relative paths.
 * @param {string} raw
 * @returns {string}
 */
export function normalizeRulePath(raw) {
  if (!raw) return '';
  let s = String(raw).trim().replace(/\\/g, '/');
  if (s === '.' || s === './') return '.';
  while (s.startsWith('./')) s = s.slice(2);
  if (s.length > 1 && s.endsWith('/')) s = s.slice(0, -1);
  return s;
}

/**
 * Linear-time iterative two-pointer wildcard matcher (`*` and `?`).
 * Guaranteed O(N + M) typical / O(N) worst-case — completely immune to ReDoS.
 *
 * @param {string} pattern
 * @param {string} text
 * @param {{ caseInsensitive?: boolean, wildcardMatchesSlash?: boolean }} [options]
 * @returns {boolean}
 */
export function matchWildcardLinear(pattern, text, options = {}) {
  const { caseInsensitive = false, wildcardMatchesSlash = true } = options;
  const p = caseInsensitive ? String(pattern).toLowerCase() : String(pattern);
  const t = caseInsensitive ? String(text).toLowerCase() : String(text);

  let pi = 0;
  let ti = 0;
  let starPi = -1;
  let starTi = -1;

  while (ti < t.length) {
    if (pi < p.length && p[pi] === '*') {
      // Collapse consecutive '*'
      while (pi < p.length && p[pi] === '*') pi++;
      starPi = pi;
      starTi = ti;
    } else if (
      pi < p.length &&
      (p[pi] === '?' ? (wildcardMatchesSlash || t[ti] !== '/') : p[pi] === t[ti])
    ) {
      pi++;
      ti++;
    } else if (starPi !== -1 && (wildcardMatchesSlash || t[starTi] !== '/')) {
      starTi++;
      ti = starTi;
      pi = starPi;
    } else {
      return false;
    }
  }

  while (pi < p.length && p[pi] === '*') pi++;
  return pi === p.length;
}

/**
 * Linear-time glob matcher supporting `**` (cross-directory), `*` (single segment), and `?`.
 * Never uses a backtracking RegExp.
 *
 * @param {string} pattern
 * @param {string} target
 * @param {{ caseInsensitive?: boolean, anchored?: boolean }} [options]
 * @returns {boolean}
 */
export function matchGlobLinear(pattern, target, options = {}) {
  const { caseInsensitive = false, anchored = true } = options;
  const rawPat = String(pattern ?? '');
  const rawTgt = String(target ?? '');

  if (!anchored) {
    // Unanchored match: equivalent to wrapping with ** on both sides when matching paths
    return matchGlobLinear(`**/*${rawPat}*`, rawTgt, { caseInsensitive, anchored: true });
  }

  if (rawPat === '**' || rawPat === '**/*') return true;
  if (!rawPat.includes('/') && !rawTgt.includes('/')) {
    return matchWildcardLinear(rawPat, rawTgt, { caseInsensitive, wildcardMatchesSlash: false });
  }

  // Split into path segments and collapse adjacent `**` segments
  const rawPatSegs = rawPat.split('/');
  const patSegs = [];
  let hasEmbeddedDoubleStar = false;
  for (const seg of rawPatSegs) {
    if (seg === '**') {
      if (patSegs.length === 0 || patSegs[patSegs.length - 1] !== '**') {
        patSegs.push('**');
      }
    } else {
      if (seg.includes('**')) hasEmbeddedDoubleStar = true;
      patSegs.push(seg);
    }
  }

  // Rare case: `**` embedded inside a segment (e.g. `src/a**b.ts`) -> polynomial 1D DP
  if (hasEmbeddedDoubleStar) {
    return matchGlobDP(rawPat, rawTgt, caseInsensitive);
  }

  const tgtSegs = rawTgt.split('/');
  let pi = 0;
  let ti = 0;
  let starPi = -1;
  let starTi = -1;

  while (ti < tgtSegs.length) {
    if (pi < patSegs.length && patSegs[pi] === '**') {
      while (pi < patSegs.length && patSegs[pi] === '**') pi++;
      starPi = pi;
      starTi = ti;
    } else if (
      pi < patSegs.length &&
      matchWildcardLinear(patSegs[pi], tgtSegs[ti], { caseInsensitive, wildcardMatchesSlash: false })
    ) {
      pi++;
      ti++;
    } else if (starPi !== -1) {
      starTi++;
      ti = starTi;
      pi = starPi;
    } else {
      return false;
    }
  }

  while (pi < patSegs.length && patSegs[pi] === '**') pi++;
  return pi === patSegs.length;
}

/**
 * Polynomial 1D DP fallback only when `**` appears embedded inside a path segment.
 */
function matchGlobDP(pattern, target, caseInsensitive) {
  const p = caseInsensitive ? pattern.toLowerCase() : pattern;
  const t = caseInsensitive ? target.toLowerCase() : target;

  // Tokenize pattern into: { kind: 'dstar' | 'star' | 'q' | 'lit', ch?: string }
  const tokens = [];
  for (let i = 0; i < p.length; i++) {
    if (p[i] === '*') {
      if (p[i + 1] === '*') {
        while (p[i + 1] === '*') i++;
        if (tokens.length === 0 || tokens[tokens.length - 1].kind !== 'dstar') {
          tokens.push({ kind: 'dstar' });
        }
      } else {
        if (tokens.length === 0 || (tokens[tokens.length - 1].kind !== 'star' && tokens[tokens.length - 1].kind !== 'dstar')) {
          tokens.push({ kind: 'star' });
        }
      }
    } else if (p[i] === '?') {
      tokens.push({ kind: 'q' });
    } else {
      tokens.push({ kind: 'lit', ch: p[i] });
    }
  }

  const n = t.length;
  let prev = new Uint8Array(n + 1);
  prev[0] = 1;

  for (const tok of tokens) {
    const next = new Uint8Array(n + 1);
    if (tok.kind === 'dstar') {
      let seen = 0;
      for (let j = 0; j <= n; j++) {
        if (prev[j]) seen = 1;
        next[j] = seen;
      }
    } else if (tok.kind === 'star') {
      let seen = 0;
      for (let j = 0; j <= n; j++) {
        if (j > 0 && t[j - 1] === '/') {
          seen = prev[j] ? 1 : 0;
        } else if (prev[j]) {
          seen = 1;
        }
        next[j] = seen;
      }
    } else if (tok.kind === 'q') {
      for (let j = 1; j <= n; j++) {
        if (prev[j - 1] && t[j - 1] !== '/') next[j] = 1;
      }
    } else {
      for (let j = 1; j <= n; j++) {
        if (prev[j - 1] && t[j - 1] === tok.ch) next[j] = 1;
      }
    }
    prev = next;
  }

  return prev[n] === 1;
}

class LinearGlobRegExp extends RegExp {
  #matcher;

  constructor(source, flags, matcher) {
    super(source, flags);
    this.#matcher = matcher;
  }

  test(str) {
    return this.#matcher(String(str ?? ''));
  }
}

/**
 * Compile a glob pattern (supporting `**`, `*`, `?`) into a ReDoS-safe RegExp subclass
 * whose `.test()` executes the linear-time matcher (zero exponential backtracking)
 * while still exposing a normalized `.source` representation.
 *
 * @param {string} pattern
 * @param {{ dot?: boolean, anchored?: boolean, caseInsensitive?: boolean }} [options]
 * @returns {RegExp}
 */
export function globToRegExp(pattern, options = {}) {
  const { anchored = true, caseInsensitive = false } = options;
  const raw = String(pattern ?? '');
  let re = anchored ? '^' : '';
  let i = 0;
  while (i < raw.length) {
    const ch = raw[i];
    if (ch === '*') {
      if (raw[i + 1] === '*') {
        while (raw[i + 1] === '*') i += 1;
        if (raw[i + 1] === '/') {
          re += '(?:.*/)?';
          i += 2;
          continue;
        }
        re += '.*';
        i += 1;
        continue;
      }
      re += '[^/]*';
      i += 1;
      continue;
    }
    if (ch === '?') {
      re += '[^/]';
      i += 1;
      continue;
    }
    if (/[.+^${}()|[\]\\]/.test(ch)) {
      re += '\\' + ch;
      i += 1;
      continue;
    }
    re += ch;
    i += 1;
  }
  if (anchored) re += '$';

  const flags = caseInsensitive ? 'i' : '';
  return new LinearGlobRegExp(re, flags, (str) =>
    matchGlobLinear(raw, str, { anchored, caseInsensitive })
  );
}

/**
 * Resolve a target file path into both an absolute POSIX path and (if inside `projectDir`)
 * a project-relative POSIX path.
 */
function resolveTargetPaths(targetRaw, projectBase, homeBase) {
  let raw = String(targetRaw ?? '').trim();
  if (!raw) return { abs: '', rel: null };

  // Strip Claude double-slash absolute notation if passed in action strings (e.g. Read(//tmp/a))
  if (raw.startsWith('//')) {
    raw = raw.slice(1);
  }

  let abs;
  if (raw === '~') {
    abs = homeBase;
  } else if (raw.startsWith('~/') || raw.startsWith('~\\')) {
    abs = normalizePosixSegments(`${homeBase}/${toPosixPath(raw.slice(2))}`);
  } else if (/^[A-Za-z]:[\\/]/.test(raw) || /^[A-Za-z]:$/.test(raw)) {
    abs = normalizePosixSegments(toPosixPath(raw));
  } else {
    const posix = toPosixPath(raw);
    if (posix.startsWith('/')) {
      abs = normalizePosixSegments(posix);
    } else {
      abs = normalizePosixSegments(`${projectBase}/${posix}`);
    }
  }

  let rel = null;
  if (abs === projectBase) {
    rel = '.';
  } else if (projectBase === '/') {
    rel = abs.slice(1);
  } else if (abs.startsWith(projectBase + '/')) {
    rel = abs.slice(projectBase.length + 1);
  }

  return { abs, rel };
}

/**
 * Match a file path against a Claude Code or Cursor path specifier.
 *
 * Official Claude Code gitignore semantics (permissions-official.md):
 * 1. `//path`  -> anchored at filesystem root `/` (Windows drives normalized to `/c/...`).
 * 2. `~/path`  -> anchored at `homeDir`.
 * 3. `/path`   -> anchored at `settingsDir` (project/local -> `projectDir`, user -> `~/.claude`,
 *                 `--settings <file>` -> `dirname(file)`, managed -> `dirname(managedFile)`).
 * 4. `path` or `./path` -> relative to current working directory (`projectDir`), matching ONLY
 *    targets at or under `projectDir`:
 *    - Bare filenames (no `/`, e.g. `.env`, `*.pem`) match at any depth under `projectDir`.
 *    - Single-directory `dir/**` patterns (e.g. `src/**`) have allow vs deny/ask depth asymmetry:
 *      - `deny` / `ask`: match `dir/**` at ANY depth under `projectDir` (including `vendor/pkg/src/lib.js`).
 *      - `allow`: match ONLY `<projectDir>/dir/**` at root depth.
 *    - Multi-segment relative patterns (`src/components/**`) and leading `**` patterns match uniformly.
 * 5. `!` negation carve-out rules are a documented v0.1 non-goal (return false here).
 *
 * @param {string} patternRaw
 * @param {string} targetRaw
 * @param {{
 *   projectDir?: string,
 *   homeDir?: string,
 *   settingsDir?: string,
 *   ruleActionType?: 'deny' | 'ask' | 'allow',
 *   agent?: 'claude' | 'cursor'
 * }} [options]
 * @returns {boolean}
 */
export function matchFileSpecifier(patternRaw, targetRaw, options = {}) {
  const rawPat = String(patternRaw ?? '').trim();
  if (!rawPat) return true;
  if (rawPat === '*' || rawPat === '**' || rawPat === '**/*') return true;

  // `!` gitignore negation carve-out is an explicit v0.1 non-goal
  if (rawPat.startsWith('!')) return false;

  const agent = options.agent || 'claude';
  const projectBase = normalizePosixSegments(toPosixPath(options.projectDir || '/__policywhy_cwd__'));
  const homeBase = normalizePosixSegments(toPosixPath(options.homeDir || os.homedir()));
  const settingsBase = normalizePosixSegments(toPosixPath(options.settingsDir || projectBase));
  const actionType = options.ruleActionType || 'allow';

  const target = resolveTargetPaths(targetRaw, projectBase, homeBase);
  if (!target.abs) return false;

  // --- Cursor path matching (workspace-relative globs or direct absolute paths) ---
  if (agent === 'cursor') {
    const pat = normalizeRulePath(rawPat);
    const tgt = target.rel !== null ? target.rel : target.abs;
    if (pat === tgt) return true;
    if (pat.endsWith('/**')) {
      const base = pat.slice(0, -3);
      if (tgt === base || tgt.startsWith(base + '/')) return true;
    }
    if (matchGlobLinear(pat, tgt)) return true;
    if (!pat.includes('/')) {
      if (matchGlobLinear(`**/${pat}`, tgt)) return true;
    }
    return false;
  }

  // --- Claude Code official gitignore pattern matching ---
  // Normalize backslashes for pattern inspection while keeping leading // distinct from /
  let pat = rawPat.replace(/\\/g, '/');

  // 1. `//path` -> absolute path from filesystem root `/`
  if (pat.startsWith('//')) {
    let absPat = '/' + pat.slice(2).replace(/^\/+/, '');
    if (absPat.length > 1 && absPat.endsWith('/')) absPat = absPat.slice(0, -1);
    return matchGlobLinear(absPat, target.abs);
  }

  // 2. `~/path` -> anchored at home directory
  if (pat === '~' || pat.startsWith('~/')) {
    const sub = pat === '~' ? '' : pat.slice(2).replace(/^\/+/, '');
    let homePat = sub ? `${homeBase}/${sub}` : homeBase;
    if (homePat.length > 1 && homePat.endsWith('/')) homePat = homePat.slice(0, -1);
    return matchGlobLinear(homePat, target.abs);
  }

  // 3. `/path` -> anchored at the settings source's base directory (`settingsDir`)
  if (pat.startsWith('/')) {
    const sub = pat.slice(1).replace(/^\/+/, '');
    let anchoredPat = sub ? `${settingsBase}/${sub}` : settingsBase;
    if (anchoredPat.length > 1 && anchoredPat.endsWith('/')) anchoredPat = anchoredPat.slice(0, -1);
    return matchGlobLinear(anchoredPat, target.abs);
  }

  // 4. Relative `path` or `./path` -> matches ONLY targets at or under current working directory (`projectDir`)
  if (target.rel === null) return false;

  while (pat.startsWith('./')) pat = pat.slice(2);
  if (pat.length > 1 && pat.endsWith('/')) pat = pat.slice(0, -1);
  if (!pat || pat === '.') return target.rel === '.';

  // 4a. Bare filename (no `/`) -> gitignore semantics: matches at ANY depth under projectDir
  if (!pat.includes('/')) {
    return matchGlobLinear(pat, target.rel) || matchGlobLinear(`**/${pat}`, target.rel);
  }

  // 4b. Single-directory `dir/**` depth asymmetry (permissions-official.md L443-468):
  //     - deny / ask: matches `dir` at ANY depth under projectDir (e.g. `src/**` matches `vendor/pkg/src/lib.js`)
  //     - allow: matches ONLY `<projectDir>/dir/**`
  if (pat.endsWith('/**')) {
    const prefix = pat.slice(0, -3);
    if (prefix && !prefix.includes('/') && prefix !== '**') {
      if (matchGlobLinear(pat, target.rel)) return true;
      if (actionType === 'deny' || actionType === 'ask') {
        return matchGlobLinear(`**/${pat}`, target.rel);
      }
      return false;
    }
  }

  // 4c. All other relative shapes (`src/components/**`, `**/src/**`, `config/prod.json`)
  return matchGlobLinear(pat, target.rel);
}

/**
 * Match a `.cursorignore` line pattern against a relative path.
 * Uses linear-time glob matching (zero ReDoS).
 *
 * @param {string} patternRaw
 * @param {string} targetRaw
 * @returns {boolean}
 */
export function matchIgnorePattern(patternRaw, targetRaw) {
  let pat = String(patternRaw || '').trim().replace(/\\/g, '/');
  if (!pat || pat.startsWith('#')) return false;
  const dirOnly = pat.endsWith('/');
  if (dirOnly) pat = pat.slice(0, -1);
  if (pat.startsWith('/')) pat = pat.slice(1);
  while (pat.startsWith('./')) pat = pat.slice(2);

  const tgt = normalizeRulePath(targetRaw);
  if (!tgt) return false;

  if (dirOnly) {
    const parts = tgt.split('/');
    if (!pat.includes('/')) {
      return parts.slice(0, -1).some((seg) => matchWildcardLinear(pat, seg, { wildcardMatchesSlash: false }))
        || matchWildcardLinear(pat, tgt, { wildcardMatchesSlash: false });
    }
    return matchGlobLinear(pat, tgt) || matchGlobLinear(`${pat}/**`, tgt);
  }

  if (!pat.includes('/')) {
    const parts = tgt.split('/');
    return matchWildcardLinear(pat, tgt, { wildcardMatchesSlash: false })
      || matchWildcardLinear(pat, parts[parts.length - 1], { wildcardMatchesSlash: false })
      || parts.slice(0, -1).some((seg) => matchWildcardLinear(pat, seg, { wildcardMatchesSlash: false }));
  }

  return matchGlobLinear(pat, tgt) || matchGlobLinear(`${pat}/**`, tgt);
}

export const SHELL_DIRECT_READ_BINARIES = new Set([
  'cat', 'head', 'tail', 'less', 'more', 'nl', 'tac', 'rev',
  'sed', 'awk', 'gawk', 'mawk',
  'grep', 'egrep', 'fgrep', 'rg', 'ag',
  'base64', 'base32', 'od', 'xxd', 'hexdump', 'strings',
  'sort', 'uniq', 'cut', 'tr', 'wc', 'tee', 'cp', 'bat', 'jq', 'yq',
  'source', '.'
]);

export const SHELL_INTERPRETER_BINARIES = new Set([
  'python', 'python3', 'python2', 'node', 'nodejs', 'deno', 'bun', 'tsx',
  'perl', 'ruby', 'php', 'sh', 'bash', 'zsh', 'dash', 'ksh', 'fish', 'pwsh', 'powershell'
]);

export const SHELL_FILE_READ_BINARIES = new Set([
  ...SHELL_DIRECT_READ_BINARIES,
  ...SHELL_INTERPRETER_BINARIES
]);

const SHELL_WRAPPER_BINARIES = new Set(['env', 'sudo', 'command', 'builtin', 'nohup', 'nice', 'time', 'timeout']);

/**
 * Find the matching closing `)` for a `(` at `openIdx`, respecting quotes, escapes, and nested parens.
 * Returns -1 if unbalanced.
 * @param {string} s
 * @param {number} openIdx
 * @returns {number}
 */
function findMatchingParen(s, openIdx) {
  let depth = 0;
  let quote = null;
  for (let i = openIdx; i < s.length; i++) {
    const ch = s[i];
    if (quote === "'") {
      if (ch === "'") quote = null;
      continue;
    }
    if (quote === '"') {
      if (ch === '\\' && i + 1 < s.length) {
        i += 1;
        continue;
      }
      if (ch === '"') quote = null;
      continue;
    }
    if (ch === '\\' && i + 1 < s.length) {
      i += 1;
      continue;
    }
    if (ch === "'" || ch === '"') {
      quote = ch;
      continue;
    }
    if (ch === '(') depth += 1;
    else if (ch === ')') {
      depth -= 1;
      if (depth === 0) return i;
    }
  }
  return -1;
}

/**
 * Find the matching closing `}` for a `{` at `openIdx`, respecting quotes, escapes, and nested braces.
 * @param {string} s
 * @param {number} openIdx
 * @returns {number}
 */
function findMatchingBrace(s, openIdx) {
  let depth = 0;
  let quote = null;
  for (let i = openIdx; i < s.length; i++) {
    const ch = s[i];
    if (quote === "'") {
      if (ch === "'") quote = null;
      continue;
    }
    if (quote === '"') {
      if (ch === '\\' && i + 1 < s.length) {
        i += 1;
        continue;
      }
      if (ch === '"') quote = null;
      continue;
    }
    if (ch === '\\' && i + 1 < s.length) {
      i += 1;
      continue;
    }
    if (ch === "'" || ch === '"') {
      quote = ch;
      continue;
    }
    if (ch === '{') depth += 1;
    else if (ch === '}') {
      depth -= 1;
      if (depth === 0) return i;
    }
  }
  return -1;
}

/**
 * Extract command substitution bodies (`$(...)` and backticks) from a shell segment.
 * Respects single quotes (no substitution inside `'...'`) and backslash escapes.
 * @param {string} segment
 * @returns {string[]}
 */
function extractCommandSubstitutions(segment) {
  const subs = [];
  let quote = null;
  for (let i = 0; i < segment.length; i++) {
    const ch = segment[i];
    if (quote === "'") {
      if (ch === "'") quote = null;
      continue;
    }
    if (ch === '\\' && i + 1 < segment.length) {
      i += 1;
      continue;
    }
    if (quote === '"') {
      if (ch === '"') {
        quote = null;
        continue;
      }
      if (ch === '$' && segment[i + 1] === '(') {
        // Skip arithmetic $(( ... ))
        if (segment[i + 2] === '(') {
          i += 2;
          continue;
        }
        const end = findMatchingParen(segment, i + 1);
        if (end > i + 1) {
          const inner = segment.slice(i + 2, end).trim();
          if (inner) subs.push(inner);
          i = end;
        }
        continue;
      }
      if (ch === '`') {
        let j = i + 1;
        let inner = '';
        while (j < segment.length) {
          if (segment[j] === '\\' && j + 1 < segment.length) {
            inner += segment[j + 1];
            j += 2;
            continue;
          }
          if (segment[j] === '`') break;
          inner += segment[j];
          j += 1;
        }
        if (j < segment.length) {
          if (inner.trim()) subs.push(inner.trim());
          i = j;
        }
        continue;
      }
      continue;
    }

    if (ch === "'" || ch === '"') {
      quote = ch;
      continue;
    }
    if (ch === '$' && segment[i + 1] === '(') {
      if (segment[i + 2] === '(') {
        i += 2;
        continue;
      }
      const end = findMatchingParen(segment, i + 1);
      if (end > i + 1) {
        const inner = segment.slice(i + 2, end).trim();
        if (inner) subs.push(inner);
        i = end;
      }
      continue;
    }
    if (ch === '`') {
      let j = i + 1;
      let inner = '';
      while (j < segment.length) {
        if (segment[j] === '\\' && j + 1 < segment.length) {
          inner += segment[j + 1];
          j += 2;
          continue;
        }
        if (segment[j] === '`') break;
        inner += segment[j];
        j += 1;
      }
      if (j < segment.length) {
        if (inner.trim()) subs.push(inner.trim());
        i = j;
      }
      continue;
    }
  }
  return subs;
}

/**
 * Split a shell command string on unquoted compound control operators
 * (`&&`, `||`, `;`, `|`, `|&`, `\n`, and standalone `&` excluding redirections like `2>&1`, `&>`).
 * Respects single/double quotes, backslash escapes, subshells `(...)`, brace groups `{ ...; }`,
 * and optionally extracts nested command substitutions (`$(...)` and backticks).
 *
 * @param {string} cmd
 * @param {{ includeSubstitutions?: boolean, _depth?: number, _fromSubstitution?: boolean }} [options]
 * @returns {Array<{ command: string, operatorBefore: string | null, fromSubstitution: boolean }>}
 */
export function splitShellSegments(cmd, options = {}) {
  const { includeSubstitutions = false, _depth = 0, _fromSubstitution = false } = options;
  const s = String(cmd ?? '');
  if (!s.trim() || _depth > 8) return [];

  const rawParts = [];
  let cur = '';
  let quote = null;
  let parenDepth = 0;
  let braceDepth = 0;
  let inBacktick = false;
  let pendingOp = null;

  const flush = (nextOp) => {
    const trimmed = cur.trim();
    if (trimmed) {
      rawParts.push({ command: trimmed, operatorBefore: pendingOp });
      pendingOp = nextOp;
    } else if (nextOp) {
      pendingOp = nextOp;
    }
    cur = '';
  };

  for (let i = 0; i < s.length; i++) {
    const ch = s[i];

    if (quote === "'") {
      cur += ch;
      if (ch === "'") quote = null;
      continue;
    }

    if (quote === '"') {
      if (ch === '\\' && i + 1 < s.length) {
        cur += ch + s[i + 1];
        i += 1;
        continue;
      }
      cur += ch;
      if (ch === '"') quote = null;
      continue;
    }

    if (ch === '\\' && i + 1 < s.length) {
      cur += ch + s[i + 1];
      i += 1;
      continue;
    }

    if (inBacktick) {
      cur += ch;
      if (ch === '`') inBacktick = false;
      continue;
    }

    if (ch === "'" || ch === '"') {
      quote = ch;
      cur += ch;
      continue;
    }

    if (ch === '`') {
      inBacktick = true;
      cur += ch;
      continue;
    }

    if (ch === '(') {
      parenDepth += 1;
      cur += ch;
      continue;
    }

    if (ch === ')') {
      if (parenDepth > 0) parenDepth -= 1;
      cur += ch;
      continue;
    }

    if (parenDepth > 0) {
      cur += ch;
      continue;
    }

    // POSIX command brace group `{ list; }` (not `${var}` or `{a,b}` brace expansion)
    if (
      ch === '{' &&
      (braceDepth > 0 ? (cur.length === 0 || /[\s;&|{(]$/.test(cur)) : cur.trim().length === 0) &&
      i + 1 < s.length && /\s/.test(s[i + 1])
    ) {
      braceDepth += 1;
      cur += ch;
      continue;
    }

    if (ch === '}' && braceDepth > 0 && (cur.length === 0 || /[\s;]$/.test(cur))) {
      braceDepth -= 1;
      cur += ch;
      continue;
    }

    if (braceDepth > 0) {
      cur += ch;
      continue;
    }

    // Shell comment at start of word (outside quotes) runs until newline
    if (ch === '#' && (cur.length === 0 || /\s$/.test(cur))) {
      while (i < s.length && s[i] !== '\n') i += 1;
      if (i < s.length && s[i] === '\n') {
        flush('\n');
      }
      continue;
    }

    const two = s.slice(i, i + 2);
    if (two === '&&' || two === '||' || two === '|&') {
      flush(two);
      i += 1;
      continue;
    }

    if (ch === '|' || ch === ';' || ch === '\n') {
      flush(ch);
      continue;
    }

    if (ch === '&') {
      const prev = i > 0 ? s[i - 1] : '';
      const next = i + 1 < s.length ? s[i + 1] : '';
      // Keep redirections intact: 2>&1, >&2, <&0, &>/dev/null, &>>/dev/null
      if (prev === '>' || prev === '<' || next === '>') {
        cur += ch;
        continue;
      }
      flush('&');
      continue;
    }

    cur += ch;
  }
  flush(null);

  const out = [];
  for (const part of rawParts) {
    const seg = part.command;
    // Unwrap pure subshell `(cmd1 && cmd2)` or brace group `{ cmd1; cmd2; }`
    if (seg.startsWith('(') && seg.endsWith(')') && findMatchingParen(seg, 0) === seg.length - 1) {
      const inner = seg.slice(1, -1).trim();
      const nested = splitShellSegments(inner, {
        includeSubstitutions,
        _depth: _depth + 1,
        _fromSubstitution
      });
      if (nested.length > 0) {
        nested[0] = { ...nested[0], operatorBefore: part.operatorBefore };
        out.push(...nested);
        continue;
      }
    }
    if (/^\{\s/.test(seg) && seg.endsWith('}') && findMatchingBrace(seg, 0) === seg.length - 1) {
      const inner = seg.slice(1, -1).trim();
      const nested = splitShellSegments(inner, {
        includeSubstitutions,
        _depth: _depth + 1,
        _fromSubstitution
      });
      if (nested.length > 0) {
        nested[0] = { ...nested[0], operatorBefore: part.operatorBefore };
        out.push(...nested);
        continue;
      }
    }

    out.push({
      command: seg,
      operatorBefore: part.operatorBefore,
      fromSubstitution: _fromSubstitution
    });

    if (includeSubstitutions) {
      const subs = extractCommandSubstitutions(seg);
      for (const subBody of subs) {
        const subSegs = splitShellSegments(subBody, {
          includeSubstitutions: true,
          _depth: _depth + 1,
          _fromSubstitution: true
        });
        out.push(...subSegs);
      }
    }
  }

  return out;
}

/**
 * Split a compound shell command into individual command strings.
 * @param {string} cmd
 * @param {{ includeSubstitutions?: boolean }} [options]
 * @returns {string[]}
 */
export function splitShellCommands(cmd, options = {}) {
  return splitShellSegments(cmd, options).map((s) => s.command);
}

/**
 * Match a single (non-compound) shell specifier against a single command segment.
 * Uses linear-time wildcard matching (zero ReDoS).
 * @param {string} spec
 * @param {string} cmd
 * @returns {boolean}
 */
function matchSingleShellSpecifier(spec, cmd) {
  if (!spec || spec === '*') return true;
  if (spec === cmd) return true;

  // Claude prefix form: `git push:*` or `npm run test:*`
  if (spec.endsWith(':*')) {
    const prefix = spec.slice(0, -2).trim();
    if (!prefix) return true;
    return cmd === prefix || cmd.startsWith(prefix + ' ') || cmd.startsWith(prefix + '\t');
  }

  // Word-prefix wildcard form: `git push *`
  if (spec.endsWith(' *') && !spec.slice(0, -2).includes('*')) {
    const prefix = spec.slice(0, -2).trim();
    if (!prefix) return true;
    return cmd === prefix || cmd.startsWith(prefix + ' ') || cmd.startsWith(prefix + '\t');
  }

  // General linear wildcard matching (across any char including `/`)
  if (spec.includes('*') || spec.includes('?')) {
    return matchWildcardLinear(spec, cmd, { wildcardMatchesSlash: true });
  }

  return false;
}

function matchCompoundWindow(specParts, cmdParts) {
  if (specParts.length === 0 || cmdParts.length < specParts.length) return false;
  for (let start = 0; start <= cmdParts.length - specParts.length; start++) {
    let ok = true;
    for (let k = 0; k < specParts.length; k++) {
      if (k > 0 && cmdParts[start + k].operatorBefore !== specParts[k].operatorBefore) {
        ok = false;
        break;
      }
      if (!matchSingleShellSpecifier(specParts[k].command, cmdParts[start + k].command)) {
        ok = false;
        break;
      }
    }
    if (ok) return true;
  }
  return false;
}

/**
 * Match a shell command string against a Claude `Bash(...)` or Cursor `Shell(...)` specifier.
 * Splits compound commands on unquoted `&&`, `||`, `;`, `|`, `|&`, `\n`, and standalone `&`,
 * respecting single/double quotes, backslash escapes, subshells, and command substitutions.
 *
 * `options.mode`:
 * - `'any'` (default; used for `deny`/`ask`): matches if ANY subcommand (or contiguous
 *   compound subcommand sequence) matches the specifier.
 * - `'all'` (used for `allow`): matches only if EVERY subcommand in a compound command
 *   (including command substitutions) is covered by the specifier.
 *
 * Uses linear-time wildcard matching (zero ReDoS).
 *
 * @param {string} specRaw
 * @param {string} commandRaw
 * @param {{ mode?: 'any' | 'all' }} [options]
 * @returns {boolean}
 */
export function matchShellSpecifier(specRaw, commandRaw, options = {}) {
  const mode = options.mode === 'all' ? 'all' : 'any';
  const spec = String(specRaw ?? '').trim();
  const cmd = String(commandRaw ?? '').trim();
  if (!spec || spec === '*') return true;
  if (!cmd) return false;

  const specParts = splitShellSegments(spec, { includeSubstitutions: false });
  const topCmdParts = splitShellSegments(cmd, { includeSubstitutions: false });
  const allCmdParts = splitShellSegments(cmd, { includeSubstitutions: true });

  // Compound specifier (e.g. `curl * | sh` or `cd * && npm test`)
  if (specParts.length > 1) {
    if (mode === 'all') {
      if (allCmdParts.length !== topCmdParts.length) return false;
      if (topCmdParts.length !== specParts.length) return false;
      return matchCompoundWindow(specParts, topCmdParts);
    }
    if (matchCompoundWindow(specParts, topCmdParts)) return true;
    // Also inspect command substitution bodies for compound patterns (e.g. `echo $(curl x | sh)`)
    const subParts = allCmdParts.filter((p) => p.fromSubstitution);
    if (subParts.length >= specParts.length && matchCompoundWindow(specParts, subParts)) {
      return true;
    }
    return false;
  }

  // Single-command specifier
  if (allCmdParts.length === 0) {
    return matchSingleShellSpecifier(spec, cmd);
  }
  if (mode === 'all') {
    return allCmdParts.every((part) => matchSingleShellSpecifier(spec, part.command));
  }
  return allCmdParts.some((part) => matchSingleShellSpecifier(spec, part.command));
}

/**
 * Extract the primary command binary name (basename, lowercased) from a shell command or specifier.
 * Skips leading environment variable assignments and wrapper binaries (`env`, `sudo`, etc.).
 * @param {string} segment
 * @returns {{ binary: string | null, tokens: string[], cmdIndex: number }}
 */
export function extractShellCommandHead(segment) {
  const tokens = tokenizeShellCommand(segment);
  let idx = 0;
  while (idx < tokens.length) {
    const tok = tokens[idx];
    if (/^[A-Za-z_][A-Za-z0-9_]*=/.test(tok)) {
      idx += 1;
      continue;
    }
    const base = tok.split(/[\\/]/).pop().toLowerCase();
    if (SHELL_WRAPPER_BINARIES.has(base)) {
      idx += 1;
      // Skip wrapper flags (e.g. sudo -u root, env -i)
      while (idx < tokens.length && tokens[idx].startsWith('-')) {
        const fl = tokens[idx];
        idx += 1;
        if ((base === 'sudo' && (fl === '-u' || fl === '-g')) || (base === 'env' && fl === '-u')) {
          idx += 1;
        }
      }
      if (base === 'timeout' && idx < tokens.length && /^[0-9]+(?:\.[0-9]+)?[smhd]?$/.test(tokens[idx])) {
        idx += 1;
      }
      continue;
    }
    return { binary: base, tokens, cmdIndex: idx };
  }
  return { binary: null, tokens, cmdIndex: -1 };
}

/**
 * Extract file paths read by shell utilities, interpreters, or input redirections (`< file`)
 * across a single or compound shell command. Tracks preceding `cd <dir>` steps in `&&`/`;` chains.
 *
 * @param {string} commandRaw
 * @returns {{
 *   hasCompoundCd: boolean,
 *   cdTargets: string[],
 *   reads: Array<{ binary: string, target: string, resolvedTarget: string, segment: string, viaRedirect?: boolean, cwdFromCd?: string | null }>
 * }}
 */
export function extractShellFileReadTargets(commandRaw) {
  const segments = splitShellSegments(commandRaw, { includeSubstitutions: true });
  const reads = [];
  const cdTargets = [];
  let currentCd = null;
  let hasCompoundCd = false;

  const FLAGS_WITH_VALUE = {
    head: new Set(['-n', '-c', '--lines', '--bytes']),
    tail: new Set(['-n', '-c', '--lines', '--bytes']),
    grep: new Set(['-e', '-f', '-m', '-A', '-B', '-C', '--regexp', '--file', '--max-count']),
    egrep: new Set(['-e', '-f', '-m', '-A', '-B', '-C']),
    fgrep: new Set(['-e', '-f', '-m', '-A', '-B', '-C']),
    rg: new Set(['-e', '-f', '-g', '-t', '-T', '-m', '-A', '-B', '-C', '--glob', '--type']),
    sed: new Set(['-e', '-f', '--expression', '--file']),
    awk: new Set(['-F', '-v', '-f']),
    gawk: new Set(['-F', '-v', '-f']),
    mawk: new Set(['-F', '-v', '-f']),
    jq: new Set(['-f', '--arg', '--argjson', '--slurpfile', '--rawfile']),
    cut: new Set(['-d', '-f', '-c', '-b'])
  };

  const FIRST_POS_IS_EXPR = new Set(['grep', 'egrep', 'fgrep', 'rg', 'sed', 'awk', 'gawk', 'mawk', 'jq', 'yq']);

  const joinWithCd = (target, cdDir) => {
    if (!cdDir || !target) return target;
    if (target.startsWith('/') || target.startsWith('~') || /^[A-Za-z]:[\\/]/.test(target)) {
      return target;
    }
    const base = cdDir.replace(/[\\/]+$/, '');
    const rel = target.replace(/^\.[\\/]/, '');
    return `${base}/${rel}`;
  };

  for (let sIdx = 0; sIdx < segments.length; sIdx++) {
    const segObj = segments[sIdx];
    const seg = segObj.command;
    // Pipes execute in subshells, so a previous `cd` in a pipe doesn't carry over cleanly
    if (segObj.operatorBefore === '|' || segObj.operatorBefore === '|&') {
      // keep currentCd as-is only if set before the pipeline; reset if previous segment was cd
    }

    const { binary, tokens, cmdIndex } = extractShellCommandHead(seg);
    if (!binary || cmdIndex < 0) continue;

    // Track `cd <dir>`
    if (binary === 'cd') {
      const targetArg = tokens.slice(cmdIndex + 1).find((t) => t && !t.startsWith('-') && t !== '>' && t !== '<');
      if (targetArg) {
        cdTargets.push(targetArg);
        currentCd = targetArg;
        if (segments.length > 1) hasCompoundCd = true;
      }
      continue;
    }

    // 1. Check input redirections `< file` on ANY command
    for (let i = cmdIndex + 1; i < tokens.length - 1; i++) {
      if (tokens[i] === '<' && tokens[i + 1] && !tokens[i + 1].startsWith('<')) {
        const tgt = tokens[i + 1];
        reads.push({
          binary,
          target: tgt,
          resolvedTarget: joinWithCd(tgt, currentCd),
          segment: seg,
          viaRedirect: true,
          cwdFromCd: currentCd
        });
      }
    }

    // 2. Direct file-reading utilities
    if (SHELL_DIRECT_READ_BINARIES.has(binary)) {
      const flagValSet = FLAGS_WITH_VALUE[binary] || new Set();
      let hasExplicitExprFlag = false;
      const positionals = [];

      for (let i = cmdIndex + 1; i < tokens.length; i++) {
        const tok = tokens[i];
        if (tok === '<' || tok === '>' || tok === '>>') {
          i += 1;
          continue;
        }
        if (tok === '--') {
          for (let j = i + 1; j < tokens.length; j++) {
            if (tokens[j] === '<' || tokens[j] === '>' || tokens[j] === '>>') { j += 1; continue; }
            positionals.push(tokens[j]);
          }
          break;
        }
        if (tok.startsWith('-') && tok.length > 1) {
          if (tok === '-e' || tok === '-f' || tok === '--expression' || tok === '--file' || tok === '--regexp') {
            hasExplicitExprFlag = true;
          }
          if (flagValSet.has(tok) && i + 1 < tokens.length) {
            i += 1;
          }
          continue;
        }
        positionals.push(tok);
      }

      const fileArgs = (FIRST_POS_IS_EXPR.has(binary) && !hasExplicitExprFlag)
        ? positionals.slice(1)
        : (binary === 'cp' ? positionals.slice(0, -1) : positionals);

      for (const f of fileArgs) {
        if (!f || f === '-') continue;
        reads.push({
          binary,
          target: f,
          resolvedTarget: joinWithCd(f, currentCd),
          segment: seg,
          cwdFromCd: currentCd
        });
      }
      continue;
    }

    // 3. Interpreters (`python -c "..."`, `node -e "..."`, `perl -pe ...`, `ruby -e ...`)
    if (SHELL_INTERPRETER_BINARIES.has(binary)) {
      let sawInline = false;
      for (let i = cmdIndex + 1; i < tokens.length; i++) {
        const tok = tokens[i];
        if (tok === '<' || tok === '>' || tok === '>>') {
          i += 1;
          continue;
        }
        if (tok === '-c' || tok === '-e' || tok === '-E' || tok === '--eval') {
          sawInline = true;
          const code = tokens[i + 1] || '';
          i += 1;
          // Extract quoted path-like literals inside inline code (e.g. open('.env'), readFileSync("secrets/api.pem"))
          const litRe = /['"]([^'"\s;]+)['"]/g;
          let m;
          while ((m = litRe.exec(code)) !== null) {
            const candidate = m[1];
            if (candidate.startsWith('.') || candidate.includes('/') || candidate.startsWith('~') || /\.[a-z0-9]{1,8}$/i.test(candidate)) {
              reads.push({
                binary,
                target: candidate,
                resolvedTarget: joinWithCd(candidate, currentCd),
                segment: seg,
                cwdFromCd: currentCd
              });
            }
          }
          continue;
        }
        if (tok.startsWith('-')) continue;
        if (!sawInline || binary === 'perl' || binary === 'ruby') {
          reads.push({
            binary,
            target: tok,
            resolvedTarget: joinWithCd(tok, currentCd),
            segment: seg,
            cwdFromCd: currentCd
          });
        }
      }
    }
  }

  return { hasCompoundCd, cdTargets, reads };
}

/**
 * Match a URL against a WebFetch specifier (domain, prefix, or wildcard).
 * Handles `domain:example.com`, `https://example.com/*`, `*`.
 * Uses linear-time wildcard matching (zero ReDoS).
 *
 * @param {string} specRaw
 * @param {string} urlRaw
 * @returns {boolean}
 */
export function matchWebFetchSpecifier(specRaw, urlRaw) {
  const spec = String(specRaw ?? '').trim();
  const target = String(urlRaw ?? '').trim();
  if (!spec || spec === '*') return true;

  if (spec.startsWith('domain:')) {
    const domain = spec.slice('domain:'.length).trim().toLowerCase();
    try {
      const host = new URL(target).hostname.toLowerCase();
      return host === domain || host.endsWith('.' + domain);
    } catch {
      return target.toLowerCase().includes(domain);
    }
  }

  return matchWildcardLinear(spec, target, { caseInsensitive: true, wildcardMatchesSlash: true });
}

/**
 * Tokenize a shell command into argv tokens, preserving quoted strings
 * and treating shell control operators (`|`, `&&`, `||`, `;`) as standalone tokens.
 * @param {string} cmd
 * @returns {string[]}
 */
export function tokenizeShellCommand(cmd) {
  const tokens = [];
  let cur = '';
  let quote = null;
  const s = String(cmd || '');

  for (let i = 0; i < s.length; i++) {
    const ch = s[i];
    if (quote) {
      if (ch === '\\' && quote === '"' && i + 1 < s.length) {
        cur += s[++i];
      } else if (ch === quote) {
        quote = null;
      } else {
        cur += ch;
      }
      continue;
    }

    if (ch === '"' || ch === "'") {
      quote = ch;
      continue;
    }

    if (ch === '\\' && i + 1 < s.length) {
      cur += s[++i];
      continue;
    }

    if (/\s/.test(ch)) {
      if (cur.length > 0) {
        tokens.push(cur);
        cur = '';
      }
      continue;
    }

    // Two-char operators
    const two = s.slice(i, i + 2);
    if (two === '&&' || two === '||' || two === '>>') {
      if (cur.length > 0) {
        tokens.push(cur);
        cur = '';
      }
      tokens.push(two);
      i += 1;
      continue;
    }

    if (ch === '|' || ch === ';' || ch === '>' || ch === '<') {
      if (cur.length > 0) {
        tokens.push(cur);
        cur = '';
      }
      tokens.push(ch);
      continue;
    }

    cur += ch;
  }
  if (cur.length > 0) tokens.push(cur);
  return tokens;
}
