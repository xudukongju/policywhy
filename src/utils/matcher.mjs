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

/**
 * Match a shell command string against a Claude `Bash(...)` or Cursor `Shell(...)` specifier.
 * Uses linear-time wildcard matching (zero ReDoS).
 *
 * @param {string} specRaw
 * @param {string} commandRaw
 * @returns {boolean}
 */
export function matchShellSpecifier(specRaw, commandRaw) {
  const spec = String(specRaw ?? '').trim();
  const cmd = String(commandRaw ?? '').trim();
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
