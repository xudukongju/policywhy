/**
 * Starlark `.rules` parser & offline self-test evaluator for Codex CLI.
 * Supports:
 *   - prefix_rule(pattern=[...], decision="allow"|"prompt"|"forbidden", justification=..., match=[...], not_match=[...])
 *   - host_executable(...)
 *   - 1-based line numbers for every rule call
 *   - strictest-wins conflict resolution: forbidden > prompt > allow
 *   - offline execution of match / not_match assertions & shadowed/dead-rule detection
 */

import { splitShellCommands, tokenizeShellCommand } from '../utils/matcher.mjs';

export const CODEX_DECISION_RANK = {
  allow: 1,
  prompt: 2,
  forbidden: 3
};

/**
 * Tokenize a Starlark `.rules` file with 1-based line numbers.
 * @param {string} source
 */
function tokenizeStarlark(source) {
  const text = source.charCodeAt(0) === 0xfeff ? source.slice(1) : source;
  const len = text.length;
  const tokens = [];
  let pos = 0;
  let line = 1;

  function peek(offset = 0) {
    return pos + offset < len ? text[pos + offset] : '';
  }

  function advance() {
    const ch = text[pos++];
    if (ch === '\n') line += 1;
    return ch;
  }

  function readString(quoteChar) {
    const startLine = line;
    const triple = peek() === quoteChar && peek(1) === quoteChar && peek(2) === quoteChar;
    if (triple) {
      advance(); advance(); advance();
    } else {
      advance();
    }
    let out = '';
    while (pos < len) {
      if (triple) {
        if (peek() === quoteChar && peek(1) === quoteChar && peek(2) === quoteChar) {
          advance(); advance(); advance();
          return { type: 'string', value: out, line: startLine };
        }
      } else if (peek() === quoteChar) {
        advance();
        return { type: 'string', value: out, line: startLine };
      }
      const ch = advance();
      if (ch === '\\' && pos < len) {
        const esc = advance();
        if (esc === 'n') out += '\n';
        else if (esc === 't') out += '\t';
        else if (esc === 'r') out += '\r';
        else out += esc;
      } else {
        out += ch;
      }
    }
    throw new Error(`Unterminated string starting at line ${startLine}`);
  }

  while (pos < len) {
    const ch = peek();
    if (ch === ' ' || ch === '\t' || ch === '\r' || ch === '\n') {
      advance();
      continue;
    }
    if (ch === '#') {
      while (pos < len && peek() !== '\n') advance();
      continue;
    }
    if (ch === '"' || ch === "'") {
      tokens.push(readString(ch));
      continue;
    }
    // Raw string r"..." / r'...'
    if ((ch === 'r' || ch === 'R') && (peek(1) === '"' || peek(1) === "'")) {
      const startLine = line;
      advance();
      const q = advance();
      let out = '';
      while (pos < len && peek() !== q) out += advance();
      if (peek() === q) advance();
      tokens.push({ type: 'string', value: out, line: startLine });
      continue;
    }
    if ('()[],:={}'.includes(ch)) {
      tokens.push({ type: 'punct', value: advance(), line });
      continue;
    }
    if (/[0-9]/.test(ch) || (ch === '-' && /[0-9]/.test(peek(1)))) {
      const startLine = line;
      let raw = advance();
      while (pos < len && /[0-9._]/.test(peek())) raw += advance();
      tokens.push({ type: 'number', value: Number(raw.replace(/_/g, '')), line: startLine });
      continue;
    }
    if (/[A-Za-z_]/.test(ch)) {
      const startLine = line;
      let ident = '';
      while (pos < len && /[A-Za-z0-9_]/.test(peek())) ident += advance();
      if (ident === 'True') tokens.push({ type: 'boolean', value: true, line: startLine });
      else if (ident === 'False') tokens.push({ type: 'boolean', value: false, line: startLine });
      else if (ident === 'None') tokens.push({ type: 'null', value: null, line: startLine });
      else tokens.push({ type: 'ident', value: ident, line: startLine });
      continue;
    }
    // Skip unknown punctuation gracefully (e.g. operators in unused expressions)
    tokens.push({ type: 'other', value: advance(), line });
  }

  return tokens;
}

/**
 * Parse a Codex Starlark `.rules` file.
 * @param {string} source
 * @param {string} [file='<inline>']
 * @returns {{
 *   prefixRules: Array<object>,
 *   hostExecutables: Array<object>,
 *   errors: Array<{ message: string, line: number }>
 * }}
 */
export function parseStarlarkRules(source, file = '<inline>') {
  const prefixRules = [];
  const hostExecutables = [];
  const errors = [];

  let tokens;
  try {
    tokens = tokenizeStarlark(source);
  } catch (err) {
    errors.push({ message: err.message, line: 1 });
    return { prefixRules, hostExecutables, errors };
  }

  let idx = 0;
  function peek(offset = 0) {
    return tokens[idx + offset] || null;
  }
  function next() {
    return tokens[idx++] || null;
  }

  function parseExpr() {
    const tok = peek();
    if (!tok) return null;
    if (tok.type === 'string' || tok.type === 'number' || tok.type === 'boolean' || tok.type === 'null') {
      next();
      // Handle adjacent string literal concatenation (Starlark/Python allows "a" "b")
      if (tok.type === 'string') {
        let val = tok.value;
        while (peek() && peek().type === 'string') {
          val += next().value;
        }
        return val;
      }
      return tok.value;
    }
    if (tok.type === 'punct' && (tok.value === '[' || tok.value === '(')) {
      const closeChar = tok.value === '[' ? ']' : ')';
      next();
      const arr = [];
      while (peek() && !(peek().type === 'punct' && peek().value === closeChar)) {
        arr.push(parseExpr());
        if (peek() && peek().type === 'punct' && peek().value === ',') {
          next();
        } else {
          break;
        }
      }
      if (peek() && peek().type === 'punct' && peek().value === closeChar) next();
      return arr;
    }
    if (tok.type === 'punct' && tok.value === '{') {
      next();
      const obj = {};
      while (peek() && !(peek().type === 'punct' && peek().value === '}')) {
        const k = parseExpr();
        if (peek() && peek().type === 'punct' && peek().value === ':') next();
        const v = parseExpr();
        obj[String(k)] = v;
        if (peek() && peek().type === 'punct' && peek().value === ',') {
          next();
        } else {
          break;
        }
      }
      if (peek() && peek().type === 'punct' && peek().value === '}') next();
      return obj;
    }
    if (tok.type === 'ident') {
      const ident = next();
      if (peek() && peek().type === 'punct' && peek().value === '(') {
        return parseCall(ident);
      }
      return ident.value;
    }
    next();
    return null;
  }

  function parseCall(identTok) {
    next(); // '('
    const args = [];
    const kwargs = {};
    while (peek() && !(peek().type === 'punct' && peek().value === ')')) {
      const cur = peek();
      const after = peek(1);
      if (cur.type === 'ident' && after && after.type === 'punct' && after.value === '=') {
        const key = next().value;
        next(); // '='
        kwargs[key] = parseExpr();
      } else {
        args.push(parseExpr());
      }
      if (peek() && peek().type === 'punct' && peek().value === ',') {
        next();
      } else if (peek() && !(peek().type === 'punct' && peek().value === ')')) {
        // Recover cleanly from unexpected tokens
        next();
      }
    }
    if (peek() && peek().type === 'punct' && peek().value === ')') next();
    return { __call: identTok.value, line: identTok.line, args, kwargs };
  }

  while (idx < tokens.length) {
    const tok = peek();
    if (tok.type === 'ident' && peek(1)?.type === 'punct' && peek(1)?.value === '(') {
      const ident = next();
      const call = parseCall(ident);
      if (call.__call === 'prefix_rule') {
        const pattern = Array.isArray(call.kwargs.pattern)
          ? call.kwargs.pattern
          : (Array.isArray(call.args[0]) ? call.args[0] : []);
        const decision = String(call.kwargs.decision || 'allow').toLowerCase();
        const justification = call.kwargs.justification != null ? String(call.kwargs.justification) : null;
        const match = Array.isArray(call.kwargs.match) ? call.kwargs.match : [];
        const not_match = Array.isArray(call.kwargs.not_match) ? call.kwargs.not_match : [];
        if (!CODEX_DECISION_RANK[decision]) {
          errors.push({
            message: `Invalid decision "${decision}" in prefix_rule`,
            line: call.line
          });
        }
        prefixRules.push({
          kind: 'prefix_rule',
          file,
          line: call.line,
          pattern,
          decision,
          justification,
          match,
          not_match,
          raw: `prefix_rule(pattern=${JSON.stringify(pattern)}, decision="${decision}")`
        });
      } else if (call.__call === 'host_executable') {
        hostExecutables.push({
          kind: 'host_executable',
          file,
          line: call.line,
          name: call.kwargs.name || call.args[0] || null,
          args: call.args,
          kwargs: call.kwargs,
          raw: `host_executable(${call.kwargs.name ? `name="${call.kwargs.name}"` : JSON.stringify(call.args)})`
        });
      }
    } else {
      next();
    }
  }

  return { prefixRules, hostExecutables, errors };
}

/**
 * Convert a command sample (string or token array) into argv tokens.
 * @param {string|string[]} sample
 * @returns {string[]}
 */
export function normalizeCommandTokens(sample) {
  if (Array.isArray(sample)) return sample.map((s) => String(s));
  return tokenizeShellCommand(String(sample || ''));
}

const SHELL_CONTROL_TOKENS = new Set(['&&', '||', ';', '|', '|&', '&']);

/**
 * Split a command (raw shell string or argv token array) into per-subcommand argv token lists.
 * Respects shell quoting and escapes when given a string, and splits only on standalone
 * control-operator tokens when given a pre-tokenized array.
 * @param {string|string[]} sample
 * @returns {string[][]}
 */
export function splitCommandTokenSegments(sample) {
  if (Array.isArray(sample)) {
    const segs = [];
    let cur = [];
    for (const rawTok of sample) {
      const tok = String(rawTok);
      if (SHELL_CONTROL_TOKENS.has(tok)) {
        if (cur.length > 0) {
          segs.push(cur);
          cur = [];
        }
      } else {
        cur.push(tok);
      }
    }
    if (cur.length > 0) segs.push(cur);
    return segs;
  }

  const parts = splitShellCommands(String(sample || ''), { includeSubstitutions: true });
  const segs = [];
  for (const part of parts) {
    const toks = tokenizeShellCommand(part);
    if (toks.length > 0) segs.push(toks);
  }
  return segs;
}

function matchSinglePrefixTokens(pattern, tokens) {
  if (!Array.isArray(pattern) || pattern.length === 0) return false;
  if (tokens.length < pattern.length) return false;
  for (let i = 0; i < pattern.length; i++) {
    const matcher = pattern[i];
    const token = tokens[i];
    if (Array.isArray(matcher)) {
      if (!matcher.map(String).includes(token)) return false;
    } else if (String(matcher) !== token) {
      return false;
    }
  }
  return true;
}

/**
 * Test whether a command (token list or string) matches a Codex `prefix_rule` pattern.
 * Splits compound shell commands (`&&`, `||`, `;`, `|`, command substitutions).
 * - `mode: 'any'` (default): returns true if ANY subcommand matches the prefix pattern.
 * - `mode: 'all'`: returns true only if EVERY subcommand matches the prefix pattern.
 * Each element of `pattern` may be a string (exact token) or an array of alternative strings.
 * @param {Array<string|string[]>} pattern
 * @param {string|string[]} command
 * @param {{ mode?: 'any' | 'all' }} [options]
 * @returns {boolean}
 */
export function matchPrefixPattern(pattern, command, options = {}) {
  if (!Array.isArray(pattern) || pattern.length === 0) return false;
  const mode = options.mode === 'all' ? 'all' : 'any';
  const segments = splitCommandTokenSegments(command);
  if (segments.length === 0) return false;
  if (mode === 'all') {
    return segments.every((seg) => matchSinglePrefixTokens(pattern, seg));
  }
  return segments.some((seg) => matchSinglePrefixTokens(pattern, seg));
}

/**
 * Evaluate a list of active Codex `prefix_rule`s against a shell command.
 * Splits compound shell commands so:
 *   - `forbidden` / `prompt` rules trigger if ANY subcommand matches (strictest wins).
 *   - `allow` rules only grant overall approval when EVERY subcommand is covered by an `allow` rule.
 * Conflict resolution: strictest decision wins (`forbidden > prompt > allow`).
 * @param {Array<object>} rules
 * @param {string|string[]} command
 * @returns {{
 *   decision: string|null,
 *   winningRule: object|null,
 *   matchedRules: Array<object>,
 *   shadowedRules: Array<object>,
 *   unallowedSegments?: string[][]
 * }}
 */
export function evaluatePrefixRules(rules, command) {
  const segments = splitCommandTokenSegments(command);
  if (segments.length === 0) {
    return { decision: null, winningRule: null, matchedRules: [], shadowedRules: [] };
  }

  const restrictiveMatched = [];
  const allowMatchesBySeg = segments.map(() => []);

  for (const rule of rules) {
    if (!Array.isArray(rule.pattern) || rule.pattern.length === 0) continue;
    if (rule.decision === 'forbidden' || rule.decision === 'prompt') {
      if (segments.some((seg) => matchSinglePrefixTokens(rule.pattern, seg))) {
        restrictiveMatched.push(rule);
      }
    } else if (rule.decision === 'allow') {
      for (let i = 0; i < segments.length; i++) {
        if (matchSinglePrefixTokens(rule.pattern, segments[i])) {
          allowMatchesBySeg[i].push(rule);
        }
      }
    }
  }

  const allAllowRulesSet = new Set();
  for (const list of allowMatchesBySeg) {
    for (const r of list) allAllowRulesSet.add(r);
  }
  const allAllowMatchedRules = [...allAllowRulesSet];
  const allSegmentsAllowed = allowMatchesBySeg.every((list) => list.length > 0);
  const unallowedSegments = segments.filter((_, idx) => allowMatchesBySeg[idx].length === 0);

  if (restrictiveMatched.length > 0) {
    const combined = [...restrictiveMatched, ...allAllowMatchedRules];
    const sorted = [...combined].sort((a, b) => {
      const ra = CODEX_DECISION_RANK[a.decision] || 0;
      const rb = CODEX_DECISION_RANK[b.decision] || 0;
      return rb - ra;
    });
    const winningRule = sorted[0];
    const shadowedRules = sorted.slice(1).map((r) => ({
      ...r,
      shadowedBy: {
        file: winningRule.file,
        line: winningRule.line,
        decision: winningRule.decision,
        raw: winningRule.raw
      }
    }));
    return {
      decision: winningRule.decision,
      winningRule,
      matchedRules: sorted,
      shadowedRules
    };
  }

  if (allSegmentsAllowed && allAllowMatchedRules.length > 0) {
    const winningRule = allAllowMatchedRules[0];
    const shadowedRules = allAllowMatchedRules.slice(1).map((r) => ({
      ...r,
      shadowedBy: {
        file: winningRule.file,
        line: winningRule.line,
        decision: winningRule.decision,
        raw: winningRule.raw
      }
    }));
    return {
      decision: 'allow',
      winningRule,
      matchedRules: allAllowMatchedRules,
      shadowedRules
    };
  }

  return {
    decision: null,
    winningRule: null,
    matchedRules: [],
    shadowedRules: [],
    unallowedSegments: allAllowMatchedRules.length > 0 ? unallowedSegments : undefined
  };
}

/**
 * Determine whether `broaderPattern` subsumes `narrowerPattern`
 * (every command matching narrowerPattern is guaranteed to also match broaderPattern).
 * @param {Array<string|string[]>} broader
 * @param {Array<string|string[]>} narrower
 * @returns {boolean}
 */
export function patternSubsumes(broader, narrower) {
  if (!Array.isArray(broader) || !Array.isArray(narrower)) return false;
  if (broader.length === 0 || broader.length > narrower.length) return false;
  for (let i = 0; i < broader.length; i++) {
    const bSet = Array.isArray(broader[i]) ? new Set(broader[i].map(String)) : new Set([String(broader[i])]);
    const nList = Array.isArray(narrower[i]) ? narrower[i].map(String) : [String(narrower[i])];
    if (nList.length === 0) return false;
    for (const token of nList) {
      if (!bSet.has(token)) return false;
    }
  }
  return true;
}

/**
 * Execute offline `match` / `not_match` self-tests and detect dead/shadowed rules across a Codex ruleset.
 * @param {Array<object>} rules
 * @returns {{
 *   totalAssertions: number,
 *   passedAssertions: number,
 *   failures: Array<object>,
 *   deadRules: Array<object>
 * }}
 */
export function runStarlarkSelfTests(rules) {
  let totalAssertions = 0;
  let passedAssertions = 0;
  const failures = [];
  const deadRules = [];

  for (const rule of rules) {
    // 1. Test `match` examples
    for (const sample of rule.match || []) {
      totalAssertions += 1;
      const selfMatched = matchPrefixPattern(rule.pattern, sample);
      if (!selfMatched) {
        failures.push({
          kind: 'match_failed',
          rule,
          sample,
          message: `match example ${JSON.stringify(sample)} does not match pattern ${JSON.stringify(rule.pattern)}`
        });
        continue;
      }
      // Also check if another stricter rule overrides this rule's decision
      const evalRes = evaluatePrefixRules(rules, sample);
      if (evalRes.winningRule && evalRes.decision !== rule.decision) {
        failures.push({
          kind: 'match_overridden',
          rule,
          sample,
          overriddenBy: evalRes.winningRule,
          message: `match example ${JSON.stringify(sample)} expected "${rule.decision}" but stricter rule at ${evalRes.winningRule.file}:${evalRes.winningRule.line} enforces "${evalRes.decision}"`
        });
        continue;
      }
      passedAssertions += 1;
    }

    // 2. Test `not_match` examples
    for (const sample of rule.not_match || []) {
      totalAssertions += 1;
      const selfMatched = matchPrefixPattern(rule.pattern, sample);
      if (selfMatched) {
        failures.push({
          kind: 'not_match_matched',
          rule,
          sample,
          message: `not_match example ${JSON.stringify(sample)} unexpectedly matched pattern ${JSON.stringify(rule.pattern)}`
        });
        continue;
      }
      passedAssertions += 1;
    }

    // 3. Dead/shadowed rule check: another rule with strictly stricter decision subsumes this rule's pattern
    const myRank = CODEX_DECISION_RANK[rule.decision] || 0;
    for (const other of rules) {
      if (other === rule) continue;
      const otherRank = CODEX_DECISION_RANK[other.decision] || 0;
      if (otherRank > myRank && patternSubsumes(other.pattern, rule.pattern)) {
        deadRules.push({
          rule,
          shadowedBy: other,
          message: `Rule "${rule.raw}" (${rule.decision}) is completely shadowed by stricter rule "${other.raw}" (${other.decision}) at ${other.file}:${other.line}`
        });
        break;
      }
    }
  }

  return {
    totalAssertions,
    passedAssertions,
    failures,
    deadRules
  };
}
