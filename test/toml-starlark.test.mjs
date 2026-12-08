import test from 'node:test';
import assert from 'node:assert/strict';
import { parseToml, TomlParseError } from '../src/loaders/toml.mjs';
import { parseJsonWithLocations } from '../src/utils/json-locator.mjs';
import {
  parseStarlarkRules,
  matchPrefixPattern,
  evaluatePrefixRules,
  runStarlarkSelfTests
} from '../src/loaders/starlark-rules.mjs';

test('TOML parser handles sections, quoted project paths, array-of-tables, inline tables, multiline arrays, out-of-order super-tables, and line numbers', () => {
  const sample = `# Top-level comment
approval_policy = { granular = { sandbox_approval = true, rules = false, mcp_elicitations = true } }
sandbox_mode = "workspace-write"
timeout_ms = 5_000
ratio = 0.75

[sandbox_workspace_write]
network_access = false
writable_roots = [
  "/tmp/work", # inline comment
  "/var/cache/build",
]

[projects."/Users/alice/my.repo"]
trust_level = "trusted"

[projects."/Users/alice/untrusted"]
trust_level = "untrusted"

[[mcp_servers]]
name = "github"
enabled = true

[[mcp_servers]]
name = "docs"
enabled = false

[nested.child]
k = 1

[nested]
parent_flag = true
`;

  const parsed = parseToml(sample);
  assert.equal(Object.getPrototypeOf(parsed.data), null, 'TOML root must be null-prototype');
  assert.equal(Object.getPrototypeOf(parsed.data.approval_policy), null);
  assert.deepEqual(JSON.parse(JSON.stringify(parsed.data.approval_policy)), {
    granular: {
      sandbox_approval: true,
      rules: false,
      mcp_elicitations: true
    }
  });
  assert.equal(parsed.data.sandbox_mode, 'workspace-write');
  assert.equal(parsed.data.timeout_ms, 5000);
  assert.equal(parsed.data.ratio, 0.75);
  assert.equal(parsed.data.sandbox_workspace_write.network_access, false);
  assert.deepEqual(parsed.data.sandbox_workspace_write.writable_roots, ['/tmp/work', '/var/cache/build']);
  assert.equal(parsed.data.projects['/Users/alice/my.repo'].trust_level, 'trusted');
  assert.equal(parsed.data.projects['/Users/alice/untrusted'].trust_level, 'untrusted');
  assert.equal(parsed.data.mcp_servers.length, 2);
  assert.equal(parsed.data.mcp_servers[0].name, 'github');
  assert.equal(parsed.data.mcp_servers[1].enabled, false);
  assert.equal(parsed.data.nested.child.k, 1);
  assert.equal(parsed.data.nested.parent_flag, true);

  // Exact 1-based line numbers
  assert.equal(parsed.getLine(['approval_policy']), 2);
  assert.equal(parsed.getLine(['sandbox_mode']), 3);
  assert.equal(parsed.getLine(['sandbox_workspace_write']), 7);
  assert.equal(parsed.getLine(['projects', '/Users/alice/my.repo', 'trust_level']), 15);
  assert.equal(parsed.getLine(['projects', '/Users/alice/untrusted', 'trust_level']), 18);
});

test('TOML and JSON parsers block __proto__ / constructor / prototype pollution (I-3)', () => {
  // TOML inline __proto__
  const t1 = parseToml(`__proto__ = { polluted = true }\nsandbox_mode = "read-only"\n`);
  assert.equal(Object.getPrototypeOf(t1.data), null);
  assert.equal(t1.data.polluted, undefined);
  assert.equal(Object.prototype.hasOwnProperty.call(t1.data, '__proto__'), true);
  assert.equal(({}).polluted, undefined);

  // TOML [__proto__] and ["__proto__"] table headers
  const t2 = parseToml(`[__proto__]\nx = 1\n`);
  assert.equal(Object.getPrototypeOf(t2.data), null);
  assert.equal(t2.data.x, undefined);
  assert.equal(t2.data.__proto__.x, 1);

  const t3 = parseToml(`["__proto__"]\ny = 2\n`);
  assert.equal(Object.getPrototypeOf(t3.data), null);
  assert.equal(t3.data.y, undefined);
  assert.equal(t3.data['__proto__'].y, 2);

  // constructor / prototype keys
  const t4 = parseToml(`constructor = "safe"\nprototype = "safe2"\n`);
  assert.equal(t4.data.constructor, 'safe');
  assert.equal(t4.data.prototype, 'safe2');

  // json-locator.mjs __proto__ safety
  const j = parseJsonWithLocations('{"__proto__": {"polluted": true}, "ok": 1}');
  assert.equal(Object.getPrototypeOf(j.value), null);
  assert.equal(j.value.polluted, undefined);
  assert.equal(Object.prototype.hasOwnProperty.call(j.value, '__proto__'), true);
  assert.equal(j.value.ok, 1);
  assert.equal(({}).polluted, undefined);
});

test('TOML parser enforces TOML v1.0 duplicate key, duplicate table, inline table immutability, and dotted key conflict errors (I-3)', () => {
  assert.throws(
    () => parseToml('sandbox_mode = "read-only"\nsandbox_mode = "workspace-write"\n'),
    (err) => err instanceof TomlParseError && err.line === 2 && /Duplicate key/i.test(err.message)
  );

  assert.throws(
    () => parseToml('[a]\nx = 1\n[a]\ny = 2\n'),
    (err) => err instanceof TomlParseError && err.line === 3 && /Duplicate table/i.test(err.message)
  );

  assert.throws(
    () => parseToml('inline = { a = 1 }\n[inline]\nb = 2\n'),
    (err) => err instanceof TomlParseError && err.line === 2 && /Duplicate table|inline table/i.test(err.message)
  );

  assert.throws(
    () => parseToml('inline = { a = 1 }\ninline.b = 2\n'),
    (err) => err instanceof TomlParseError && err.line === 2 && /inline table/i.test(err.message)
  );

  assert.throws(
    () => parseToml('a.b = 1\n[a]\nc = 2\n'),
    (err) => err instanceof TomlParseError && err.line === 2 && /dotted key/i.test(err.message)
  );

  assert.throws(
    () => parseToml('a = { x = 1, x = 2 }\n'),
    (err) => err instanceof TomlParseError && /Duplicate key/i.test(err.message)
  );
});

test('Starlark .rules parser handles prefix_rule alternatives, host_executable, strictest-wins, and match/not_match self-tests', () => {
  const rulesSrc = `# Codex rules
prefix_rule(
    pattern = ["git", "push"],
    decision = "allow",
    justification = "Allow normal git push",
    match = ["git push origin main"],
    not_match = ["git status"],
)

prefix_rule(
    pattern = ["git", "push", ["--force", "-f"]],
    decision = "forbidden",
    justification = "Block force pushes",
    match = ["git push --force origin main", ["git", "push", "-f", "origin", "main"]],
    not_match = ["git push origin main"],
)

prefix_rule(
    pattern = ["rm", "-rf"],
    decision = "prompt",
    match = ["rm -rf ./dist"],
    not_match = ["rm -rf /"],
)

prefix_rule(
    pattern = ["git", "push", "--force", "origin"],
    decision = "allow",
)

host_executable(name = "docker", path = "/usr/local/bin/docker")
`;

  const parsed = parseStarlarkRules(rulesSrc, '/tmp/test.rules');
  assert.equal(parsed.errors.length, 0);
  assert.equal(parsed.prefixRules.length, 4);
  assert.equal(parsed.hostExecutables.length, 1);
  assert.equal(parsed.prefixRules[0].line, 2);
  assert.equal(parsed.prefixRules[1].line, 10);
  assert.equal(parsed.hostExecutables[0].name, 'docker');
  assert.equal(parsed.hostExecutables[0].line, 30);

  // Pattern matching with alternatives
  assert.equal(matchPrefixPattern(['git', 'push', ['--force', '-f']], 'git push -f origin main'), true);
  assert.equal(matchPrefixPattern(['git', 'push', ['--force', '-f']], 'git push origin main'), false);

  // Strictest decision wins: forbidden > prompt > allow
  const evalForce = evaluatePrefixRules(parsed.prefixRules, 'git push --force origin main');
  assert.equal(evalForce.decision, 'forbidden');
  assert.equal(evalForce.winningRule.line, 10);
  assert.equal(evalForce.shadowedRules.length, 2); // both allow rules shadowed

  // Self-test catches not_match_matched on rm -rf / AND dead allow rule shadowed by forbidden
  const selfTest = runStarlarkSelfTests(parsed.prefixRules);
  assert.equal(selfTest.failures.length, 1);
  assert.equal(selfTest.failures[0].kind, 'not_match_matched');
  assert.equal(selfTest.deadRules.length, 1);
  assert.equal(selfTest.deadRules[0].rule.line, 25);
});
