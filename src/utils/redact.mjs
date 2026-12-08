import os from 'node:os';
import path from 'node:path';

const SECRET_PATTERNS = [
  // OpenAI / Anthropic / Stripe-like secret keys
  /\bsk-(?:proj-|ant-[a-z0-9-]+-)?[A-Za-z0-9_-]{16,}\b/g,
  // GitHub tokens
  /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b/g,
  /\bgithub_pat_[A-Za-z0-9_]{20,}\b/g,
  // Slack tokens
  /\bxox[baprs]-[A-Za-z0-9-]{12,}\b/g,
  // AWS Access Key IDs
  /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g,
  // Google API keys
  /\bAIza[0-9A-Za-z_-]{30,}\b/g,
  // JWT tokens
  /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g,
  // Bearer / Authorization tokens
  /(Bearer\s+)[A-Za-z0-9._~+/=-]{12,}/gi,
  // Inline key=value / token: value assignments
  /((?:api[_-]?key|access[_-]?token|secret[_-]?key|auth[_-]?token|password|passwd|client[_-]?secret)\s*[:=]\s*["']?)([^\s"',;}{]{6,})/gi
];

/**
 * Escape text safely for HTML text nodes and attribute values.
 * @param {unknown} value
 * @returns {string}
 */
export function escapeHtml(value) {
  return String(value ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function escapeRegExp(str) {
  return str.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

/**
 * Redact home paths, project paths, and credential/token patterns from free text.
 * @param {unknown} input
 * @param {{ homeDir?: string, projectDir?: string }} [options]
 * @returns {string}
 */
export function redactText(input, options = {}) {
  let text = String(input ?? '');
  if (!text) return text;

  const projectDir = options.projectDir ? path.resolve(options.projectDir) : '';
  const homeDir = options.homeDir ? path.resolve(options.homeDir) : os.homedir();

  // Replace longer path (usually projectDir) before homeDir
  const replacements = [];
  if (projectDir && projectDir.length > 1) {
    replacements.push([projectDir, '<workspace>']);
    const posixProj = projectDir.replace(/\\/g, '/');
    if (posixProj !== projectDir) replacements.push([posixProj, '<workspace>']);
  }
  if (homeDir && homeDir.length > 1) {
    replacements.push([homeDir, '~']);
    const posixHome = homeDir.replace(/\\/g, '/');
    if (posixHome !== homeDir) replacements.push([posixHome, '~']);
  }
  replacements.sort((a, b) => b[0].length - a[0].length);

  for (const [needle, replacement] of replacements) {
    text = text.replace(new RegExp(escapeRegExp(needle), 'g'), replacement);
  }

  // Also redact generic user home prefixes belonging to other usernames
  text = text
    .replace(/\/Users\/[^/\s"'`]+/g, '/Users/<user>')
    .replace(/\/home\/[^/\s"'`]+/g, '/home/<user>')
    .replace(/([A-Za-z]):\\users\\[^\\\s"'`]+/gi, '$1:\\Users\\<user>')
    .replace(/([A-Za-z]):\/users\/[^/\s"'`]+/gi, '$1:/Users/<user>');

  // Redact secret patterns
  for (const rx of SECRET_PATTERNS) {
    text = text.replace(rx, (...args) => {
      if (args.length >= 4 && typeof args[1] === 'string' && typeof args[2] === 'string') {
        return `${args[1]}[REDACTED]`;
      }
      if (args.length >= 3 && typeof args[1] === 'string' && /^Bearer\s+/i.test(args[1])) {
        return `${args[1]}[REDACTED]`;
      }
      return '[REDACTED]';
    });
  }

  return text;
}

/**
 * Deeply redact all string values in a JSON-serializable structure.
 * @param {any} value
 * @param {{ homeDir?: string, projectDir?: string }} [options]
 * @returns {any}
 */
export function redactObject(value, options = {}) {
  if (typeof value === 'string') return redactText(value, options);
  if (Array.isArray(value)) return value.map((item) => redactObject(item, options));
  if (value && typeof value === 'object') {
    const out = {};
    for (const [k, v] of Object.entries(value)) {
      out[k] = redactObject(v, options);
    }
    return out;
  }
  return value;
}
