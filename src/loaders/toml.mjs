/**
 * Lightweight zero-dependency TOML v1.0 parser with 1-based line number tracking.
 * Security & spec guarantees:
 *  - Every table (root, nested, inline, array-of-tables element) uses `Object.create(null)`
 *    so `__proto__`, `constructor`, and `prototype` keys never pollute prototypes or disappear.
 *  - Strictly enforces TOML v1.0 duplicate-key, duplicate-table, inline-table-immutability,
 *    and dotted-key conflict errors (never silently overwrites).
 *  - Supports [section], dotted/quoted headers ([projects."/abs/path"]), [[array_of_tables]],
 *    inline tables, multiline arrays, basic/literal/multiline strings, booleans, ints, floats,
 *    ISO dates, and dotted keys.
 */

export class TomlParseError extends Error {
  constructor(message, line, column) {
    super(`${message} (line ${line}, col ${column})`);
    this.name = 'TomlParseError';
    this.line = line;
    this.column = column;
  }
}

/**
 * Encode a path of key segments into a canonical lookup key for line maps.
 * Uses JSON array serialization so keys containing dots or slashes never collide.
 * @param {Array<string|number>} segments
 * @returns {string}
 */
export function encodeTomlPath(segments) {
  return JSON.stringify(segments);
}

function hasOwn(obj, key) {
  return Object.prototype.hasOwnProperty.call(obj, key);
}

/**
 * Parse a TOML document into `{ data, lines, getLine }`.
 * @param {string} source
 * @returns {{
 *   data: Record<string, any>,
 *   lines: Map<string, number>,
 *   getLine: (segments: Array<string|number>, fallback?: number) => number
 * }}
 */
export function parseToml(source) {
  const text = source.charCodeAt(0) === 0xfeff ? source.slice(1) : source;
  const len = text.length;
  let pos = 0;
  let line = 1;
  let col = 1;

  const tableMeta = new WeakMap();
  const arrayTables = new WeakSet();

  function createTable(meta) {
    const obj = Object.create(null);
    tableMeta.set(obj, {
      explicit: Boolean(meta.explicit),
      inline: Boolean(meta.inline),
      dotted: Boolean(meta.dotted)
    });
    return obj;
  }

  function isPlainTable(val) {
    return val !== null && typeof val === 'object' && !Array.isArray(val) && tableMeta.has(val);
  }

  const data = createTable({ explicit: true, inline: false, dotted: false });
  const lines = new Map();
  let currentTable = data;
  let currentPath = [];

  function peek(offset = 0) {
    return pos + offset < len ? text[pos + offset] : '';
  }

  function startsWith(str) {
    return text.startsWith(str, pos);
  }

  function advance() {
    const ch = text[pos++];
    if (ch === '\n') {
      line += 1;
      col = 1;
    } else {
      col += 1;
    }
    return ch;
  }

  function skipHorizontalWs() {
    while (pos < len && (text[pos] === ' ' || text[pos] === '\t')) {
      advance();
    }
  }

  function skipComment() {
    if (peek() === '#') {
      while (pos < len && peek() !== '\n') advance();
    }
  }

  function skipWsAndComments() {
    while (pos < len) {
      const ch = peek();
      if (ch === ' ' || ch === '\t' || ch === '\r' || ch === '\n') {
        advance();
      } else if (ch === '#') {
        skipComment();
      } else {
        break;
      }
    }
  }

  function expectLineEndOrEof() {
    skipHorizontalWs();
    skipComment();
    if (pos >= len) return;
    if (peek() === '\r') advance();
    if (peek() === '\n') {
      advance();
      return;
    }
    throw new TomlParseError(`Unexpected character "${peek()}" at end of line`, line, col);
  }

  function parseEscape() {
    const esc = advance();
    switch (esc) {
      case 'b': return '\b';
      case 't': return '\t';
      case 'n': return '\n';
      case 'f': return '\f';
      case 'r': return '\r';
      case '"': return '"';
      case '\\': return '\\';
      case 'u': {
        let hex = '';
        for (let i = 0; i < 4; i++) hex += advance();
        const cp = parseInt(hex, 16);
        if (Number.isNaN(cp)) throw new TomlParseError(`Invalid \\u escape "${hex}"`, line, col);
        return String.fromCodePoint(cp);
      }
      case 'U': {
        let hex = '';
        for (let i = 0; i < 8; i++) hex += advance();
        const cp = parseInt(hex, 16);
        if (Number.isNaN(cp)) throw new TomlParseError(`Invalid \\U escape "${hex}"`, line, col);
        return String.fromCodePoint(cp);
      }
      default:
        throw new TomlParseError(`Unknown escape sequence "\\${esc}"`, line, col);
    }
  }

  function parseBasicString() {
    const startLine = line;
    const startCol = col;
    if (startsWith('"""')) {
      advance(); advance(); advance();
      if (peek() === '\r' && peek(1) === '\n') { advance(); advance(); }
      else if (peek() === '\n') advance();
      let out = '';
      while (pos < len) {
        if (startsWith('"""')) {
          advance(); advance(); advance();
          while (peek() === '"') out += advance();
          return out;
        }
        const ch = advance();
        if (ch === '\\') {
          if (peek() === ' ' || peek() === '\t' || peek() === '\r' || peek() === '\n') {
            while (pos < len && (peek() === ' ' || peek() === '\t' || peek() === '\r' || peek() === '\n')) {
              advance();
            }
          } else {
            out += parseEscape();
          }
        } else {
          out += ch;
        }
      }
      throw new TomlParseError('Unterminated multiline basic string', startLine, startCol);
    }

    advance(); // '"'
    let out = '';
    while (pos < len) {
      const ch = advance();
      if (ch === '"') return out;
      if (ch === '\n' || ch === '\r') {
        throw new TomlParseError('Unescaped newline in basic string', startLine, startCol);
      }
      if (ch === '\\') {
        out += parseEscape();
      } else {
        out += ch;
      }
    }
    throw new TomlParseError('Unterminated basic string', startLine, startCol);
  }

  function parseLiteralString() {
    const startLine = line;
    const startCol = col;
    if (startsWith("'''")) {
      advance(); advance(); advance();
      if (peek() === '\r' && peek(1) === '\n') { advance(); advance(); }
      else if (peek() === '\n') advance();
      let out = '';
      while (pos < len) {
        if (startsWith("'''")) {
          advance(); advance(); advance();
          while (peek() === "'") out += advance();
          return out;
        }
        out += advance();
      }
      throw new TomlParseError('Unterminated multiline literal string', startLine, startCol);
    }

    advance(); // "'"
    let out = '';
    while (pos < len) {
      const ch = advance();
      if (ch === "'") return out;
      if (ch === '\n' || ch === '\r') {
        throw new TomlParseError('Unescaped newline in literal string', startLine, startCol);
      }
      out += ch;
    }
    throw new TomlParseError('Unterminated literal string', startLine, startCol);
  }

  function parseKeySegment() {
    skipHorizontalWs();
    const ch = peek();
    if (ch === '"') return parseBasicString();
    if (ch === "'") return parseLiteralString();
    let key = '';
    while (pos < len && /[A-Za-z0-9_-]/.test(peek())) {
      key += advance();
    }
    if (!key) {
      throw new TomlParseError(`Expected key segment, got "${peek()}"`, line, col);
    }
    return key;
  }

  function parseDottedKey() {
    const segs = [parseKeySegment()];
    while (true) {
      skipHorizontalWs();
      if (peek() === '.') {
        advance();
        skipHorizontalWs();
        segs.push(parseKeySegment());
      } else {
        break;
      }
    }
    return segs;
  }

  function parseArray() {
    const startLine = line;
    const startCol = col;
    advance(); // '['
    const arr = [];
    while (pos < len) {
      skipWsAndComments();
      if (peek() === ']') {
        advance();
        return arr;
      }
      arr.push(parseValue());
      skipWsAndComments();
      if (peek() === ',') {
        advance();
        continue;
      }
      if (peek() === ']') {
        advance();
        return arr;
      }
      throw new TomlParseError('Expected "," or "]" in array', line, col);
    }
    throw new TomlParseError('Unterminated array', startLine, startCol);
  }

  function parseInlineTable(basePath) {
    const startLine = line;
    const startCol = col;
    advance(); // '{'
    const obj = createTable({ explicit: true, inline: true, dotted: false });
    while (pos < len) {
      skipWsAndComments();
      if (peek() === '}') {
        advance();
        return obj;
      }
      const keyLine = line;
      const keyCol = col;
      const segs = parseDottedKey();
      skipHorizontalWs();
      if (peek() !== '=') {
        throw new TomlParseError('Expected "=" in inline table', line, col);
      }
      advance();
      skipHorizontalWs();
      const valPath = basePath ? [...basePath, ...segs] : null;
      const val = parseValue(valPath);
      assignNested(obj, segs, val, basePath, keyLine, keyCol);
      skipWsAndComments();
      if (peek() === ',') {
        advance();
        continue;
      }
      if (peek() === '}') {
        advance();
        return obj;
      }
      throw new TomlParseError('Expected "," or "}" in inline table', line, col);
    }
    throw new TomlParseError('Unterminated inline table', startLine, startCol);
  }

  function parseScalar() {
    const startLine = line;
    const startCol = col;
    let raw = '';
    while (pos < len) {
      const ch = peek();
      if (
        ch === ' ' || ch === '\t' || ch === '\r' || ch === '\n' ||
        ch === '#' || ch === ',' || ch === ']' || ch === '}'
      ) {
        break;
      }
      raw += advance();
    }
    if (!raw) throw new TomlParseError('Expected value', startLine, startCol);
    if (raw === 'true') return true;
    if (raw === 'false') return false;
    if (raw === 'inf' || raw === '+inf') return Infinity;
    if (raw === '-inf') return -Infinity;
    if (raw === 'nan' || raw === '+nan' || raw === '-nan') return NaN;

    // ISO date/time strings kept as string
    if (/^\d{4}-\d{2}-\d{2}(?:[T ]\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?(?:Z|[+-]\d{2}:\d{2})?)?$/.test(raw) ||
        /^\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?$/.test(raw)) {
      return raw;
    }

    const cleaned = raw.replace(/_/g, '');
    if (/^0x[0-9a-fA-F]+$/.test(cleaned)) return parseInt(cleaned.slice(2), 16);
    if (/^0o[0-7]+$/.test(cleaned)) return parseInt(cleaned.slice(2), 8);
    if (/^0b[01]+$/.test(cleaned)) return parseInt(cleaned.slice(2), 2);
    if (/^[+-]?\d+$/.test(cleaned)) return Number(cleaned);
    if (/^[+-]?(?:\d+\.\d*|\d*\.\d+|\d+)(?:[eE][+-]?\d+)?$/.test(cleaned)) return Number(cleaned);

    throw new TomlParseError(`Invalid scalar token "${raw}"`, startLine, startCol);
  }

  function parseValue(valPath = null) {
    skipHorizontalWs();
    const ch = peek();
    if (ch === '"') return parseBasicString();
    if (ch === "'") return parseLiteralString();
    if (ch === '[') return parseArray();
    if (ch === '{') return parseInlineTable(valPath);
    return parseScalar();
  }

  function assignNested(targetObj, segs, value, basePath, keyLine, keyCol) {
    let cur = targetObj;
    const prefix = basePath ? [...basePath] : [];
    for (let i = 0; i < segs.length - 1; i++) {
      const k = segs[i];
      prefix.push(k);
      if (!hasOwn(cur, k)) {
        cur[k] = createTable({ explicit: false, inline: false, dotted: true });
      } else {
        const existing = cur[k];
        if (!isPlainTable(existing)) {
          throw new TomlParseError(`Cannot redefine key "${prefix.join('.')}" as a table`, keyLine, keyCol);
        }
        const meta = tableMeta.get(existing);
        if (meta.inline) {
          throw new TomlParseError(`Cannot add keys to inline table "${prefix.join('.')}"`, keyLine, keyCol);
        }
        if (meta.explicit) {
          throw new TomlParseError(`Cannot add dotted keys to explicitly defined table "${prefix.join('.')}"`, keyLine, keyCol);
        }
      }
      if (basePath && !lines.has(encodeTomlPath(prefix))) {
        lines.set(encodeTomlPath(prefix), keyLine);
      }
      cur = cur[k];
    }

    const last = segs[segs.length - 1];
    const fullName = [...prefix, last].join('.');
    if (hasOwn(cur, last)) {
      throw new TomlParseError(`Duplicate key "${fullName}"`, keyLine, keyCol);
    }
    cur[last] = value;
    if (basePath) {
      lines.set(encodeTomlPath([...prefix, last]), keyLine);
    }
  }

  function enterTable(segs, isArrayTable, headerLine, headerCol) {
    let cur = data;
    const pathAcc = [];
    for (let i = 0; i < segs.length - 1; i++) {
      const k = segs[i];
      pathAcc.push(k);
      if (!hasOwn(cur, k)) {
        cur[k] = createTable({ explicit: false, inline: false, dotted: false });
      } else if (Array.isArray(cur[k])) {
        if (!arrayTables.has(cur[k]) || cur[k].length === 0) {
          throw new TomlParseError(`Cannot define table under static array "${pathAcc.join('.')}"`, headerLine, headerCol);
        }
        const idx = cur[k].length - 1;
        cur = cur[k][idx];
        pathAcc.push(idx);
        continue;
      } else if (isPlainTable(cur[k])) {
        const meta = tableMeta.get(cur[k]);
        if (meta.inline) {
          throw new TomlParseError(`Cannot extend inline table "${pathAcc.join('.')}"`, headerLine, headerCol);
        }
      } else {
        throw new TomlParseError(`Cannot define table under non-table key "${pathAcc.join('.')}"`, headerLine, headerCol);
      }
      cur = cur[k];
    }

    const last = segs[segs.length - 1];
    pathAcc.push(last);
    const headerName = segs.join('.');

    if (isArrayTable) {
      if (!hasOwn(cur, last)) {
        const arr = [];
        arrayTables.add(arr);
        cur[last] = arr;
      } else if (!Array.isArray(cur[last]) || !arrayTables.has(cur[last])) {
        throw new TomlParseError(`Cannot redefine "${headerName}" as array of tables`, headerLine, headerCol);
      }
      const item = createTable({ explicit: true, inline: false, dotted: false });
      const idx = cur[last].length;
      cur[last].push(item);
      pathAcc.push(idx);
      currentTable = item;
      currentPath = pathAcc;
      lines.set(encodeTomlPath(currentPath), headerLine);
    } else {
      if (!hasOwn(cur, last)) {
        cur[last] = createTable({ explicit: true, inline: false, dotted: false });
      } else {
        const existing = cur[last];
        if (!isPlainTable(existing)) {
          throw new TomlParseError(`Duplicate key or non-table conflict at "[${headerName}]"`, headerLine, headerCol);
        }
        const meta = tableMeta.get(existing);
        if (meta.explicit) {
          throw new TomlParseError(`Duplicate table "[${headerName}]"`, headerLine, headerCol);
        }
        if (meta.inline) {
          throw new TomlParseError(`Cannot redefine inline table "[${headerName}]"`, headerLine, headerCol);
        }
        if (meta.dotted) {
          throw new TomlParseError(`Cannot reopen table "[${headerName}]" already defined via dotted keys`, headerLine, headerCol);
        }
        // Implicit super-table now explicitly opened (valid in TOML v1.0)
        meta.explicit = true;
      }
      currentTable = cur[last];
      currentPath = pathAcc;
      if (!lines.has(encodeTomlPath(currentPath))) {
        lines.set(encodeTomlPath(currentPath), headerLine);
      }
    }
  }

  while (pos < len) {
    skipWsAndComments();
    if (pos >= len) break;

    if (peek() === '[') {
      const headerLine = line;
      const headerCol = col;
      advance();
      let isArrayTable = false;
      if (peek() === '[') {
        isArrayTable = true;
        advance();
      }
      skipHorizontalWs();
      const segs = parseDottedKey();
      skipHorizontalWs();
      if (peek() !== ']') {
        throw new TomlParseError('Expected "]" closing table header', line, col);
      }
      advance();
      if (isArrayTable) {
        if (peek() !== ']') {
          throw new TomlParseError('Expected "]]" closing array-of-tables header', line, col);
        }
        advance();
      }
      expectLineEndOrEof();
      enterTable(segs, isArrayTable, headerLine, headerCol);
      continue;
    }

    const keyLine = line;
    const keyCol = col;
    const segs = parseDottedKey();
    skipHorizontalWs();
    if (peek() !== '=') {
      throw new TomlParseError(`Expected "=" after key "${segs.join('.')}"`, line, col);
    }
    advance();
    skipHorizontalWs();
    const valPath = [...currentPath, ...segs];
    const value = parseValue(valPath);
    assignNested(currentTable, segs, value, currentPath, keyLine, keyCol);
    expectLineEndOrEof();
  }

  return {
    data,
    lines,
    getLine(segments, fallback = 1) {
      return lines.get(encodeTomlPath(segments)) ?? fallback;
    }
  };
}
