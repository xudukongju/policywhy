/**
 * Zero-dependency JSON parser with exact 1-based line & column AST locations.
 * Used to pinpoint exact file:line anchors for permission rules, settings keys,
 * and hook definitions without fragile regex guessing.
 */

export class JsonParseError extends Error {
  constructor(message, line, column) {
    super(`${message} (line ${line}, col ${column})`);
    this.name = 'JsonParseError';
    this.line = line;
    this.column = column;
  }
}

/**
 * Parse a JSON string into both its plain JS value and a location-bearing AST.
 * @param {string} source
 * @returns {{ value: any, ast: object }}
 */
export function parseJsonWithLocations(source) {
  const text = source.charCodeAt(0) === 0xfeff ? source.slice(1) : source;
  let pos = 0;
  let line = 1;
  let col = 1;
  const len = text.length;

  function peek() {
    return pos < len ? text[pos] : '';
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

  function skipWs() {
    while (pos < len) {
      const ch = text[pos];
      if (ch === ' ' || ch === '\t' || ch === '\r' || ch === '\n') {
        advance();
      } else {
        break;
      }
    }
  }

  function parseString() {
    const startLine = line;
    const startCol = col;
    if (advance() !== '"') {
      throw new JsonParseError('Expected string', startLine, startCol);
    }
    let raw = '"';
    while (pos < len) {
      const ch = advance();
      raw += ch;
      if (ch === '\\') {
        if (pos >= len) throw new JsonParseError('Unterminated escape in string', line, col);
        const esc = advance();
        raw += esc;
        if (esc === 'u') {
          for (let i = 0; i < 4; i++) {
            if (pos >= len) throw new JsonParseError('Invalid unicode escape', line, col);
            raw += advance();
          }
        }
      } else if (ch === '"') {
        let value;
        try {
          value = JSON.parse(raw);
        } catch (err) {
          throw new JsonParseError(`Invalid string literal: ${err.message}`, startLine, startCol);
        }
        return { type: 'string', value, line: startLine, column: startCol, endLine: line };
      } else if (ch === '\n' || ch === '\r') {
        throw new JsonParseError('Unescaped newline in string', line, col);
      }
    }
    throw new JsonParseError('Unterminated string', startLine, startCol);
  }

  function parseNumber() {
    const startPos = pos;
    const startLine = line;
    const startCol = col;
    if (peek() === '-') advance();
    while (pos < len && /[0-9]/.test(peek())) advance();
    if (peek() === '.') {
      advance();
      while (pos < len && /[0-9]/.test(peek())) advance();
    }
    if (peek() === 'e' || peek() === 'E') {
      advance();
      if (peek() === '+' || peek() === '-') advance();
      while (pos < len && /[0-9]/.test(peek())) advance();
    }
    const raw = text.slice(startPos, pos);
    if (!/^-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?$/.test(raw)) {
      throw new JsonParseError(`Invalid number "${raw}"`, startLine, startCol);
    }
    return { type: 'number', value: Number(raw), line: startLine, column: startCol, endLine: line };
  }

  function parseLiteral(expected, value, type) {
    const startLine = line;
    const startCol = col;
    for (let i = 0; i < expected.length; i++) {
      if (advance() !== expected[i]) {
        throw new JsonParseError(`Unexpected token while expecting "${expected}"`, startLine, startCol);
      }
    }
    return { type, value, line: startLine, column: startCol, endLine: line };
  }

  function parseArray() {
    const startLine = line;
    const startCol = col;
    advance(); // '['
    skipWs();
    const items = [];
    const values = [];
    if (peek() === ']') {
      advance();
      return { type: 'array', value: values, items, line: startLine, column: startCol, endLine: line };
    }
    while (pos < len) {
      skipWs();
      const itemNode = parseValue();
      items.push(itemNode);
      values.push(itemNode.value);
      skipWs();
      const ch = peek();
      if (ch === ',') {
        advance();
        continue;
      }
      if (ch === ']') {
        advance();
        return { type: 'array', value: values, items, line: startLine, column: startCol, endLine: line };
      }
      throw new JsonParseError(`Expected "," or "]" in array`, line, col);
    }
    throw new JsonParseError('Unterminated array', startLine, startCol);
  }

  function parseObject() {
    const startLine = line;
    const startCol = col;
    advance(); // '{'
    skipWs();
    const props = new Map();
    const obj = Object.create(null);
    if (peek() === '}') {
      advance();
      return { type: 'object', value: obj, props, line: startLine, column: startCol, endLine: line };
    }
    while (pos < len) {
      skipWs();
      if (peek() !== '"') {
        throw new JsonParseError('Expected property name string', line, col);
      }
      const keyNode = parseString();
      skipWs();
      if (peek() !== ':') {
        throw new JsonParseError('Expected ":" after property name', line, col);
      }
      advance();
      skipWs();
      const valNode = parseValue();
      props.set(keyNode.value, { keyNode, valueNode: valNode, line: keyNode.line });
      Object.defineProperty(obj, keyNode.value, {
        value: valNode.value,
        enumerable: true,
        writable: true,
        configurable: true
      });
      skipWs();
      const ch = peek();
      if (ch === ',') {
        advance();
        continue;
      }
      if (ch === '}') {
        advance();
        return { type: 'object', value: obj, props, line: startLine, column: startCol, endLine: line };
      }
      throw new JsonParseError('Expected "," or "}" in object', line, col);
    }
    throw new JsonParseError('Unterminated object', startLine, startCol);
  }

  function parseValue() {
    skipWs();
    const ch = peek();
    if (!ch) throw new JsonParseError('Unexpected end of JSON input', line, col);
    if (ch === '{') return parseObject();
    if (ch === '[') return parseArray();
    if (ch === '"') return parseString();
    if (ch === 't') return parseLiteral('true', true, 'boolean');
    if (ch === 'f') return parseLiteral('false', false, 'boolean');
    if (ch === 'n') return parseLiteral('null', null, 'null');
    if (ch === '-' || (ch >= '0' && ch <= '9')) return parseNumber();
    throw new JsonParseError(`Unexpected character "${ch}"`, line, col);
  }

  const ast = parseValue();
  skipWs();
  if (pos < len) {
    throw new JsonParseError(`Unexpected trailing character "${peek()}"`, line, col);
  }
  return { value: ast.value, ast };
}

/**
 * Resolve a nested AST node by key/index path.
 * @param {object|null|undefined} ast
 * @param {Array<string|number>} segments
 * @returns {object|null}
 */
export function getJsonNode(ast, segments) {
  let cur = ast;
  for (const seg of segments) {
    if (!cur) return null;
    if (cur.type === 'object' && typeof seg === 'string') {
      const entry = cur.props.get(seg);
      cur = entry ? entry.valueNode : null;
    } else if (cur.type === 'array' && typeof seg === 'number') {
      cur = cur.items[seg] || null;
    } else {
      return null;
    }
  }
  return cur;
}

/**
 * Get the 1-based line number of a property key (or node) at a given path.
 * @param {object|null|undefined} ast
 * @param {Array<string|number>} segments
 * @param {number} [fallback=1]
 * @returns {number}
 */
export function getJsonLine(ast, segments, fallback = 1) {
  if (!ast || !segments.length) return ast?.line || fallback;
  const parentSegs = segments.slice(0, -1);
  const last = segments[segments.length - 1];
  const parent = getJsonNode(ast, parentSegs);
  if (!parent) return fallback;
  if (parent.type === 'object' && typeof last === 'string') {
    const entry = parent.props.get(last);
    return entry ? entry.line : fallback;
  }
  if (parent.type === 'array' && typeof last === 'number') {
    const item = parent.items[last];
    return item ? item.line : fallback;
  }
  return fallback;
}
