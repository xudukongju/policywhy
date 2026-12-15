/**
 * Safe MCP server URL & authentication metadata inspector.
 *
 * Security invariants:
 * - NEVER retains, returns, or logs raw secret/token/header values, URL userinfo,
 *   or ANY query-string content (including bare query tokens like `?CANARY`).
 * - Recognizes standard loopback aliases (`localhost`, `localhost.`, `*.localhost`,
 *   `127.0.0.0/8`, `::1`, and IPv4-mapped IPv6 `::ffff:127.x.y.z` / `::ffff:7fxx:xxxx`).
 */

const AUTH_HEADER_NAME_RE = /^(?:authorization|proxy-authorization|x-api-key|api-key|apikey|x-auth-token|x-access-token|x-token|x-secret|x-mcp-token|cookie)$/i;
const ENV_PLACEHOLDER_RE = /^\s*(?:Bearer\s+)?(?:\$\{[A-Za-z_][A-Za-z0-9_]*\}|\$[A-Za-z_][A-Za-z0-9_]*|env:[A-Za-z_][A-Za-z0-9_]*)\s*$/i;
const IPV4_LOOPBACK_RE = /^127\.(?:25[0-5]|2[0-4]\d|1?\d?\d)\.(?:25[0-5]|2[0-4]\d|1?\d?\d)\.(?:25[0-5]|2[0-4]\d|1?\d?\d)$/;
const IPV6_MAPPED_LOOPBACK_DEC_RE = /^::ffff:127\.(?:25[0-5]|2[0-4]\d|1?\d?\d)\.(?:25[0-5]|2[0-4]\d|1?\d?\d)\.(?:25[0-5]|2[0-4]\d|1?\d?\d)$/;
const IPV6_MAPPED_LOOPBACK_HEX_RE = /^::ffff:7f[0-9a-f]{2}:[0-9a-f]{1,4}$/;
const KNOWN_AUTH_BLOCK_KEYS = new Set([
  'type', 'scheme', 'clientId', 'client_id', 'tokenUrl', 'token_url',
  'authorizationUrl', 'authorization_url', 'tokenEnvVar', 'bearer_token_env_var',
  'apiKeyEnvVar', 'scopes'
]);

/**
 * Determine whether a hostname refers strictly to the local loopback interface.
 * @param {string} rawHost
 * @returns {boolean}
 */
export function isLoopbackHostname(rawHost) {
  const host = String(rawHost || '').trim().toLowerCase().replace(/^\[|\]$/g, '');
  if (!host) return false;
  const hostNoDot = host.endsWith('.') ? host.slice(0, -1) : host;
  if (
    hostNoDot === 'localhost' ||
    hostNoDot === '127.0.0.1' ||
    hostNoDot === '::1' ||
    hostNoDot === '0:0:0:0:0:0:0:1'
  ) {
    return true;
  }
  if (hostNoDot.endsWith('.localhost')) return true;
  if (IPV4_LOOPBACK_RE.test(hostNoDot)) return true;
  if (IPV6_MAPPED_LOOPBACK_DEC_RE.test(hostNoDot)) return true;
  if (IPV6_MAPPED_LOOPBACK_HEX_RE.test(hostNoDot)) return true;
  return false;
}

/**
 * Parse and sanitize an MCP server URL, stripping embedded userinfo and stripping
 * the ENTIRE query string (`?[REDACTED]`) so bare query tokens or key=value secrets
 * can never leak into audit objects, JSON, HTML, or Markdown.
 *
 * @param {string} rawUrl
 */
export function sanitizeMcpUrl(rawUrl) {
  const raw = String(rawUrl || '').trim();
  if (!raw) {
    return {
      valid: false,
      sanitizedUrl: '',
      protocol: null,
      hostname: null,
      isLoopback: false,
      hadEmbeddedCredentials: false,
      hadQuery: false
    };
  }
  try {
    const parsed = new URL(raw);
    const hadEmbeddedCredentials = Boolean(parsed.username || parsed.password);
    const hadQuery = Boolean(parsed.search && parsed.search.length > 1);
    const protocol = parsed.protocol.toLowerCase();
    const hostname = parsed.hostname.toLowerCase();
    const portPart = parsed.port ? `:${parsed.port}` : '';
    const pathname = parsed.pathname || '/';
    const queryPart = hadQuery ? '?[REDACTED]' : '';

    const hostDisplay = hostname.includes(':') && !hostname.startsWith('[')
      ? `[${hostname}]`
      : hostname;
    const credPrefix = hadEmbeddedCredentials ? '[REDACTED]@' : '';
    const sanitizedUrl = `${protocol}//${credPrefix}${hostDisplay}${portPart}${pathname}${queryPart}`;

    return {
      valid: true,
      sanitizedUrl,
      protocol,
      hostname: hostname.replace(/^\[|\]$/g, ''),
      isLoopback: isLoopbackHostname(hostname),
      hadEmbeddedCredentials,
      hadQuery
    };
  } catch {
    return {
      valid: false,
      sanitizedUrl: '[UNPARSEABLE_URL]',
      protocol: null,
      hostname: null,
      isLoopback: false,
      hadEmbeddedCredentials: false,
      hadQuery: false
    };
  }
}

/**
 * Inspect an MCP server configuration object for authentication presence without
 * retaining any raw credential or header values.
 *
 * Distinguishes:
 * - `configured`: explicit auth header / env token var / recognized OAuth config keys
 * - `unknown`: opaque non-empty `auth`/`oauth` object lacking recognized auth keys
 * - `none`: no auth configuration found
 *
 * @param {Record<string, any>} cfg
 */
export function extractMcpAuthMetadata(cfg) {
  const authKeys = [];
  const hardcodedSecretHeaderKeys = [];
  let hasVerifiedAuth = false;
  let hasUnknownAuthBlock = false;

  if (!cfg || typeof cfg !== 'object') {
    return { hasAuth: false, authStatus: 'none', authKeys, hardcodedSecretHeaderKeys };
  }

  const checkHeaderMap = (mapObj, isEnvRefMap = false) => {
    if (!mapObj || typeof mapObj !== 'object' || Array.isArray(mapObj)) return;
    for (const [key, val] of Object.entries(mapObj)) {
      if (!AUTH_HEADER_NAME_RE.test(key)) continue;
      if (typeof val === 'string' && val.trim().length > 0) {
        authKeys.push(key);
        hasVerifiedAuth = true;
        if (!isEnvRefMap && !ENV_PLACEHOLDER_RE.test(val)) {
          hardcodedSecretHeaderKeys.push(key);
        }
      }
    }
  };

  checkHeaderMap(cfg.headers, false);
  checkHeaderMap(cfg.http_headers, false);
  checkHeaderMap(cfg.env_http_headers, true);

  for (const envField of ['bearer_token_env_var', 'bearerTokenEnvVar', 'tokenEnvVar', 'apiKeyEnvVar']) {
    if (typeof cfg[envField] === 'string' && cfg[envField].trim().length > 0) {
      authKeys.push(envField);
      hasVerifiedAuth = true;
    }
  }

  for (const blockKey of ['auth', 'oauth']) {
    const blk = cfg[blockKey];
    if (blk && typeof blk === 'object' && !Array.isArray(blk)) {
      const keys = Object.keys(blk);
      if (keys.length > 0) {
        const hasRecognized = keys.some((k) => KNOWN_AUTH_BLOCK_KEYS.has(k) && blk[k] !== undefined && blk[k] !== null && blk[k] !== '');
        if (hasRecognized) {
          authKeys.push(blockKey);
          hasVerifiedAuth = true;
        } else {
          authKeys.push(`${blockKey}(unknown)`);
          hasUnknownAuthBlock = true;
        }
      }
    }
  }

  const uniqueAuthKeys = [...new Set(authKeys)];
  const uniqueHardcoded = [...new Set(hardcodedSecretHeaderKeys)];
  const authStatus = hasVerifiedAuth ? 'configured' : (hasUnknownAuthBlock ? 'unknown' : 'none');

  return {
    hasAuth: hasVerifiedAuth,
    authStatus,
    authKeys: uniqueAuthKeys,
    hardcodedSecretHeaderKeys: uniqueHardcoded
  };
}

/**
 * Normalize a map of MCP server definitions (`mcpServers` / `mcp_servers`) into
 * safe metadata records.
 *
 * @param {Record<string, any> | null | undefined} serversMap
 * @param {{
 *   agent: 'claude' | 'codex' | 'cursor',
 *   layer: string,
 *   file: string,
 *   declaredOnly?: boolean,
 *   getLine: (serverName: string) => number
 * }} meta
 */
export function collectMcpServerRecords(serversMap, meta) {
  const out = [];
  if (!serversMap || typeof serversMap !== 'object' || Array.isArray(serversMap)) {
    return out;
  }

  for (const [name, cfg] of Object.entries(serversMap)) {
    if (!cfg || typeof cfg !== 'object' || Array.isArray(cfg)) continue;
    const rawUrl = typeof cfg.url === 'string'
      ? cfg.url
      : (typeof cfg.serverUrl === 'string'
        ? cfg.serverUrl
        : (typeof cfg.endpoint === 'string' ? cfg.endpoint : null));

    const explicitType = typeof cfg.type === 'string'
      ? cfg.type.toLowerCase()
      : (typeof cfg.transport === 'string' ? cfg.transport.toLowerCase() : null);

    const urlInfo = rawUrl ? sanitizeMcpUrl(rawUrl) : null;
    const transport = explicitType || (urlInfo ? (urlInfo.protocol === 'http:' || urlInfo.protocol === 'https:' ? 'http' : urlInfo.protocol || 'remote') : (cfg.command ? 'stdio' : 'unknown'));
    const auth = extractMcpAuthMetadata(cfg);

    out.push({
      agent: meta.agent,
      name,
      layer: meta.layer,
      file: meta.file,
      line: meta.getLine ? meta.getLine(name) : 1,
      declaredOnly: Boolean(meta.declaredOnly),
      transport,
      url: urlInfo ? urlInfo.sanitizedUrl : null,
      protocol: urlInfo ? urlInfo.protocol : null,
      hostname: urlInfo ? urlInfo.hostname : null,
      isLoopback: urlInfo ? urlInfo.isLoopback : false,
      hadEmbeddedCredentials: urlInfo ? urlInfo.hadEmbeddedCredentials : false,
      hasAuth: auth.hasAuth,
      authStatus: auth.authStatus,
      authKeys: auth.authKeys,
      hardcodedSecretHeaderKeys: auth.hardcodedSecretHeaderKeys
    });
  }

  return out;
}
