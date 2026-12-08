import crypto from 'node:crypto';

/**
 * Compute a deterministic, URL-safe, opaque hookId from a hook record's identity fields.
 * Used as the sole server-side lookup key for POST /api/hook-test so clients can never
 * pass arbitrary shell commands.
 *
 * @param {{ agent: string, layer: string, event: string, matcher?: string|null, file: string, line: number, command?: string|null }} rec
 * @returns {string}
 */
export function computeHookId(rec) {
  const material = [
    rec.agent || '',
    rec.layer || '',
    rec.event || '',
    rec.matcher ?? '',
    rec.file || '',
    String(rec.line || 0),
    rec.command || ''
  ].join('|');
  const digest = crypto.createHash('sha256').update(material, 'utf8').digest('hex').slice(0, 12);
  return `hk_${digest}`;
}
