import type { HttpConnectionConfig, McpConnectionConfig } from '../services/connections.js';

/**
 * Validation of the agent-supplied part of an upstream URL.
 *
 * Everything ambiguous is rejected outright (fail closed): dot segments, encoded
 * slashes/dots/backslashes, empty segments, control characters. Because the allow
 * rules are matched against this exact string, an encoded variant of an allowed
 * path simply does not match, so encoding tricks can never widen access.
 */
export type SafePath = { ok: true; path: string; search: string } | { ok: false; reason: string };

// eslint-disable-next-line no-control-regex
const CONTROL = /[\u0000-\u001f\u007f]/;

export function sanitizeAgentPath(raw: string): SafePath {
  const qIndex = raw.indexOf('?');
  const path = (qIndex === -1 ? raw : raw.slice(0, qIndex)) || '/';
  const search = qIndex === -1 ? '' : raw.slice(qIndex);
  if (!path.startsWith('/')) return { ok: false, reason: 'Path must start with "/"' };
  if (path.length > 4096 || search.length > 8192) return { ok: false, reason: 'URL too long' };
  if (CONTROL.test(raw) || raw.includes('#') || raw.includes(' ')) return { ok: false, reason: 'Invalid characters in URL' };
  if (path.includes('\\')) return { ok: false, reason: 'Backslashes are not allowed' };
  if (/%(2e|2f|5c|00)/i.test(path)) return { ok: false, reason: 'Encoded ".", "/", "\\" or NUL are not allowed in the path' };
  // Servlet containers (Tomcat, Jetty: Jira, Confluence…) drop ";params" from each segment
  // before resolving dot segments, so "/allowed/..;/admin" would reach "/admin".
  if (/;|%3b/i.test(path)) return { ok: false, reason: 'Semicolons (path parameters) are not allowed in the path' };
  if (path.includes('//')) return { ok: false, reason: 'Empty path segments are not allowed' };
  const segments = path.split('/');
  if (segments.some((s) => s === '.' || s === '..')) return { ok: false, reason: 'Dot segments are not allowed' };
  if (/%(?![0-9a-f]{2})/i.test(raw)) return { ok: false, reason: 'Malformed percent-encoding' };
  return { ok: true, path, search };
}

const patternCache = new Map<string, RegExp>();

/** `*` matches within one segment, `**` matches any number of segments (including none). */
export function compilePathPattern(pattern: string): RegExp {
  let re = patternCache.get(pattern);
  if (re) return re;
  let src = '';
  let i = 0;
  while (i < pattern.length) {
    if (pattern.startsWith('/**', i) && (i + 3 === pattern.length || pattern[i + 3] === '/')) {
      src += '(?:/[^?#]*)?';
      i += 3;
    } else if (pattern.startsWith('**', i)) {
      src += '[^?#]*';
      i += 2;
    } else if (pattern[i] === '*') {
      src += '[^/?#]*';
      i += 1;
    } else {
      src += pattern[i]!.replace(/[.+?^${}()|[\]\\]/g, '\\$&');
      i += 1;
    }
  }
  re = new RegExp(`^${src}/?$`);
  patternCache.set(pattern, re);
  return re;
}

/**
 * Default deny: a request passes only if an allow rule matches it and no deny rule
 * does. Deny rules win regardless of order, so a broad allow ("every method on /**")
 * can still keep agents away from endpoints such as credential creation.
 */
export function isHttpAllowed(policy: HttpConnectionConfig['policy'], method: string, path: string): boolean {
  const m = method.toUpperCase();
  const matches = (rule: HttpConnectionConfig['policy']['rules'][number]) =>
    (rule.methods as string[]).includes(m) && compilePathPattern(rule.path).test(path);
  if (policy.rules.some((rule) => rule.deny && matches(rule))) return false;
  return policy.rules.some((rule) => !rule.deny && matches(rule));
}

export function isToolAllowed(policy: McpConnectionConfig['policy'], tool: string): boolean {
  return policy.allowAllTools || policy.tools.includes(tool);
}

export function tokenAllowsConnection(scopes: string[], slug: string): boolean {
  return scopes.includes('*') || scopes.includes(slug);
}
