import zlib from 'node:zlib';
import { request } from 'undici';
import type { HttpConnection } from '../services/connections.js';
import type { Vault } from '../services/vault.js';
import type { BlocklistService } from '../services/blocklist.js';
import { resolveAuth, type OAuthTokenCache } from './auth.js';
import { headerForwarder } from './headers.js';
import { assertUrlAllowed, dispatcherFor } from './netguard.js';
import { isHttpAllowed, sanitizeAgentPath } from './policy.js';
import type { OAuthGrantService } from '../services/oauthGrants.js';

/** Upstream response headers that are never returned to agents. */
const DROP_RESPONSE_HEADERS = new Set([
  'set-cookie',
  'set-cookie2',
  'connection',
  'keep-alive',
  'transfer-encoding',
  'te',
  'trailer',
  'upgrade',
  'content-length',
  'content-encoding',
  'proxy-authenticate',
  'www-authenticate',
  'alt-svc',
]);

const BODYLESS = new Set(['GET', 'HEAD', 'OPTIONS']);

export interface ForwardInput {
  method: string;
  /** Raw path + query relative to the connection base URL, as sent by the agent. */
  rawPath: string;
  headers: Record<string, string | string[] | undefined>;
  body?: Buffer;
}

export interface ForwardResult {
  status: number;
  headers: Record<string, string>;
  body: Buffer;
}

export class ProxyError extends Error {
  constructor(
    readonly status: number,
    message: string,
    readonly outcome: 'denied' | 'error',
  ) {
    super(message);
    this.name = 'ProxyError';
  }
}

export interface ForwardContext {
  vault: Vault;
  oauth: OAuthTokenCache;
  grants: OAuthGrantService;
  blocklist: BlocklistService;
}

/**
 * Forwards one agent request to an HTTP connection:
 * validate path → enforce allow rules → inject credentials → call upstream with the
 * network guard → buffer (bounded) → decompress → redact → return.
 */
export async function forwardHttp(
  ctx: ForwardContext,
  conn: HttpConnection,
  input: ForwardInput,
  opts: { skipPolicy?: boolean } = {},
): Promise<ForwardResult> {
  const method = input.method.toUpperCase();
  const safe = sanitizeAgentPath(input.rawPath);
  if (!safe.ok) throw new ProxyError(400, safe.reason, 'denied');
  if (!opts.skipPolicy && ctx.blocklist.checkHttp(conn.projectId, conn.slug, method, safe.path)) {
    throw new ProxyError(403, `${method} ${safe.path} is blocked on connection "${conn.slug}" by a Keynest administrator`, 'denied');
  }
  if (!opts.skipPolicy && !isHttpAllowed(conn.config.policy, method, safe.path)) {
    throw new ProxyError(403, `${method} ${safe.path} is not allowed by the policy of connection "${conn.slug}"`, 'denied');
  }

  const base = new URL(conn.url);
  const basePath = base.pathname.replace(/\/+$/, '');
  const target = new URL(base.origin + basePath + safe.path);
  if (target.origin !== base.origin || (basePath && target.pathname !== basePath && !target.pathname.startsWith(`${basePath}/`))) {
    throw new ProxyError(400, 'Resolved URL escapes the connection base URL', 'denied');
  }
  const params = new URLSearchParams(base.search);
  for (const [k, v] of new URLSearchParams(safe.search)) params.append(k, v);

  const settings = conn.config.settings;
  const auth = await resolveAuth(conn.config.auth, {
    vault: ctx.vault,
    oauth: ctx.oauth,
    grants: ctx.grants,
    projectId: conn.projectId,
    connectionId: conn.id,
    connectionUrl: conn.url,
    allowPrivateNetwork: settings.allowPrivateNetwork,
    timeoutMs: settings.timeoutMs,
  }).catch((err: unknown) => {
    throw new ProxyError(502, `Could not prepare upstream credentials: ${(err as Error).message}`, 'error');
  });
  for (const [k] of auth.query) params.delete(k);
  for (const [k, v] of auth.query) params.append(k, v);
  const query = params.toString();
  if (query) target.search = query;

  // Agent headers are forwarded from an allowlist (see headers.ts); everything else is dropped.
  const forwardable = headerForwarder(settings.forwardHeaders);
  const headers: Record<string, string> = {};
  for (const [name, value] of Object.entries(input.headers)) {
    const lower = name.toLowerCase();
    if (value === undefined || !forwardable(lower)) continue;
    if (lower in auth.headers) continue;
    headers[lower] = Array.isArray(value) ? value.join(', ') : value;
  }
  Object.assign(headers, auth.headers);
  headers['accept-encoding'] = 'identity';
  headers['user-agent'] ??= 'Keynest-Proxy/0.1';

  let upstream: Awaited<ReturnType<typeof request>>;
  try {
    assertUrlAllowed(target, settings.allowPrivateNetwork);
    upstream = await request(target, {
      method: method as 'GET',
      headers,
      body: BODYLESS.has(method) ? undefined : input.body,
      dispatcher: dispatcherFor(settings.allowPrivateNetwork),
      headersTimeout: settings.timeoutMs,
      bodyTimeout: settings.timeoutMs,
      signal: AbortSignal.timeout(settings.timeoutMs),
    });
  } catch (err) {
    throw new ProxyError(502, `Upstream request failed: ${auth.redactor.string(describeError(err))}`, 'error');
  }

  let body = await readLimited(upstream.body, settings.maxResponseBytes);
  const encoding = String(upstream.headers['content-encoding'] ?? '').toLowerCase().trim();
  if (encoding && encoding !== 'identity') body = decompress(body, encoding, settings.maxResponseBytes);

  const outHeaders: Record<string, string> = {};
  for (const [name, value] of Object.entries(upstream.headers)) {
    if (value === undefined || DROP_RESPONSE_HEADERS.has(name.toLowerCase())) continue;
    outHeaders[name] = auth.redactor.string(Array.isArray(value) ? value.join(', ') : value);
  }
  return { status: upstream.statusCode, headers: outHeaders, body: auth.redactor.buffer(body) };
}

async function readLimited(stream: AsyncIterable<Buffer> & { destroy?: () => void }, limit: number): Promise<Buffer> {
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const chunk of stream) {
    size += chunk.length;
    if (size > limit) {
      stream.destroy?.();
      throw new ProxyError(502, `Upstream response exceeds the ${limit} byte limit of this connection`, 'error');
    }
    chunks.push(chunk);
  }
  return Buffer.concat(chunks);
}

function decompress(body: Buffer, encoding: string, limit: number): Buffer {
  const opts = { maxOutputLength: limit };
  try {
    switch (encoding) {
      case 'gzip':
      case 'x-gzip':
        return zlib.gunzipSync(body, opts);
      case 'deflate':
        return zlib.inflateSync(body, opts);
      case 'br':
        return zlib.brotliDecompressSync(body, opts);
      default:
        throw new Error(`unsupported content-encoding ${encoding}`);
    }
  } catch (err) {
    throw new ProxyError(502, `Could not decode upstream response: ${(err as Error).message}`, 'error');
  }
}

export function describeError(err: unknown): string {
  if (err instanceof Error) {
    const cause = (err as Error & { cause?: unknown }).cause;
    return cause instanceof Error ? `${err.message} (${cause.message})` : err.message;
  }
  return String(err);
}
