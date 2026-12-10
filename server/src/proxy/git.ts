import type { IncomingHttpHeaders, IncomingMessage, ServerResponse } from 'node:http';
import { Transform, type TransformCallback } from 'node:stream';
import { pipeline } from 'node:stream/promises';
import { request } from 'undici';
import { referencedSecrets, type HttpConnection } from '../services/connections.js';
import { resolveAuth } from './auth.js';
import { describeError, ProxyError, type ForwardContext } from './httpForward.js';
import { assertUrlAllowed, dispatcherFor } from './netguard.js';
import { compilePathPattern, sanitizeAgentPath } from './policy.js';
import { Redactor } from './redact.js';

/**
 * Git smart HTTP through Keynest: /p/:project/git/:connection/<repo>.git/…
 *
 * Only the three endpoints of the smart protocol are reachable (info/refs with a service,
 * git-upload-pack, git-receive-pack). Pack data is streamed both ways unchanged: it is
 * binary, can be large and must not be rewritten, so it is never buffered or redacted.
 * Small non-pack responses (error pages) are buffered and redacted like the HTTP proxy's.
 */

export type GitEndpoint = 'info/refs' | 'git-upload-pack' | 'git-receive-pack';
export type GitService = 'git-upload-pack' | 'git-receive-pack';

export interface GitRequest {
  /** Repository path without ".git", e.g. "group/sub/repo". */
  repo: string;
  endpoint: GitEndpoint;
  service: GitService;
  /** fetch covers clone, fetch, pull and ls-remote; push is receive-pack. */
  operation: 'fetch' | 'push';
}

const SEGMENT = '[A-Za-z0-9_][A-Za-z0-9_.+-]*';
// The last segment is matched lazily so that a ".git" suffix is left to the optional group.
const GIT_PATH_RE = new RegExp(`^/((?:${SEGMENT}/)*[A-Za-z0-9_][A-Za-z0-9_.+-]*?)(?:\\.git)?/(info/refs|git-upload-pack|git-receive-pack)$`);
const SERVICES = new Set<string>(['git-upload-pack', 'git-receive-pack']);

/** Validates the agent part of a git URL. Anything other than the smart protocol is refused. */
export function parseGitRequest(method: string, rawPath: string): { ok: true; value: GitRequest } | { ok: false; status: number; reason: string } {
  const safe = sanitizeAgentPath(rawPath);
  if (!safe.ok) return { ok: false, status: 400, reason: safe.reason };
  const match = GIT_PATH_RE.exec(safe.path);
  if (!match || !match[1]) return { ok: false, status: 404, reason: 'Not a git smart HTTP endpoint (<repo>.git/info/refs, git-upload-pack or git-receive-pack)' };
  const repo = match[1];
  const endpoint = match[2] as GitEndpoint;
  const m = method.toUpperCase();
  let service: GitService;
  if (endpoint === 'info/refs') {
    if (m !== 'GET') return { ok: false, status: 405, reason: 'info/refs only answers GET' };
    const requested = new URLSearchParams(safe.search).get('service');
    // Without a service git falls back to the "dumb" protocol, which reads files directly.
    if (!requested || !SERVICES.has(requested)) return { ok: false, status: 403, reason: 'Only the smart HTTP protocol is supported' };
    service = requested as GitService;
  } else {
    if (m !== 'POST') return { ok: false, status: 405, reason: `${endpoint} only answers POST` };
    service = endpoint;
  }
  return { ok: true, value: { repo, endpoint, service, operation: service === 'git-receive-pack' ? 'push' : 'fetch' } };
}

/** Whether the connection's repository patterns cover a repository path. */
export function repoAllowed(patterns: string[], repo: string): boolean {
  return patterns.some((p) => compilePathPattern(`/${p}`).test(`/${repo}`));
}

/**
 * Where the connection's repositories are served: the configured git URL, or the API URL
 * with its API prefix taken off (https://gitlab.example.com/api/v4 → https://gitlab.example.com,
 * https://api.github.com → https://github.com).
 */
export function gitBaseUrl(conn: HttpConnection): string {
  const configured = conn.config.git?.url;
  const url = new URL(configured ?? conn.url);
  if (!configured) {
    if (url.hostname === 'api.github.com') url.hostname = 'github.com';
    else if (/^api\.[^.]+\.ghe\.com$/i.test(url.hostname)) url.hostname = url.hostname.slice(4);
    url.pathname = url.pathname.replace(/\/+$/, '').replace(/\/api\/v[34]$/i, '');
  }
  url.search = '';
  url.hash = '';
  return url.toString().replace(/\/+$/, '');
}

/**
 * The connection's credential as HTTP Basic, which is what git hosts accept for git over
 * HTTPS: a bearer or single-secret custom credential becomes the password, Basic passes as is.
 */
export async function gitCredentials(ctx: ForwardContext, conn: HttpConnection): Promise<{ authorization: string; redactor: Redactor }> {
  const username = conn.config.git?.username ?? 'oauth2';
  const asBasic = (secret: string, sensitive: string[]) => {
    const encoded = Buffer.from(`${username}:${secret}`, 'utf8').toString('base64');
    return { authorization: `Basic ${encoded}`, redactor: new Redactor([...sensitive, secret, encoded]) };
  };
  const auth = conn.config.auth;
  if (auth.type === 'none') throw new ProxyError(502, `Connection "${conn.slug}" has no credential to send to the git server`, 'error');
  if (auth.type === 'custom') {
    const names = [...referencedSecrets(auth)];
    if (names.length !== 1) {
      throw new ProxyError(502, `Git needs one token on connection "${conn.slug}"; its custom credential uses ${names.length} secrets`, 'error');
    }
    const token = ctx.vault.resolve(conn.projectId, names).get(names[0]!);
    if (!token) throw new ProxyError(502, `Secret "${names[0]}" is not available`, 'error');
    return asBasic(token, []);
  }
  const settings = conn.config.settings;
  const resolved = await resolveAuth(auth, {
    vault: ctx.vault,
    oauth: ctx.oauth,
    grants: ctx.grants,
    projectId: conn.projectId,
    connectionId: conn.id,
    connectionUrl: conn.url,
    allowPrivateNetwork: settings.allowPrivateNetwork,
    timeoutMs: settings.timeoutMs,
  });
  const header = resolved.headers['authorization'] ?? '';
  if (/^Basic\s/i.test(header)) return { authorization: header, redactor: resolved.redactor };
  const bearer = /^Bearer\s+(.+)$/i.exec(header);
  if (bearer) return asBasic(bearer[1]!, resolved.sensitive);
  throw new ProxyError(502, `Connection "${conn.slug}" has no credential git can use`, 'error');
}

/** Ref updates of a push, read from the commands at the start of a receive-pack request. */
export function parseReceivePackCommands(data: Buffer): { refs: string[]; complete: boolean } {
  const refs: string[] = [];
  let pos = 0;
  while (pos + 4 <= data.length) {
    const len = Number.parseInt(data.subarray(pos, pos + 4).toString('latin1'), 16);
    if (Number.isNaN(len)) return { refs, complete: true };
    if (len === 0) return { refs, complete: true }; // flush: end of the command list
    if (len < 4) return { refs, complete: true };
    if (pos + len > data.length) break;
    let line = data.subarray(pos + 4, pos + len).toString('utf8');
    const nul = line.indexOf('\0');
    if (nul !== -1) line = line.slice(0, nul);
    const [oldId, newId, ref] = line.replace(/\n$/, '').split(' ');
    if (oldId && newId && ref && /^[0-9a-f]{40,64}$/.test(oldId) && /^[0-9a-f]{40,64}$/.test(newId)) {
      const action = /^0+$/.test(oldId) ? 'create' : /^0+$/.test(newId) ? 'delete' : 'update';
      if (refs.length < 50) refs.push(`${action} ${ref.slice(0, 200)}`);
    }
    pos += len;
  }
  return { refs, complete: false };
}

/** Counts bytes passing through; for a push it also reads the ref updates off the front. */
class Tap extends Transform {
  bytes = 0;
  refs: string[] = [];
  private head: Buffer | null;

  constructor(sniffRefs: boolean) {
    super();
    this.head = sniffRefs ? Buffer.alloc(0) : null;
  }

  override _transform(chunk: Buffer, _enc: BufferEncoding, done: TransformCallback): void {
    this.bytes += chunk.length;
    if (this.head) {
      this.head = Buffer.concat([this.head, chunk]);
      const parsed = parseReceivePackCommands(this.head);
      this.refs = parsed.refs;
      if (parsed.complete || this.head.length > 64 * 1024) this.head = null;
    }
    done(null, chunk);
  }
}

/** Agent request headers git needs upstream; everything else is dropped. */
const FORWARD_REQUEST_HEADERS = ['content-type', 'content-length', 'content-encoding', 'accept', 'git-protocol', 'user-agent'];
/** Upstream response headers returned to git. */
const RETURN_RESPONSE_HEADERS = ['content-type', 'cache-control', 'expires', 'pragma'];
const MAX_TEXT_RESPONSE = 1024 * 1024;
/** Large clones and pushes take a while; the connection timeout still applies when it is longer. */
const GIT_MIN_TIMEOUT_MS = 300_000;

export interface GitForwardResult {
  status: number;
  bytesIn: number;
  bytesOut: number;
  refs: string[];
}

/**
 * Sends one git request upstream and streams the answer to `res`. Throws ProxyError before
 * anything is written; once the status line is out, failures only end the response.
 */
export async function forwardGit(
  ctx: ForwardContext,
  conn: HttpConnection,
  git: GitRequest,
  req: IncomingMessage,
  res: ServerResponse,
): Promise<GitForwardResult> {
  const settings = conn.config.settings;
  const target = new URL(`${gitBaseUrl(conn)}/${git.repo}.git/${git.endpoint}`);
  if (git.endpoint === 'info/refs') target.search = `service=${git.service}`;

  const credentials = await gitCredentials(ctx, conn).catch((err: unknown) => {
    if (err instanceof ProxyError) throw err;
    throw new ProxyError(502, `Could not prepare upstream credentials: ${(err as Error).message}`, 'error');
  });

  const headers: Record<string, string> = {};
  for (const name of FORWARD_REQUEST_HEADERS) {
    const value = (req.headers as IncomingHttpHeaders)[name];
    if (typeof value === 'string') headers[name] = value;
  }
  headers['authorization'] = credentials.authorization;
  headers['accept-encoding'] = 'identity';
  headers['user-agent'] ??= 'git/keynest-proxy';

  const tapIn = new Tap(git.endpoint === 'git-receive-pack' && !headers['content-encoding']);
  const abort = new AbortController();
  res.on('close', () => {
    if (!res.writableFinished) abort.abort();
  });
  const timeout = Math.max(settings.timeoutMs, GIT_MIN_TIMEOUT_MS);

  let upstream: Awaited<ReturnType<typeof request>>;
  try {
    assertUrlAllowed(target, settings.allowPrivateNetwork);
    let body: Transform | undefined;
    if (git.endpoint !== 'info/refs') {
      body = tapIn;
      pipeline(req, tapIn).catch(() => abort.abort());
    }
    upstream = await request(target, {
      method: git.endpoint === 'info/refs' ? 'GET' : 'POST',
      headers,
      body,
      dispatcher: dispatcherFor(settings.allowPrivateNetwork),
      headersTimeout: timeout,
      bodyTimeout: timeout,
      signal: abort.signal,
    });
  } catch (err) {
    throw new ProxyError(502, `Upstream request failed: ${credentials.redactor.string(describeError(err))}`, 'error');
  }

  const status = upstream.statusCode;
  if (status === 401 || status === 407) {
    upstream.body.resume();
    throw new ProxyError(502, `The git server rejected the credential stored in Keynest for connection "${conn.slug}" (HTTP ${status})`, 'error');
  }
  if (status >= 300 && status < 400) {
    upstream.body.resume();
    throw new ProxyError(502, `The git server answered with a redirect (HTTP ${status}); check the git URL of connection "${conn.slug}"`, 'error');
  }

  const outHeaders: Record<string, string> = { 'x-content-type-options': 'nosniff' };
  for (const name of RETURN_RESPONSE_HEADERS) {
    const value = upstream.headers[name];
    if (value !== undefined) outHeaders[name] = credentials.redactor.string(Array.isArray(value) ? value.join(', ') : value);
  }
  outHeaders['cache-control'] ??= 'no-cache';
  const contentType = String(upstream.headers['content-type'] ?? '').toLowerCase();

  if (!contentType.startsWith('application/x-git-')) {
    // Error pages and other small text: bounded, then redacted.
    const chunks: Buffer[] = [];
    let size = 0;
    for await (const chunk of upstream.body) {
      size += chunk.length;
      if (size > MAX_TEXT_RESPONSE) {
        upstream.body.destroy();
        throw new ProxyError(502, 'Upstream answered with an unexpected, oversized body', 'error');
      }
      chunks.push(chunk as Buffer);
    }
    const body = credentials.redactor.buffer(Buffer.concat(chunks));
    res.writeHead(status, { ...outHeaders, 'content-length': String(body.length) });
    res.end(body);
    return { status, bytesIn: tapIn.bytes, bytesOut: body.length, refs: tapIn.refs };
  }

  const length = upstream.headers['content-length'];
  if (typeof length === 'string') outHeaders['content-length'] = length;
  res.writeHead(status, outHeaders);
  const tapOut = new Tap(false);
  try {
    await pipeline(upstream.body, tapOut, res);
  } catch {
    // The client went away or the upstream broke off: the status line is already sent.
    res.destroy();
  }
  return { status, bytesIn: tapIn.bytes, bytesOut: tapOut.bytes, refs: tapIn.refs };
}
