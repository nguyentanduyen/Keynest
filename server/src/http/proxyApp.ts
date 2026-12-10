import Fastify, { type FastifyInstance, type FastifyReply, type FastifyRequest } from 'fastify';
import type { AppContext } from '../context.js';
import { authenticateAgent, extractAgentToken, type AgentContext } from '../proxy/agentAuth.js';
import { forwardGit, parseGitRequest, repoAllowed } from '../proxy/git.js';
import { describeError, forwardHttp, ProxyError } from '../proxy/httpForward.js';
import { handleMcpRequest } from '../proxy/mcpGateway.js';
import { tokenAllowsConnection } from '../proxy/policy.js';
import { HttpError } from '../util/errors.js';
import { installAccessLog, installErrorHandling, serverOptions } from './common.js';

/**
 * Agent-facing gateway. Exposes nothing but:
 *   /healthz
 *   /p/:project/http/:connection/*   credential-injecting HTTP reverse proxy
 *   /p/:project/git/:connection/*    git smart HTTP (clone, fetch, pull, push) with the connection's credential
 *   /p/:project/mcp                  MCP gateway (Streamable HTTP, stateless)
 */
export async function buildProxyApp(ctx: AppContext): Promise<FastifyInstance> {
  const app = Fastify(serverOptions(ctx, ctx.config.maxRequestBodyBytes));
  installErrorHandling(app);
  installAccessLog(app);

  app.addHook('onSend', (_request, reply, payload, done) => {
    reply.header('x-content-type-options', 'nosniff');
    reply.header('cache-control', reply.getHeader('cache-control') ?? 'no-store');
    done(null, payload);
  });

  app.get('/healthz', async () => ({ ok: true, sealed: ctx.keyring.sealed }));

  await app.register(async (scope) => {
    scope.removeAllContentTypeParsers();
    scope.addContentTypeParser('*', { parseAs: 'buffer', bodyLimit: ctx.config.maxRequestBodyBytes }, (_req, body, done) => done(null, body));
    const handler = (request: FastifyRequest, reply: FastifyReply) => handleHttp(ctx, request, reply);
    scope.all('/p/:project/http/:conn', handler);
    scope.all('/p/:project/http/:conn/*', handler);
  });

  await app.register(async (scope) => {
    // Git request bodies (packs) are streamed by the handler, so nothing reads them here.
    scope.removeAllContentTypeParsers();
    scope.addContentTypeParser('*', (_req, _payload, done) => done(null));
    scope.all('/p/:project/git/:conn/*', (request, reply) => handleGit(ctx, request, reply));
  });

  await app.register(async (scope) => {
    scope.post('/p/:project/mcp', async (request, reply) => {
      const { project } = request.params as { project: string };
      const agent = authenticateAgent(ctx, request.headers, project, request.ip);
      reply.hijack();
      try {
        await handleMcpRequest(ctx, agent, request.raw, reply.raw, request.body);
      } catch (err) {
        request.log.error({ err }, 'MCP gateway failure');
        if (!reply.raw.headersSent) {
          reply.raw.writeHead(500, { 'content-type': 'application/json' });
          reply.raw.end(JSON.stringify({ jsonrpc: '2.0', error: { code: -32603, message: 'Internal error' }, id: null }));
        }
      }
    });
    const methodNotAllowed = async (_request: FastifyRequest, reply: FastifyReply) =>
      reply
        .code(405)
        .header('allow', 'POST')
        .send({ jsonrpc: '2.0', error: { code: -32000, message: 'Method not allowed: Keynest runs the MCP endpoint in stateless mode' }, id: null });
    scope.get('/p/:project/mcp', methodNotAllowed);
    scope.delete('/p/:project/mcp', methodNotAllowed);
  });

  return app;
}

/** Makes git ask its credential helper for the Keynest token (as the password). */
const GIT_CHALLENGE = 'Basic realm="Keynest", charset="UTF-8"';

/**
 * Git shows a text/plain error body to the user as "remote: …", so errors on the git route
 * are plain text. The unread request body (a pack, perhaps) is drained.
 */
function sendGitError(request: FastifyRequest, reply: FastifyReply, status: number, message: string): FastifyReply {
  request.raw.resume();
  reply.code(status).header('content-type', 'text/plain; charset=utf-8');
  if (status === 401) reply.header('www-authenticate', GIT_CHALLENGE);
  return reply.send(`${message}\n`);
}

async function handleGit(ctx: AppContext, request: FastifyRequest, reply: FastifyReply): Promise<unknown> {
  const { project, conn: connSlug } = request.params as { project: string; conn: string };
  // Git always asks once without credentials first: answer with the challenge, which is not
  // an authentication failure (no rate-limit strike, no audit entry).
  if (!extractAgentToken(request.headers) && !ctx.keyring.sealed) {
    return sendGitError(request, reply, 401, 'Keynest: use a Keynest token as the password');
  }
  let agent: AgentContext;
  try {
    agent = authenticateAgent(ctx, request.headers, project, request.ip);
  } catch (err) {
    if (err instanceof HttpError) return sendGitError(request, reply, err.statusCode, `Keynest: ${err.message}`);
    throw err;
  }

  const started = Date.now();
  const conn = ctx.connections.findBySlug(agent.project.id, connSlug);
  const record = (outcome: 'success' | 'denied' | 'error', target: string, detail: Record<string, unknown>) =>
    ctx.audit.record({
      actorType: 'agent',
      actorId: agent.token.id,
      actorName: agent.token.name,
      projectId: agent.project.id,
      action: 'proxy.git',
      target,
      outcome,
      detail: { durationMs: Date.now() - started, ...detail },
      ip: agent.ip,
    });
  const deny = (status: number, target: string, reason: string) => {
    record('denied', target, { reason });
    return sendGitError(request, reply, status, `Keynest: ${reason}`);
  };

  if (!conn || !conn.enabled || conn.kind !== 'http' || !tokenAllowsConnection(agent.token.config.connections, conn.slug)) {
    return deny(404, connSlug.slice(0, 64), `No connection "${connSlug.slice(0, 64)}" available for this token`);
  }
  const gitConfig = conn.config.git;
  if (!gitConfig?.enabled) return deny(403, conn.slug, `Git is not enabled on connection "${conn.slug}"`);

  const prefix = `/p/${project}/git/${connSlug}`;
  const rawUrl = request.raw.url ?? '';
  if (!rawUrl.startsWith(prefix)) return sendGitError(request, reply, 400, 'Keynest: malformed proxy URL');
  const parsed = parseGitRequest(request.method, rawUrl.slice(prefix.length));
  if (!parsed.ok) return deny(parsed.status, conn.slug, parsed.reason);
  const git = parsed.value;
  const target = `${conn.slug} ${git.operation} ${git.repo}`;
  if (!repoAllowed(gitConfig.repos, git.repo)) return deny(403, target, `Repository "${git.repo}" is not allowed on connection "${conn.slug}"`);
  if (git.operation === 'push' && !gitConfig.push) return deny(403, target, `Push is not allowed on connection "${conn.slug}"`);

  reply.hijack();
  try {
    const result = await forwardGit(ctx, conn, git, request.raw, reply.raw);
    record('success', target, {
      endpoint: git.endpoint,
      status: result.status,
      bytesIn: result.bytesIn,
      bytesOut: result.bytesOut,
      ...(result.refs.length ? { refs: result.refs } : {}),
    });
  } catch (err) {
    const proxyErr = err instanceof ProxyError ? err : null;
    const message = proxyErr ? proxyErr.message : describeError(err);
    record(proxyErr?.outcome ?? 'error', target, { endpoint: git.endpoint, error: message.slice(0, 300) });
    if (!proxyErr) request.log.error({ err }, 'git proxy failure');
    if (reply.raw.headersSent) {
      reply.raw.destroy();
    } else {
      request.raw.resume();
      reply.raw.writeHead(proxyErr?.status ?? 500, { 'content-type': 'text/plain; charset=utf-8', 'x-content-type-options': 'nosniff' });
      reply.raw.end(`Keynest: ${proxyErr ? message : 'internal error'}\n`);
    }
  }
  return reply;
}

async function handleHttp(ctx: AppContext, request: FastifyRequest, reply: FastifyReply): Promise<unknown> {
  const { project, conn: connSlug } = request.params as { project: string; conn: string };
  const agent: AgentContext = authenticateAgent(ctx, request.headers, project, request.ip);
  const started = Date.now();
  const conn = ctx.connections.findBySlug(agent.project.id, connSlug);
  const record = (outcome: 'success' | 'denied' | 'error', target: string, detail: Record<string, unknown>) =>
    ctx.audit.record({
      actorType: 'agent',
      actorId: agent.token.id,
      actorName: agent.token.name,
      projectId: agent.project.id,
      action: 'proxy.http',
      target,
      outcome,
      detail: { durationMs: Date.now() - started, ...detail },
      ip: agent.ip,
    });

  if (!conn || !conn.enabled || conn.kind !== 'http' || !tokenAllowsConnection(agent.token.config.connections, conn.slug)) {
    record('denied', `${connSlug.slice(0, 64)}`, { reason: 'unknown connection, disabled or not in token scope' });
    throw new HttpError(404, `No HTTP connection "${connSlug}" available for this token`, 'not_found');
  }

  const prefix = `/p/${project}/http/${connSlug}`;
  const rawUrl = request.raw.url ?? '';
  if (!rawUrl.startsWith(prefix)) throw new HttpError(400, 'Malformed proxy URL', 'bad_request');
  let rawPath = rawUrl.slice(prefix.length);
  if (rawPath === '' || rawPath.startsWith('?')) rawPath = `/${rawPath}`;
  const target = `${conn.slug} ${request.method} ${rawPath.split('?')[0]}`;

  try {
    const result = await forwardHttp(ctx, conn, {
      method: request.method,
      rawPath,
      headers: request.headers,
      body: Buffer.isBuffer(request.body) ? request.body : undefined,
    });
    record('success', target, { status: result.status, bytes: result.body.length });
    reply.code(result.status);
    for (const [name, value] of Object.entries(result.headers)) reply.header(name, value);
    return reply.send(result.body);
  } catch (err) {
    if (err instanceof ProxyError) {
      record(err.outcome, target, { error: err.message.slice(0, 300) });
      return reply.code(err.status).send({ error: err.message, code: err.outcome === 'denied' ? 'policy_denied' : 'upstream_error' });
    }
    record('error', target, { error: describeError(err).slice(0, 300) });
    throw err;
  }
}
