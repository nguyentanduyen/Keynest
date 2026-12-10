import type { FastifyInstance, FastifyRequest } from 'fastify';
import { z } from 'zod';
import type { AppContext } from '../../context.js';
import { describeError, forwardHttp, ProxyError } from '../../proxy/httpForward.js';
import { badRequest, conflict, forbidden } from '../../util/errors.js';
import type { Guards } from '../adminApp.js';
import { parseBody } from '../common.js';
import { auditUser } from './system.js';
import { canAccessProject } from '../authz.js';
import type { Connection } from '../../services/connections.js';
import { detectService } from '../../services/detect.js';
import { blockSpecFromAudit, describeBlock, type BlockSpec } from '../../services/blocklist.js';

const projectCreateSchema = z.object({
  name: z.string().min(1).max(100),
  slug: z.string().min(1).max(32),
  description: z.string().max(1000).optional(),
  group: z.string().max(100).optional(),
});

const secretCreateSchema = z.object({
  name: z.string().min(1).max(64),
  type: z.string().min(1).max(32),
  description: z.string().max(500).optional(),
  value: z.string().min(1).max(64 * 1024),
});

export function registerProjectRoutes(api: FastifyInstance, ctx: AppContext, guards: Guards): void {
  const pre = { preHandler: guards.user };
  const pid = (request: FastifyRequest) => (request.params as { pid: string }).pid;
  const audit = (request: FastifyRequest, action: string, opts: Parameters<typeof auditUser>[4] = {}) =>
    auditUser(ctx, request, guards, action, opts);

  // --------------------------------------------------------------- projects

  api.get('/projects', pre, async (request) => {
    const user = guards.session(request).user;
    return { projects: ctx.vault.listProjects().filter((p) => canAccessProject(user, p.id)) };
  });

  api.post('/projects', pre, async (request) => {
    const body = parseBody(projectCreateSchema, request.body);
    const project = ctx.vault.createProject(body, guards.session(request).user.id);
    audit(request, 'project.create', { projectId: project.id, target: project.slug });
    return { project };
  });

  api.get('/projects/:pid', pre, async (request) => ({ project: ctx.vault.getProject(pid(request)) }));

  api.patch('/projects/:pid', pre, async (request) => {
    const body = parseBody(z.object({ name: z.string().max(100).optional(), description: z.string().max(1000).optional(), group: z.string().max(100).optional() }), request.body);
    const project = ctx.vault.updateProject(pid(request), body);
    audit(request, 'project.update', { projectId: project.id, target: project.slug });
    return { project };
  });

  api.delete('/projects/:pid', pre, async (request) => {
    const { confirm } = parseBody(z.object({ confirm: z.string() }), request.body);
    const project = ctx.vault.getProject(pid(request));
    // authorize() already requires write access to the project; deleting also needs ownership of it.
    const user = guards.session(request).user;
    if (user.role !== 'owner' && project.createdBy !== user.id) throw forbidden('Only owners and the creator of a project can delete it');
    if (confirm !== project.slug) throw badRequest('Type the project slug to confirm deletion');
    for (const conn of ctx.connections.list(project.id)) ctx.mcpPool.invalidate(conn.id);
    ctx.vault.deleteProject(project.id);
    audit(request, 'project.delete', { projectId: project.id, target: project.slug });
    return { ok: true };
  });

  // ---------------------------------------------------------------- secrets

  api.get('/projects/:pid/secrets', pre, async (request) => ({ secrets: ctx.vault.listSecrets(pid(request)) }));

  api.post('/projects/:pid/secrets', pre, async (request) => {
    const body = parseBody(secretCreateSchema, request.body);
    const secret = ctx.vault.createSecret(pid(request), body, guards.session(request).user.id);
    audit(request, 'secret.create', { projectId: pid(request), target: secret.name, detail: { type: secret.type } });
    return { secret };
  });

  api.patch('/projects/:pid/secrets/:sid', pre, async (request) => {
    const { sid } = request.params as { sid: string };
    const body = parseBody(z.object({ description: z.string().max(500).optional() }), request.body);
    const secret = ctx.vault.updateSecretMeta(pid(request), sid, body);
    audit(request, 'secret.update', { projectId: pid(request), target: secret.name });
    return { secret };
  });

  api.put('/projects/:pid/secrets/:sid/value', pre, async (request) => {
    const { sid } = request.params as { sid: string };
    const { value } = parseBody(z.object({ value: z.string().min(1).max(64 * 1024) }), request.body);
    const secret = ctx.vault.rotateSecret(pid(request), sid, value, guards.session(request).user.id);
    ctx.oauth.clear();
    audit(request, 'secret.rotate', { projectId: pid(request), target: secret.name, detail: { version: secret.version } });
    return { secret };
  });

  api.get('/projects/:pid/secrets/:sid/versions', pre, async (request) => {
    const { sid } = request.params as { sid: string };
    return { versions: ctx.vault.listVersions(pid(request), sid) };
  });

  api.post('/projects/:pid/secrets/:sid/rollback', pre, async (request) => {
    const { sid } = request.params as { sid: string };
    const { version } = parseBody(z.object({ version: z.number().int().min(1) }), request.body);
    const secret = ctx.vault.rollbackSecret(pid(request), sid, version, guards.session(request).user.id);
    ctx.oauth.clear();
    audit(request, 'secret.rollback', { projectId: pid(request), target: secret.name, detail: { from: version, version: secret.version } });
    return { secret };
  });

  api.delete('/projects/:pid/secrets/:sid', pre, async (request) => {
    const { sid } = request.params as { sid: string };
    const existing = ctx.vault.getSecret(pid(request), sid);
    const users = ctx.connections.usersOfSecret(pid(request), existing.name);
    if (users.length) throw conflict(`Secret is used by connection(s): ${users.join(', ')}. Update them first.`);
    ctx.vault.deleteSecret(pid(request), sid);
    audit(request, 'secret.delete', { projectId: pid(request), target: existing.name });
    return { ok: true };
  });

  // ------------------------------------------------------------ connections

  /** Adds the OAuth sign-in state (never token material) to connections that use it. */
  const withOAuth = (conn: Connection) => {
    const oauth = ctx.grants.status(conn);
    return oauth ? { ...conn, oauth } : conn;
  };

  api.get('/projects/:pid/connections', pre, async (request) => {
    ctx.vault.getProjectRow(pid(request));
    return { connections: ctx.connections.list(pid(request)).map(withOAuth) };
  });

  api.post('/projects/:pid/connections', pre, async (request) => {
    const connection = ctx.connections.create(pid(request), request.body);
    audit(request, 'connection.create', { projectId: pid(request), target: connection.slug, detail: { kind: connection.kind } });
    return { connection: withOAuth(connection) };
  });

  api.get('/projects/:pid/connections/:cid', pre, async (request) => {
    const { cid } = request.params as { cid: string };
    return { connection: withOAuth(ctx.connections.get(pid(request), cid)) };
  });

  api.put('/projects/:pid/connections/:cid', pre, async (request) => {
    const { cid } = request.params as { cid: string };
    const connection = ctx.connections.update(pid(request), cid, request.body);
    audit(request, 'connection.update', { projectId: pid(request), target: connection.slug });
    return { connection: withOAuth(connection) };
  });

  /**
   * OAuth sign-in for a connection. The redirect URI is this admin UI as the browser
   * reaches it (scheme from the socket, or from X-Forwarded-Proto behind a trusted proxy).
   */
  api.post('/projects/:pid/connections/:cid/oauth/start', pre, async (request) => {
    const { cid } = request.params as { cid: string };
    const conn = ctx.connections.get(pid(request), cid);
    const redirectUri = `${request.protocol}://${request.headers.host}/api/oauth/callback`;
    const user = guards.session(request).user;
    const result = await ctx.grants.start(conn, { id: user.id, username: user.username }, redirectUri);
    audit(request, 'connection.oauth_start', { projectId: conn.projectId, target: conn.slug, detail: { authorizationHost: new URL(result.authorizeUrl).host } });
    return { authorizeUrl: result.authorizeUrl, authorizationHost: new URL(result.authorizeUrl).host, redirectUri };
  });

  api.delete('/projects/:pid/connections/:cid/oauth', pre, async (request) => {
    const { cid } = request.params as { cid: string };
    const conn = ctx.connections.get(pid(request), cid);
    ctx.grants.disconnect(conn.id);
    ctx.mcpPool.invalidate(conn.id);
    audit(request, 'connection.oauth_disconnect', { projectId: conn.projectId, target: conn.slug });
    return { connection: withOAuth(conn) };
  });

  /**
   * Browser redirect from the authorization server. No session cookie arrives here
   * (SameSite=Strict, cross-site navigation): the one-time state identifies the sign-in.
   */
  api.get('/oauth/callback', { preHandler: guards.unsealed }, async (request, reply) => {
    const query = request.query as Record<string, string | undefined>;
    const result = await ctx.grants.complete(query, (projectId, id) => ctx.connections.list(projectId).find((c) => c.id === id));
    const conn = ctx.connections.list(result.projectId).find((c) => c.id === result.connectionId);
    ctx.audit.record({
      actorType: 'user',
      actorId: result.user.id,
      actorName: result.user.username,
      projectId: result.projectId,
      action: 'connection.oauth_connect',
      target: conn?.slug ?? result.connectionId,
      outcome: result.ok ? 'success' : 'error',
      detail: result.ok ? null : { error: result.error },
      ip: request.ip,
    });
    if (result.ok) ctx.mcpPool.invalidate(result.connectionId);
    let slug: string | null = null;
    try {
      slug = ctx.vault.getProject(result.projectId).slug;
    } catch {
      slug = null;
    }
    const params = new URLSearchParams({ select: result.connectionId, oauth: result.ok ? 'connected' : 'error' });
    if (result.error) params.set('reason', result.error);
    return reply.redirect(slug ? `/#/p/${encodeURIComponent(slug)}/connections?${params}` : '/');
  });

  api.delete('/projects/:pid/connections/:cid', pre, async (request) => {
    const { cid } = request.params as { cid: string };
    const connection = ctx.connections.delete(pid(request), cid);
    audit(request, 'connection.delete', { projectId: pid(request), target: connection.slug });
    return { ok: true };
  });

  /**
   * Recognises the service behind a base URL (unauthenticated probe, SSRF-guarded)
   * so the new-connection dialog can apply the matching template by itself.
   */
  api.post('/projects/:pid/connections/detect', pre, async (request) => {
    ctx.vault.getProjectRow(pid(request));
    const body = parseBody(
      z.object({ url: z.string().url().max(2000).refine((u) => /^https?:\/\//i.test(u), 'URL must use http or https'), allowPrivateNetwork: z.boolean().default(false) }),
      request.body,
    );
    const result = await detectService(body.url, body.allowPrivateNetwork);
    audit(request, 'connection.detect', {
      projectId: pid(request),
      target: new URL(body.url).host,
      outcome: result.ok ? 'success' : result.reason === 'unrecognized' ? 'success' : 'error',
      detail: result.ok ? { template: result.templateId } : { reason: result.reason },
    });
    return result;
  });

  /** Admin connectivity check. MCP: lists upstream tools. HTTP: one request, policy bypassed, body truncated. */
  api.post('/projects/:pid/connections/:cid/test', pre, async (request) => {
    const { cid } = request.params as { cid: string };
    const conn = ctx.connections.get(pid(request), cid);
    const started = Date.now();
    try {
      if (conn.kind === 'mcp') {
        const tools = await ctx.mcpPool.listTools(conn, { fresh: true });
        audit(request, 'connection.test', { projectId: conn.projectId, target: conn.slug, detail: { tools: tools.length } });
        return {
          ok: true,
          durationMs: Date.now() - started,
          tools: tools.map((t) => ({ name: t.name, title: t.title ?? t.annotations?.title ?? null, description: t.description ?? '', readOnly: t.annotations?.readOnlyHint ?? null, destructive: t.annotations?.destructiveHint ?? null })),
        };
      }
      const body = parseBody(z.object({ method: z.enum(['GET', 'HEAD']).default('GET'), path: z.string().max(2000).optional() }), request.body ?? {});
      const path = body.path ?? conn.config.settings.testPath ?? '/';
      const result = await forwardHttp(ctx, conn, { method: body.method, rawPath: path, headers: { accept: 'application/json, */*' } }, { skipPolicy: true });
      audit(request, 'connection.test', { projectId: conn.projectId, target: conn.slug, detail: { status: result.status, path } });
      const location = result.headers.location;
      return {
        // Keynest never follows redirects, so a 3xx (often a login page) is a failed check too.
        ok: result.status >= 200 && result.status < 300,
        durationMs: Date.now() - started,
        path,
        status: result.status,
        location: typeof location === 'string' ? location : null,
        contentType: result.headers['content-type'] ?? null,
        preview: result.body.subarray(0, 2000).toString('utf8'),
      };
    } catch (err) {
      const message = err instanceof ProxyError ? err.message : describeError(err);
      audit(request, 'connection.test', { projectId: conn.projectId, target: conn.slug, outcome: 'error', detail: { error: message.slice(0, 300) } });
      return { ok: false, durationMs: Date.now() - started, error: message };
    }
  });

  // ----------------------------------------------------------------- tokens

  api.get('/projects/:pid/tokens', pre, async (request) => {
    ctx.vault.getProjectRow(pid(request));
    return { tokens: ctx.tokens.list(pid(request)) };
  });

  api.post('/projects/:pid/tokens', pre, async (request) => {
    const { token, record } = ctx.tokens.create(pid(request), request.body, guards.session(request).user.id);
    audit(request, 'token.create', { projectId: pid(request), target: record.name, detail: { connections: record.connections, expiresAt: record.expiresAt } });
    return { token, record };
  });

  api.patch('/projects/:pid/tokens/:tid', pre, async (request) => {
    const { tid } = request.params as { tid: string };
    const record = ctx.tokens.update(pid(request), tid, request.body);
    audit(request, 'token.update', {
      projectId: pid(request),
      target: record.name,
      detail: { connections: record.connections, expiresAt: record.expiresAt, rateLimitPerMinute: record.rateLimitPerMinute, ipAllowlist: record.ipAllowlist.length },
    });
    return { record };
  });

  api.delete('/projects/:pid/tokens/:tid', pre, async (request) => {
    const { tid } = request.params as { tid: string };
    const record = ctx.tokens.revoke(pid(request), tid);
    audit(request, 'token.revoke', { projectId: pid(request), target: record.name });
    return { record };
  });

  // -------------------------------------------------------- blocked requests

  api.get('/projects/:pid/blocked', pre, async (request) => {
    ctx.vault.getProjectRow(pid(request));
    return { blocked: ctx.blocklist.list(pid(request)) };
  });

  /**
   * Blocks the requests that activity-log entries describe. The entries are read on the
   * server, so the client cannot block something that was never called, nor reach into
   * another project's log.
   */
  api.post('/projects/:pid/blocked', pre, async (request) => {
    ctx.vault.getProjectRow(pid(request));
    const { auditIds } = parseBody(z.object({ auditIds: z.array(z.number().int().positive()).min(1).max(500) }), request.body);
    const specs = new Map<string, BlockSpec>();
    let skipped = 0;
    for (const row of ctx.audit.byIds([...new Set(auditIds)])) {
      const spec = row.project_id === pid(request) ? blockSpecFromAudit(row.action, row.target) : null;
      if (spec) specs.set(describeBlock(spec), spec);
      else skipped++;
    }
    if (!specs.size) throw badRequest('None of the selected entries is an agent request that can be blocked');
    const user = guards.session(request).user;
    const added = ctx.blocklist.add(pid(request), [...specs.values()], { id: user.id, username: user.username });
    for (const entry of added) audit(request, 'blocklist.add', { projectId: pid(request), target: describeBlock(entry), detail: { kind: entry.kind } });
    return { added, alreadyBlocked: specs.size - added.length, skipped };
  });

  api.delete('/projects/:pid/blocked', pre, async (request) => {
    ctx.vault.getProjectRow(pid(request));
    const { ids } = parseBody(z.object({ ids: z.array(z.string().min(1).max(64)).min(1).max(500) }), request.body);
    const removed = ctx.blocklist.remove(pid(request), [...new Set(ids)]);
    for (const entry of removed) audit(request, 'blocklist.remove', { projectId: pid(request), target: describeBlock(entry), detail: { kind: entry.kind, hits: entry.hits } });
    return { removed: removed.length };
  });
}
