import type { FastifyInstance, FastifyRequest } from 'fastify';
import QRCode from 'qrcode';
import { z } from 'zod';
import type { AppContext } from '../../context.js';
import { safeEqual } from '../../crypto/random.js';
import { badRequest, conflict, forbidden, HttpError, tooMany } from '../../util/errors.js';
import type { Guards } from '../adminApp.js';
import { parseBody } from '../common.js';
import { ROLES } from '../../services/users.js';
import { RETENTION_MAX_DAYS, RETENTION_MIN_DAYS } from '../../services/audit.js';

export function auditUser(
  ctx: AppContext,
  request: FastifyRequest,
  guards: Guards,
  action: string,
  opts: { target?: string; projectId?: string | null; outcome?: 'success' | 'denied' | 'error'; detail?: Record<string, unknown> } = {},
): void {
  let user: { id: string; username: string } | null = null;
  try {
    user = guards.session(request).user;
  } catch {
    user = null;
  }
  ctx.audit.record({
    actorType: 'user',
    actorId: user?.id ?? null,
    actorName: user?.username ?? null,
    projectId: opts.projectId ?? null,
    action,
    target: opts.target ?? null,
    outcome: opts.outcome ?? 'success',
    detail: opts.detail ?? null,
    ip: request.ip,
  });
}

const projectsSchema = z.array(z.string().min(1).max(64)).max(500).nullable();

const loginSchema = z.object({
  username: z.string().min(1).max(64),
  password: z.string().min(1).max(256),
  totp: z.string().max(10).optional(),
});

const setupSchema = z.object({
  setupToken: z.string().min(1).max(100),
  username: z.string().min(1).max(64),
  password: z.string().min(1).max(256),
  passphrase: z.string().max(1024).optional(),
});

export function registerSystemRoutes(api: FastifyInstance, ctx: AppContext, guards: Guards): void {
  api.get('/status', async () => ({
    version: ctx.version,
    needsSetup: ctx.users.count() === 0,
    initialized: ctx.keyring.initialized,
    sealed: ctx.keyring.sealed,
    unsealMode: ctx.keyring.mode,
    proxy: { port: ctx.config.proxyPort, publicUrl: ctx.config.publicProxyUrl, tls: Boolean(ctx.config.tls) },
  }));

  // ------------------------------------------------------------------ setup

  api.post('/setup', async (request, reply) => {
    if (!ctx.limits.unseal.take(`setup:${request.ip}`)) throw tooMany();
    const body = parseBody(setupSchema, request.body);
    if (ctx.users.count() > 0 || !ctx.setup.token) throw conflict('Keynest is already set up');
    if (!safeEqual(body.setupToken.trim(), ctx.setup.token)) {
      ctx.audit.record({ actorType: 'system', action: 'system.setup', outcome: 'denied', detail: { reason: 'bad setup token' }, ip: request.ip });
      throw forbidden('Invalid setup token. Copy it from the Keynest container logs.');
    }
    if (ctx.keyring.mode === 'passphrase' && !ctx.keyring.initialized) {
      if (!body.passphrase || body.passphrase.length < 12) throw badRequest('Choose an unseal passphrase of at least 12 characters');
      ctx.users.validateNew(body.username, body.password);
      await ctx.keyring.initWithPassphrase(body.passphrase);
    }
    if (ctx.keyring.sealed) throw new HttpError(503, 'Keynest is sealed. Unseal it first.', 'sealed');
    const user = await ctx.users.create(body.username, body.password);
    ctx.setup.token = null;
    ctx.audit.record({ actorType: 'user', actorId: user.id, actorName: user.username, action: 'system.setup', outcome: 'success', ip: request.ip });
    const result = await ctx.users.login(body.username, body.password, undefined, { ip: request.ip, userAgent: String(request.headers['user-agent'] ?? '') });
    if (result.status !== 'ok') throw new Error('unexpected MFA requirement on first login');
    guards.setSessionCookie(request, reply, result.sessionToken, result.session.expiresAt);
    return { user: result.session.user, csrfToken: result.session.csrfToken };
  });

  // ------------------------------------------------------------- seal state

  api.post('/unseal', async (request) => {
    if (!ctx.limits.unseal.take(`unseal:${request.ip}`)) throw tooMany('Too many unseal attempts, wait a minute');
    const { passphrase } = parseBody(z.object({ passphrase: z.string().min(1).max(1024) }), request.body);
    try {
      await ctx.keyring.unsealWithPassphrase(passphrase);
    } catch (err) {
      ctx.audit.record({ actorType: 'system', action: 'system.unseal', outcome: 'denied', ip: request.ip });
      throw badRequest((err as Error).message);
    }
    ctx.audit.record({ actorType: 'system', action: 'system.unseal', outcome: 'success', ip: request.ip });
    return { sealed: false };
  });

  api.post('/seal', { preHandler: guards.user }, async (request) => {
    if (ctx.keyring.mode !== 'passphrase') throw badRequest('Sealing is only available in passphrase mode (file mode unseals automatically on restart)');
    auditUser(ctx, request, guards, 'system.seal');
    ctx.keyring.seal();
    return { sealed: true };
  });

  api.post('/vault/passphrase', { preHandler: [guards.unsealed, guards.user] }, async (request) => {
    if (!ctx.limits.unseal.take(`passphrase:${request.ip}`)) throw tooMany('Too many attempts, wait a minute');
    const body = parseBody(z.object({ current: z.string().min(1).max(1024), next: z.string().min(1).max(1024) }), request.body);
    try {
      await ctx.keyring.changePassphrase(body.current, body.next);
    } catch (err) {
      auditUser(ctx, request, guards, 'system.passphrase_change', { outcome: 'denied' });
      throw badRequest((err as Error).message);
    }
    auditUser(ctx, request, guards, 'system.passphrase_change');
    return { ok: true };
  });

  // --------------------------------------------------------------- settings

  const settings = () => ({ auditRetentionDays: ctx.audit.retentionDays() });

  api.get('/settings', { preHandler: guards.user }, async () => ({ settings: settings() }));

  // Owner-only: authorize() refuses writes outside projects for other roles.
  api.put('/settings', { preHandler: guards.user }, async (request) => {
    const body = parseBody(
      z.object({
        auditRetentionDays: z
          .number()
          .int()
          .min(0)
          .max(RETENTION_MAX_DAYS)
          .refine((d) => d === 0 || d >= RETENTION_MIN_DAYS, `Keep entries at least ${RETENTION_MIN_DAYS} days, or 0 to keep them forever`),
      }),
      request.body,
    );
    const before = ctx.audit.retentionDays();
    if (body.auditRetentionDays !== before) {
      ctx.audit.setRetentionDays(body.auditRetentionDays);
      auditUser(ctx, request, guards, 'system.settings', { detail: { auditRetentionDays: { from: before, to: body.auditRetentionDays } } });
    }
    const { deleted } = await ctx.audit.prune();
    return { settings: settings(), pruned: deleted };
  });

  // ------------------------------------------------------------------- auth

  api.post('/auth/login', { preHandler: guards.unsealed }, async (request, reply) => {
    const body = parseBody(loginSchema, request.body);
    if (!ctx.limits.login.take(`ip:${request.ip}`) || !ctx.limits.login.take(`user:${body.username.toLowerCase()}`)) {
      throw tooMany('Too many login attempts, wait a minute');
    }
    try {
      const result = await ctx.users.login(body.username, body.password, body.totp || undefined, {
        ip: request.ip,
        userAgent: String(request.headers['user-agent'] ?? ''),
      });
      if (result.status === 'mfa_required') return { mfaRequired: true };
      guards.setSessionCookie(request, reply, result.sessionToken, result.session.expiresAt);
      ctx.audit.record({ actorType: 'user', actorId: result.session.user.id, actorName: result.session.user.username, action: 'auth.login', outcome: 'success', ip: request.ip });
      return { user: result.session.user, csrfToken: result.session.csrfToken };
    } catch (err) {
      ctx.audit.record({ actorType: 'user', actorName: body.username.slice(0, 64), action: 'auth.login', outcome: 'denied', detail: { reason: (err as Error).message }, ip: request.ip });
      throw err;
    }
  });

  api.post('/auth/logout', async (request, reply) => {
    ctx.users.logout(guards.cookieToken(request));
    guards.clearSessionCookie(reply);
    return { ok: true };
  });

  api.get('/auth/session', { preHandler: guards.user }, async (request) => {
    const session = guards.session(request);
    return { user: session.user, csrfToken: session.csrfToken, expiresAt: session.expiresAt };
  });

  // ---------------------------------------------------------------- account

  api.post('/account/password', { preHandler: guards.user }, async (request) => {
    const body = parseBody(z.object({ current: z.string().min(1).max(256), next: z.string().min(1).max(256) }), request.body);
    await ctx.users.changePassword(guards.session(request).user.id, body.current, body.next, guards.cookieToken(request));
    auditUser(ctx, request, guards, 'account.password_change');
    return { ok: true };
  });

  api.post('/account/totp/begin', { preHandler: guards.user }, async (request) => {
    const { secret, uri } = ctx.users.beginTotp(guards.session(request).user.id);
    const qr = await QRCode.toDataURL(uri, { margin: 1, width: 220 });
    return { secret, uri, qr };
  });

  api.post('/account/totp/enable', { preHandler: guards.user }, async (request) => {
    const { code } = parseBody(z.object({ code: z.string().min(6).max(10) }), request.body);
    ctx.users.enableTotp(guards.session(request).user.id, code);
    auditUser(ctx, request, guards, 'account.totp_enable');
    return { ok: true };
  });

  api.post('/account/totp/disable', { preHandler: guards.user }, async (request) => {
    const { password } = parseBody(z.object({ password: z.string().min(1).max(256) }), request.body);
    await ctx.users.disableTotp(guards.session(request).user.id, password);
    auditUser(ctx, request, guards, 'account.totp_disable');
    return { ok: true };
  });

  // ------------------------------------------------------------------ users

  api.get('/users', { preHandler: guards.user }, async () => ({ users: ctx.users.list() }));

  api.post('/users', { preHandler: guards.user }, async (request) => {
    const body = parseBody(
      z.object({
        username: z.string().min(1).max(64),
        password: z.string().min(1).max(256),
        role: z.enum(ROLES).default('viewer'),
        projects: projectsSchema.default(null),
      }),
      request.body,
    );
    const user = await ctx.users.create(body.username, body.password, { role: body.role, projects: body.projects });
    auditUser(ctx, request, guards, 'user.create', { target: user.username, detail: { role: user.role, projects: user.projects?.length ?? 'all' } });
    return { user };
  });

  api.patch('/users/:id', { preHandler: guards.user }, async (request) => {
    const { id } = request.params as { id: string };
    const body = parseBody(z.object({ role: z.enum(ROLES).optional(), projects: projectsSchema.optional() }), request.body);
    const user = ctx.users.updateAccess(id, body, guards.session(request).user.id);
    auditUser(ctx, request, guards, 'user.update', { target: user.username, detail: { role: user.role, projects: user.projects?.length ?? 'all' } });
    return { user };
  });

  api.delete('/users/:id', { preHandler: guards.user }, async (request) => {
    const { id } = request.params as { id: string };
    const user = ctx.users.delete(id, guards.session(request).user.id);
    auditUser(ctx, request, guards, 'user.delete', { target: user.username });
    return { ok: true };
  });
}
