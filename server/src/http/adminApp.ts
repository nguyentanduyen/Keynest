import fs from 'node:fs';
import fastifyCookie from '@fastify/cookie';
import fastifyStatic from '@fastify/static';
import Fastify, { type FastifyInstance, type FastifyReply, type FastifyRequest } from 'fastify';
import type { AppContext } from '../context.js';
import { safeEqual } from '../crypto/random.js';
import { authorize } from './authz.js';
import type { SessionInfo } from '../services/users.js';
import { forbidden, HttpError, unauthorized } from '../util/errors.js';
import { installAccessLog, installErrorHandling, serverOptions } from './common.js';
import { registerAuditRoutes } from './routes/audit.js';
import { registerProjectRoutes } from './routes/projects.js';
import { registerSystemRoutes } from './routes/system.js';

export const SESSION_COOKIE = 'kn_session';

const CSP = [
  "default-src 'self'",
  "script-src 'self'",
  "style-src 'self' 'unsafe-inline'",
  "img-src 'self' data:",
  "font-src 'self'",
  "connect-src 'self'",
  "object-src 'none'",
  "base-uri 'none'",
  "form-action 'self'",
  "frame-ancestors 'none'",
].join('; ');

const sessions = new WeakMap<FastifyRequest, SessionInfo>();

export interface Guards {
  /** Requires a valid session; for unsafe methods also a matching CSRF token and same-origin request. */
  user: (request: FastifyRequest, reply: FastifyReply) => Promise<void>;
  unsealed: (request: FastifyRequest, reply: FastifyReply) => Promise<void>;
  session: (request: FastifyRequest) => SessionInfo;
  cookieToken: (request: FastifyRequest) => string | undefined;
  setSessionCookie: (request: FastifyRequest, reply: FastifyReply, token: string, expiresAt: number) => void;
  clearSessionCookie: (reply: FastifyReply) => void;
}

function originHost(origin: string): string | null {
  try {
    return new URL(origin).host;
  } catch {
    return null;
  }
}

function isSecure(ctx: AppContext, request: FastifyRequest): boolean {
  return Boolean(ctx.config.tls) || request.protocol === 'https';
}

export async function buildAdminApp(ctx: AppContext): Promise<FastifyInstance> {
  const app = Fastify(serverOptions(ctx, 1024 * 1024));
  installErrorHandling(app);
  installAccessLog(app);
  await app.register(fastifyCookie);

  app.addHook('onSend', (request, reply, payload, done) => {
    reply.header('content-security-policy', CSP);
    reply.header('x-content-type-options', 'nosniff');
    reply.header('x-frame-options', 'DENY');
    reply.header('referrer-policy', 'no-referrer');
    reply.header('cross-origin-opener-policy', 'same-origin');
    reply.header('cross-origin-resource-policy', 'same-origin');
    reply.header('permissions-policy', 'camera=(), microphone=(), geolocation=(), payment=()');
    if (isSecure(ctx, request)) reply.header('strict-transport-security', 'max-age=31536000');
    if (request.url.startsWith('/api/')) reply.header('cache-control', 'no-store');
    done(null, payload);
  });

  const guards: Guards = {
    cookieToken: (request) => request.cookies[SESSION_COOKIE],
    session: (request) => {
      const session = sessions.get(request);
      if (!session) throw unauthorized();
      return session;
    },
    unsealed: async () => {
      if (ctx.keyring.sealed) throw new HttpError(503, 'Keynest is sealed. Unseal it first.', 'sealed');
    },
    user: async (request) => {
      if (ctx.keyring.sealed) throw new HttpError(503, 'Keynest is sealed. Unseal it first.', 'sealed');
      const session = ctx.users.session(request.cookies[SESSION_COOKIE]);
      if (!session) throw unauthorized();
      if (!['GET', 'HEAD', 'OPTIONS'].includes(request.method)) {
        const csrf = request.headers['x-csrf-token'];
        if (typeof csrf !== 'string' || !safeEqual(csrf, session.csrfToken)) throw forbidden('Missing or invalid CSRF token');
        const origin = request.headers.origin;
        if (origin && originHost(origin) !== request.headers.host) throw forbidden('Cross-origin request rejected');
      }
      authorize(session.user, request.method, request.routeOptions.url ?? request.url, request.params);
      sessions.set(request, session);
    },
    setSessionCookie: (request, reply, token, expiresAt) => {
      reply.setCookie(SESSION_COOKIE, token, {
        httpOnly: true,
        sameSite: 'strict',
        secure: isSecure(ctx, request),
        path: '/',
        expires: new Date(expiresAt),
      });
    },
    clearSessionCookie: (reply) => {
      reply.clearCookie(SESSION_COOKIE, { path: '/' });
    },
  };

  await app.register(
    async (api) => {
      registerSystemRoutes(api, ctx, guards);
      registerProjectRoutes(api, ctx, guards);
      registerAuditRoutes(api, ctx, guards);
    },
    { prefix: '/api' },
  );

  if (fs.existsSync(ctx.config.webDir)) {
    await app.register(fastifyStatic, {
      root: ctx.config.webDir,
      prefix: '/',
      index: ['index.html'],
      cacheControl: false,
      setHeaders: (res, filePath) => {
        res.header('cache-control', filePath.endsWith('index.html') ? 'no-cache' : 'public, max-age=31536000, immutable');
      },
    });
  } else {
    app.get('/', async (_request, reply) =>
      reply.type('text/plain').send('Keynest API is running. The web UI was not built (run `npm run build -w web`).'),
    );
  }
  return app;
}
