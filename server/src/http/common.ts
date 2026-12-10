import { LogController, type FastifyError, type FastifyInstance, type FastifyReply, type FastifyRequest, type FastifyServerOptions } from 'fastify';
import type { ZodType } from 'zod';
import { z } from 'zod';
import type { AppContext } from '../context.js';
import { badRequest, HttpError } from '../util/errors.js';

export function serverOptions(ctx: AppContext, bodyLimit: number): FastifyServerOptions & { https?: { cert: Buffer; key: Buffer } } {
  return {
    logger: {
      level: ctx.config.logLevel,
      redact: {
        paths: ['req.headers.authorization', 'req.headers.cookie', 'req.headers["x-keynest-token"]', 'req.headers["x-csrf-token"]'],
        censor: '[redacted]',
      },
    },
    trustProxy: ctx.config.trustProxy,
    bodyLimit,
    logController: new LogController({ disableRequestLogging: true }),
    exposeHeadRoutes: false,
    return503OnClosing: true,
    ...(ctx.config.tls ? { https: { cert: ctx.config.tls.cert, key: ctx.config.tls.key } } : {}),
  };
}

export function installErrorHandling(app: FastifyInstance): void {
  app.setErrorHandler((error: FastifyError | HttpError, request, reply) => {
    if (error instanceof HttpError) {
      return reply.code(error.statusCode).send({ error: error.message, code: error.code, details: error.details });
    }
    const status = (error as FastifyError).statusCode;
    if (status && status >= 400 && status < 500) {
      return reply.code(status).send({ error: error.message, code: (error as FastifyError).code ?? 'bad_request' });
    }
    request.log.error({ err: error }, 'unhandled error');
    return reply.code(500).send({ error: 'Internal server error', code: 'internal' });
  });
  app.setNotFoundHandler((_request, reply) => reply.code(404).send({ error: 'Not found', code: 'not_found' }));
}

/** Logs one line per request without headers, query strings or bodies. */
export function installAccessLog(app: FastifyInstance): void {
  app.addHook('onResponse', (request, reply, done) => {
    request.log.info(
      { method: request.method, path: request.url.split('?')[0], status: reply.statusCode, ms: Math.round(reply.elapsedTime) },
      'request',
    );
    done();
  });
}

export function parseBody<T>(schema: ZodType<T>, body: unknown): T {
  const result = schema.safeParse(body ?? {});
  if (!result.success) throw badRequest('Invalid request', z.flattenError(result.error));
  return result.data;
}

export function clientIp(request: FastifyRequest): string {
  return request.ip;
}

export type Handler = (request: FastifyRequest, reply: FastifyReply) => Promise<unknown>;
