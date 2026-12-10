import type { FastifyInstance } from 'fastify';
import type { Config } from './config.js';
import { createContext, type AppContext } from './context.js';
import { buildAdminApp } from './http/adminApp.js';
import { buildProxyApp } from './http/proxyApp.js';
import { closeDispatchers } from './proxy/netguard.js';

export interface KeynestApp {
  ctx: AppContext;
  admin: FastifyInstance;
  proxy: FastifyInstance;
  close: () => Promise<void>;
}

export async function createKeynest(config: Config): Promise<KeynestApp> {
  const ctx = createContext(config);
  if (ctx.keyring.mode === 'file') ctx.keyring.autoUnseal();

  const admin = await buildAdminApp(ctx);
  const proxy = await buildProxyApp(ctx);
  const sweeper = setInterval(() => ctx.users.purgeExpiredSessions(), 10 * 60_000);
  sweeper.unref();
  // Audit retention: once at start, then hourly. Cheap when nothing is due.
  const prune = () => void ctx.audit.prune().catch((err: unknown) => admin.log.error({ err }, 'audit retention failed'));
  const pruner = setInterval(prune, 60 * 60_000);
  pruner.unref();
  prune();

  return {
    ctx,
    admin,
    proxy,
    close: async () => {
      clearInterval(sweeper);
      clearInterval(pruner);
      await Promise.allSettled([admin.close(), proxy.close()]);
      await ctx.mcpPool.closeAll();
      await closeDispatchers();
      await ctx.audit.close();
      ctx.keyring.seal();
      ctx.store.close();
    },
  };
}
