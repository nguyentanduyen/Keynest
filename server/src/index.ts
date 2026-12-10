import process from 'node:process';
import { createKeynest } from './app.js';
import { loadConfig } from './config.js';
import { runCli } from './cli.js';

async function main(): Promise<void> {
  const [command] = process.argv.slice(2);
  if (command && command !== 'serve') {
    process.exitCode = await runCli(process.argv.slice(2));
    return;
  }

  const config = loadConfig();
  const app = await createKeynest(config);
  const { ctx } = app;
  const log = app.admin.log;

  if (config.masterKey?.source === 'env') {
    log.warn('Master key read from KEYNEST_MASTER_KEY. Prefer a Docker secret / KEYNEST_MASTER_KEY_FILE so the key is not visible in the process environment.');
  }
  if (!config.tls) {
    log.warn('TLS is not configured. Put Keynest behind a TLS-terminating reverse proxy or set KEYNEST_TLS_CERT_FILE / KEYNEST_TLS_KEY_FILE.');
  }

  await app.admin.listen({ host: config.adminHost, port: config.adminPort });
  await app.proxy.listen({ host: config.proxyHost, port: config.proxyPort });

  const state = ctx.keyring.sealed ? (ctx.keyring.initialized ? 'SEALED (unseal from the web UI)' : 'awaiting setup') : 'unsealed';
  log.info(`Keynest ${ctx.version} ready. Admin UI on :${config.adminPort}, agent proxy on :${config.proxyPort}. Vault: ${ctx.keyring.mode} mode, ${state}.`);

  if (ctx.setup.token) {
    // Printed once so only someone with access to the container logs can claim the instance.
    const banner = [
      '',
      '============================================================',
      ' Keynest first-run setup',
      ` Open the admin UI and enter this setup token:`,
      `   ${ctx.setup.token}`,
      ' (A new token is generated on every restart until setup is done.)',
      '============================================================',
      '',
    ].join('\n');
    process.stdout.write(banner);
  }

  let closing = false;
  const shutdown = async (signal: string) => {
    if (closing) return;
    closing = true;
    log.info(`${signal} received, shutting down`);
    await app.close();
    process.exit(0);
  };
  process.on('SIGINT', () => void shutdown('SIGINT'));
  process.on('SIGTERM', () => void shutdown('SIGTERM'));
}

main().catch((err: unknown) => {
  process.stderr.write(`Keynest failed to start: ${err instanceof Error ? err.message : String(err)}\n`);
  process.exit(1);
});
