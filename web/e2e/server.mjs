// Starts a throwaway Keynest (built server + built web UI) for the E2E tests.
// Data lives in a temp directory, removed by e2e/teardown.ts (Playwright may kill
// this process without a signal on Windows, so cleanup cannot rely on exit handlers).
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const pathToUrl = (p) => pathToFileURL(p).href;
const dist = path.resolve(here, '../../server/dist');
const { createKeynest } = await import(pathToUrl(path.join(dist, 'app.js')));
const { loadConfig } = await import(pathToUrl(path.join(dist, 'config.js')));
const { generateMasterKey } = await import(pathToUrl(path.join(dist, 'crypto/keyring.js')));


const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'keynest-e2e-'));
const adminPort = Number(process.env.E2E_ADMIN_PORT ?? 18543);
const proxyPort = Number(process.env.E2E_PROXY_PORT ?? 18544);
const config = loadConfig({
  KEYNEST_DATA_DIR: tmp,
  KEYNEST_MASTER_KEY: generateMasterKey(),
  KEYNEST_LOG_LEVEL: 'warn',
  KEYNEST_PUBLIC_PROXY_URL: `http://127.0.0.1:${proxyPort}`,
  KEYNEST_WEB_DIR: path.resolve(here, '../../server/public'),
});
const app = await createKeynest(config);
await app.admin.listen({ host: '127.0.0.1', port: adminPort });
await app.proxy.listen({ host: '127.0.0.1', port: proxyPort });
// A fake OAuth provider that approves every sign-in (authorization server + protected API).
const crypto = await import('node:crypto');
const http = await import('node:http');
const oauthPort = Number(process.env.E2E_OAUTH_PORT ?? 18545);
const oauthBase = `http://127.0.0.1:${oauthPort}`;
const codes = new Map();
const accessTokens = new Set();
const sendJson = (res, status, body, headers = {}) => {
  res.writeHead(status, { 'content-type': 'application/json', ...headers });
  res.end(JSON.stringify(body));
};
const readBody = (req) => new Promise((resolve) => { let d = ''; req.on('data', (c) => (d += c)); req.on('end', () => resolve(d)); });
const provider = http.createServer(async (req, res) => {
  const url = new URL(req.url, oauthBase);
  if (url.pathname === '/.well-known/oauth-protected-resource') return sendJson(res, 200, { resource: `${oauthBase}/api`, authorization_servers: [oauthBase] });
  if (url.pathname === '/.well-known/oauth-authorization-server') {
    return sendJson(res, 200, {
      issuer: oauthBase,
      authorization_endpoint: `${oauthBase}/authorize`,
      token_endpoint: `${oauthBase}/token`,
      registration_endpoint: `${oauthBase}/register`,
      code_challenge_methods_supported: ['S256'],
    });
  }
  if (url.pathname === '/register') return sendJson(res, 201, { client_id: 'e2e-client', token_endpoint_auth_method: 'none' });
  if (url.pathname === '/authorize') {
    const code = crypto.randomBytes(16).toString('hex');
    codes.set(code, url.searchParams.get('code_challenge'));
    const back = new URL(url.searchParams.get('redirect_uri'));
    back.searchParams.set('code', code);
    back.searchParams.set('state', url.searchParams.get('state'));
    res.writeHead(302, { location: back.href });
    return res.end();
  }
  if (url.pathname === '/token') {
    const params = new URLSearchParams(await readBody(req));
    const challenge = codes.get(params.get('code'));
    codes.delete(params.get('code'));
    const expected = crypto.createHash('sha256').update(params.get('code_verifier') ?? '').digest('base64url');
    if (!challenge || challenge !== expected) return sendJson(res, 400, { error: 'invalid_grant' });
    const token = `e2e-at-${crypto.randomBytes(12).toString('hex')}`;
    accessTokens.add(token);
    return sendJson(res, 200, { access_token: token, refresh_token: `e2e-rt-${crypto.randomBytes(12).toString('hex')}`, token_type: 'Bearer', expires_in: 3600, scope: 'read' });
  }
  if (url.pathname.startsWith('/api')) {
    if (!accessTokens.has((req.headers.authorization ?? '').replace(/^Bearer /, ''))) {
      return sendJson(res, 401, { error: 'unauthorized' }, { 'www-authenticate': `Bearer resource_metadata="${oauthBase}/.well-known/oauth-protected-resource"` });
    }
    return sendJson(res, 200, { hello: 'from the protected API' });
  }
  sendJson(res, 404, { error: 'not_found' });
});
await new Promise((resolve) => provider.listen(oauthPort, '127.0.0.1', resolve));

fs.writeFileSync(path.join(here, '.state.json'), JSON.stringify({ setupToken: app.ctx.setup.token, dataDir: tmp, oauthBase }));
console.log(`Keynest E2E server on http://127.0.0.1:${adminPort}`);

const stop = async () => {
  await app.close();
  fs.rmSync(tmp, { recursive: true, force: true });
  fs.rmSync(path.join(here, '.state.json'), { force: true });
  process.exit(0);
};
process.on('SIGINT', stop);
process.on('SIGTERM', stop);
