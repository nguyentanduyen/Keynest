import { createHash } from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from 'vitest';
import { createKeynest, type KeynestApp } from '../src/app.js';
import { loadConfig } from '../src/config.js';
import { generateMasterKey } from '../src/crypto/keyring.js';
import { assertEndpoint, discover } from '../src/proxy/oauthFlow.js';
import { guardedFetch } from '../src/proxy/netguard.js';

// OAuth authorization-code sign-in for connections, against a fake provider that is
// both the authorization server and the protected API.

const PASSWORD = 'a-very-long-password';

/** A small OAuth 2.1 provider: discovery, DCR, PKCE-checked code exchange, rotating refresh tokens. */
function fakeProvider() {
  const state = {
    base: '',
    registrations: [] as Array<{ redirect_uris: string[] }>,
    codes: new Map<string, { challenge: string; redirectUri: string; clientId: string; resource: string | null }>(),
    access: new Set<string>(),
    refresh: new Set<string>(),
    tokenCalls: [] as Array<Record<string, string>>,
    apiAuth: [] as string[],
    counter: 0,
    expiresIn: 3600,
    refreshError: null as string | null,
  };
  const json = (res: http.ServerResponse, status: number, body: unknown, headers: Record<string, string> = {}) => {
    res.writeHead(status, { 'content-type': 'application/json', ...headers });
    res.end(JSON.stringify(body));
  };
  const readBody = (req: http.IncomingMessage) =>
    new Promise<string>((resolve) => {
      let data = '';
      req.on('data', (c) => (data += c));
      req.on('end', () => resolve(data));
    });
  const issue = () => {
    state.counter += 1;
    const access = `at-${state.counter}-${'x'.repeat(16)}`;
    const refresh = `rt-${state.counter}-${'y'.repeat(16)}`;
    state.access.add(access);
    state.refresh.add(refresh);
    return { access_token: access, refresh_token: refresh, token_type: 'Bearer', expires_in: state.expiresIn, scope: 'read' };
  };

  const server = http.createServer(async (req, res) => {
    const url = new URL(req.url!, state.base);
    if (url.pathname === '/.well-known/oauth-protected-resource') {
      return json(res, 200, { resource: `${state.base}/api`, authorization_servers: [`${state.base}/as`], scopes_supported: ['read'] });
    }
    if (url.pathname === '/.well-known/oauth-authorization-server/as') {
      return json(res, 200, {
        issuer: `${state.base}/as`,
        authorization_endpoint: `${state.base}/as/authorize`,
        token_endpoint: `${state.base}/as/token`,
        registration_endpoint: `${state.base}/as/register`,
        code_challenge_methods_supported: ['S256'],
        authorization_response_iss_parameter_supported: true,
      });
    }
    if (url.pathname === '/as/register' && req.method === 'POST') {
      const body = JSON.parse(await readBody(req)) as { redirect_uris: string[] };
      state.registrations.push(body);
      return json(res, 201, { client_id: `dyn-${state.registrations.length}`, token_endpoint_auth_method: 'none' });
    }
    if (url.pathname === '/as/token' && req.method === 'POST') {
      const params = Object.fromEntries(new URLSearchParams(await readBody(req)));
      state.tokenCalls.push(params);
      if (params.grant_type === 'authorization_code') {
        const code = state.codes.get(params.code!);
        state.codes.delete(params.code!);
        const challenge = createHash('sha256').update(params.code_verifier ?? '').digest('base64url');
        if (!code || code.challenge !== challenge || code.redirectUri !== params.redirect_uri || code.clientId !== params.client_id || code.resource !== (params.resource ?? null)) {
          return json(res, 400, { error: 'invalid_grant', error_description: `echo ${params.code_verifier}` });
        }
        return json(res, 200, issue());
      }
      if (params.grant_type === 'refresh_token') {
        if (state.refreshError) return json(res, 400, { error: state.refreshError });
        if (!state.refresh.delete(params.refresh_token!)) return json(res, 400, { error: 'invalid_grant' });
        await new Promise((r) => setTimeout(r, 50)); // widen the window for concurrent refreshes
        return json(res, 200, issue());
      }
      return json(res, 400, { error: 'unsupported_grant_type' });
    }
    if (url.pathname.startsWith('/api')) {
      const auth = req.headers.authorization ?? '';
      state.apiAuth.push(auth);
      const token = auth.replace(/^Bearer /, '');
      if (!state.access.has(token)) {
        return json(res, 401, { error: 'unauthorized' }, { 'www-authenticate': `Bearer resource_metadata="${state.base}/.well-known/oauth-protected-resource", scope="read"` });
      }
      return json(res, 200, { ok: true, leaked: `you sent ${token}` });
    }
    json(res, 404, { error: 'not_found' });
  });

  /** What the provider's consent page does: remember the PKCE challenge and redirect back with a code. */
  const approve = (authorizeUrl: string, opts: { iss?: string } = {}) => {
    const u = new URL(authorizeUrl);
    const code = `code-${Math.random().toString(36).slice(2)}`;
    state.codes.set(code, {
      challenge: u.searchParams.get('code_challenge')!,
      redirectUri: u.searchParams.get('redirect_uri')!,
      clientId: u.searchParams.get('client_id')!,
      resource: u.searchParams.get('resource'),
    });
    const back = new URL(u.searchParams.get('redirect_uri')!);
    back.searchParams.set('code', code);
    back.searchParams.set('state', u.searchParams.get('state')!);
    back.searchParams.set('iss', opts.iss ?? `${state.base}/as`);
    return back.pathname + back.search;
  };
  return { server, state, approve };
}

let tmp: string;
let keynest: KeynestApp;
let proxyBase = '';
let owner = { cookie: '', csrf: '' };
let projectId = '';
let connId = '';
let agentToken = '';
const provider = fakeProvider();

async function admin(method: string, url: string, body?: unknown) {
  const res = await keynest.admin.inject({
    method: method as 'GET',
    url,
    headers: { cookie: owner.cookie, 'x-csrf-token': owner.csrf, ...(body !== undefined ? { 'content-type': 'application/json' } : {}) },
    payload: body === undefined ? undefined : JSON.stringify(body),
  });
  return { status: res.statusCode, json: res.json() as Record<string, any>, raw: res.body };
}

const agentCall = (p = '/items') => fetch(`${proxyBase}/p/oa/http/api${p}`, { headers: { authorization: `Bearer ${agentToken}` } });

async function signIn(opts: { iss?: string } = {}) {
  const start = await admin('POST', `/api/projects/${projectId}/connections/${connId}/oauth/start`, {});
  expect(start.status).toBe(200);
  const callback = await keynest.admin.inject({ method: 'GET', url: provider.approve(start.json.authorizeUrl, opts) });
  return { start, callback };
}

beforeAll(async () => {
  await new Promise<void>((r) => provider.server.listen(0, '127.0.0.1', r));
  provider.state.base = `http://127.0.0.1:${(provider.server.address() as AddressInfo).port}`;
  tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'keynest-oauth-'));
  keynest = await createKeynest(
    loadConfig({ KEYNEST_DATA_DIR: tmp, KEYNEST_MASTER_KEY: generateMasterKey(), KEYNEST_LOG_LEVEL: 'silent', KEYNEST_WEB_DIR: path.join(tmp, 'no-web') }),
  );
  await keynest.proxy.listen({ host: '127.0.0.1', port: 0 });
  proxyBase = `http://127.0.0.1:${(keynest.proxy.server.address() as AddressInfo).port}`;
  const setup = await keynest.admin.inject({
    method: 'POST',
    url: '/api/setup',
    headers: { 'content-type': 'application/json' },
    payload: JSON.stringify({ setupToken: keynest.ctx.setup.token, username: 'root', password: PASSWORD }),
  });
  owner = { cookie: String(setup.headers['set-cookie']).split(';')[0]!, csrf: setup.json().csrfToken };
  projectId = (await admin('POST', '/api/projects', { name: 'OAuth', slug: 'oa' })).json.project.id;
  const conn = await admin('POST', `/api/projects/${projectId}/connections`, {
    kind: 'http',
    name: 'Protected API',
    slug: 'api',
    url: `${provider.state.base}/api`,
    config: {
      auth: { type: 'oauth2_authorization_code' },
      policy: { rules: [{ methods: ['GET'], path: '/**' }] },
      settings: { allowPrivateNetwork: true, timeoutMs: 10000, maxResponseBytes: 1048576 },
    },
  });
  expect(conn.status).toBe(200);
  connId = conn.json.connection.id;
  agentToken = (await admin('POST', `/api/projects/${projectId}/tokens`, { name: 'agent', connections: ['*'] })).json.token;
});

afterEach(() => {
  vi.restoreAllMocks();
});

afterAll(async () => {
  await keynest?.close();
  provider.server.close();
  fs.rmSync(tmp, { recursive: true, force: true });
});

describe('OAuth sign-in for connections', () => {
  it('starts not connected and tells agents an admin must sign in', async () => {
    const conn = await admin('GET', `/api/projects/${projectId}/connections/${connId}`);
    expect(conn.json.connection.oauth.state).toBe('not_connected');
    const res = await agentCall();
    expect(res.status).toBe(502);
    expect(await res.text()).toContain('needs an administrator to sign in');
    expect(provider.state.apiAuth.filter((a) => a)).toEqual([]);
  });

  it('discovers the server, registers a client and builds a PKCE authorization URL', async () => {
    const start = await admin('POST', `/api/projects/${projectId}/connections/${connId}/oauth/start`, {});
    expect(start.status).toBe(200);
    const u = new URL(start.json.authorizeUrl);
    expect(u.origin + u.pathname).toBe(`${provider.state.base}/as/authorize`);
    expect(Object.fromEntries(u.searchParams)).toMatchObject({
      response_type: 'code',
      client_id: 'dyn-1',
      code_challenge_method: 'S256',
      resource: `${provider.state.base}/api`,
      scope: 'read',
      redirect_uri: start.json.redirectUri,
    });
    expect(u.searchParams.get('state')!.length).toBeGreaterThanOrEqual(43);
    expect(provider.state.registrations[0]!.redirect_uris).toEqual([start.json.redirectUri]);
    // A second sign-in reuses the registered client.
    await admin('POST', `/api/projects/${projectId}/connections/${connId}/oauth/start`, {});
    expect(provider.state.registrations).toHaveLength(1);
  });

  it('rejects a callback whose issuer does not match (mix-up defence), and single-use state', async () => {
    const { start, callback } = await signIn({ iss: 'https://evil.example' });
    expect(callback.statusCode).toBe(302);
    expect(callback.headers.location).toContain('oauth=error');
    expect(callback.headers.location).toContain('reason=issuer_mismatch');
    const state = new URL(start.json.authorizeUrl).searchParams.get('state');
    const replay = await keynest.admin.inject({ method: 'GET', url: `/api/oauth/callback?state=${state}&code=x` });
    expect(replay.statusCode).toBe(400);
    const unknown = await keynest.admin.inject({ method: 'GET', url: '/api/oauth/callback?state=nope&code=x' });
    expect(unknown.statusCode).toBe(400);
  });

  it('completes sign-in without exposing tokens to the admin API', async () => {
    const { callback } = await signIn();
    expect(callback.statusCode).toBe(302);
    expect(callback.headers.location).toBe(`/#/p/oa/connections?select=${connId}&oauth=connected`);
    const conn = await admin('GET', `/api/projects/${projectId}/connections/${connId}`);
    expect(conn.json.connection.oauth).toMatchObject({ state: 'connected', refreshable: true, scope: 'read', connectedBy: 'root' });
    const everything = (await admin('GET', `/api/projects/${projectId}/connections`)).raw + (await admin('GET', '/api/audit')).raw;
    expect(everything).not.toMatch(/at-\d|rt-\d/);
    const audit = await admin('GET', '/api/audit');
    expect(audit.json.entries.map((e: { action: string }) => e.action)).toContain('connection.oauth_connect');
  });

  it('agents use the access token, which is redacted from responses', async () => {
    const res = await agentCall();
    expect(res.status).toBe(200);
    const body = await res.text();
    expect(provider.state.apiAuth.at(-1)).toMatch(/^Bearer at-\d+-x+$/);
    expect(body).toContain('[REDACTED by Keynest]');
    expect(body).not.toMatch(/at-\d/);
  });

  it('refreshes an expiring token once for concurrent calls and keeps the rotated refresh token', async () => {
    const real = Date.now();
    vi.spyOn(Date, 'now').mockImplementation(() => real + 2 * 3600_000);
    const before = provider.state.tokenCalls.length;
    const results = await Promise.all([agentCall(), agentCall(), agentCall()]);
    expect(results.map((r) => r.status)).toEqual([200, 200, 200]);
    const refreshes = provider.state.tokenCalls.slice(before).filter((c) => c.grant_type === 'refresh_token');
    expect(refreshes).toHaveLength(1);
    expect(refreshes[0]!.resource).toBe(`${provider.state.base}/api`);
    vi.restoreAllMocks(); // admin sessions would expire in the future
    const conn = await admin('GET', `/api/projects/${projectId}/connections/${connId}`);
    expect(conn.json.connection.oauth.refreshedAt).not.toBeNull();

    // The rotated refresh token (the old one is now invalid at the provider) works next time.
    vi.spyOn(Date, 'now').mockImplementation(() => real + 4 * 3600_000);
    expect((await agentCall()).status).toBe(200);
  });

  it('marks the connection for re-authorization when the refresh token is rejected', async () => {
    provider.state.refreshError = 'invalid_grant';
    const real = Date.now();
    vi.spyOn(Date, 'now').mockImplementation(() => real + 8 * 3600_000);
    const res = await agentCall();
    expect(res.status).toBe(502);
    vi.restoreAllMocks();
    const conn = await admin('GET', `/api/projects/${projectId}/connections/${connId}`);
    expect(conn.json.connection.oauth).toMatchObject({ state: 'reauth_required' });
    expect(conn.json.connection.oauth.error).toContain('invalid_grant');
    provider.state.refreshError = null;
  });

  it('never sends tokens to a new server after the connection URL changes', async () => {
    await signIn();
    expect((await agentCall()).status).toBe(200);
    const conn = (await admin('GET', `/api/projects/${projectId}/connections/${connId}`)).json.connection;
    const moved = await admin('PUT', `/api/projects/${projectId}/connections/${connId}`, {
      kind: 'http',
      name: conn.name,
      slug: conn.slug,
      url: `${provider.state.base.replace('127.0.0.1', 'localhost')}/api`,
      config: conn.config,
    });
    expect(moved.status).toBe(200);
    const seen = provider.state.apiAuth.length;
    const res = await agentCall();
    expect(res.status).toBe(502);
    expect(await res.text()).toContain('URL changed');
    expect(provider.state.apiAuth.length).toBe(seen);
    // Discovery against the moved URL refuses metadata that names another server.
    const start = await admin('POST', `/api/projects/${projectId}/connections/${connId}/oauth/start`, {});
    expect(start.status).toBe(400);
    expect(start.json.error ?? start.raw).toMatch(/own origin|different server/);
    await admin('PUT', `/api/projects/${projectId}/connections/${connId}`, { kind: 'http', name: conn.name, slug: conn.slug, url: conn.url, config: conn.config });
  });

  it('disconnects and drops the grant when the connection stops using OAuth', async () => {
    const del = await admin('DELETE', `/api/projects/${projectId}/connections/${connId}/oauth`);
    expect(del.json.connection.oauth.state).toBe('not_connected');
    await signIn();
    const conn = (await admin('GET', `/api/projects/${projectId}/connections/${connId}`)).json.connection;
    await admin('PUT', `/api/projects/${projectId}/connections/${connId}`, { kind: 'http', name: conn.name, slug: conn.slug, url: conn.url, config: { ...conn.config, auth: { type: 'none' } } });
    expect(keynest.ctx.store.get('SELECT 1 FROM oauth_grants WHERE connection_id = ?', connId)).toBeUndefined();
  });
});

describe('rate limiter', () => {
  it('survives the clock moving backwards', async () => {
    const { RateLimiter } = await import('../src/util/rateLimit.js');
    const limiter = new RateLimiter(5, 60_000);
    const real = Date.now();
    vi.spyOn(Date, 'now').mockImplementation(() => real + 3600_000);
    expect(limiter.take('k')).toBe(true);
    vi.restoreAllMocks();
    for (let i = 0; i < 4; i++) expect(limiter.take('k')).toBe(true);
    expect(limiter.take('k')).toBe(false);
  });
});

describe('OAuth discovery guards', () => {
  it('requires HTTPS endpoints unless private networks are allowed', () => {
    expect(() => assertEndpoint('http://auth.example.com/token', 'token endpoint', false)).toThrow('HTTPS');
    expect(assertEndpoint('https://auth.example.com/token', 'token endpoint', false)).toBe('https://auth.example.com/token');
    expect(assertEndpoint('http://10.0.0.5/token', 'token endpoint', true)).toBe('http://10.0.0.5/token');
  });

  it('finds metadata through the WWW-Authenticate challenge', async () => {
    const d = await discover(`${provider.state.base}/api`, guardedFetch(true, 5000), true);
    expect(d).toMatchObject({ resource: `${provider.state.base}/api`, scope: 'read', metadata: { issuer: `${provider.state.base}/as`, issParameterSupported: true } });
  });
});
