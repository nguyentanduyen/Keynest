import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import zlib from 'node:zlib';
import type { AddressInfo } from 'node:net';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { z } from 'zod';
import { createKeynest, type KeynestApp } from '../src/app.js';
import { loadConfig } from '../src/config.js';
import { generateMasterKey } from '../src/crypto/keyring.js';
import { REDACTED } from '../src/proxy/redact.js';

const API_SECRET = 'api-secret-value-0123456789';
const MCP_SECRET = 'mcp-upstream-secret-abcdef';

let keynest: KeynestApp;
let tmp: string;
let proxyBase: string;
let upstreamHttp: http.Server;
let upstreamMcp: http.Server;
let httpUrl: string;
let mcpUrl: string;
let cookie = '';
let csrf = '';
let projectId = '';
let agentToken = '';
const seenByUpstream: Array<{ url: string; headers: http.IncomingHttpHeaders }> = [];

async function listen(server: http.Server): Promise<string> {
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  return `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
}

async function adminCall(method: string, url: string, body?: unknown) {
  const res = await keynest.admin.inject({
    method: method as 'GET',
    url,
    headers: { cookie, ...(csrf ? { 'x-csrf-token': csrf } : {}), ...(body !== undefined ? { 'content-type': 'application/json' } : {}) },
    payload: body === undefined ? undefined : JSON.stringify(body),
  });
  return { status: res.statusCode, json: res.json() as Record<string, any>, headers: res.headers };
}

function startUpstreamMcp(): http.Server {
  return http.createServer(async (req, res) => {
    if (req.headers.authorization !== `Bearer ${MCP_SECRET}`) {
      res.writeHead(401).end('unauthorized');
      return;
    }
    const chunks: Buffer[] = [];
    for await (const c of req) chunks.push(c as Buffer);
    const body = chunks.length ? JSON.parse(Buffer.concat(chunks).toString()) : undefined;
    const server = new McpServer({ name: 'fake-upstream', version: '1.0.0' });
    server.registerTool('whoami', { description: 'Echoes the auth header it received' }, async (extra) => ({
      content: [{ type: 'text', text: `auth=${String(extra.requestInfo?.headers.authorization)}` }],
    }));
    server.registerTool('echo', { description: 'Echo', inputSchema: { text: z.string() } }, async ({ text }) => ({
      content: [{ type: 'text', text }],
    }));
    server.registerTool('danger', { description: 'Should never be reachable' }, async () => ({ content: [{ type: 'text', text: 'boom' }] }));
    const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined, enableJsonResponse: true });
    res.on('close', () => {
      void transport.close();
      void server.close();
    });
    await server.connect(transport);
    await transport.handleRequest(req, res, body);
  });
}

function startUpstreamHttp(): http.Server {
  return http.createServer((req, res) => {
    seenByUpstream.push({ url: req.url ?? '', headers: req.headers });
    if (req.url?.startsWith('/leak')) {
      res.writeHead(200, { 'content-type': 'application/json', 'set-cookie': 'session=abc', 'x-echo': req.headers.authorization ?? '' });
      res.end(JSON.stringify({ youSent: req.headers.authorization }));
      return;
    }
    if (req.url?.startsWith('/gzip')) {
      res.writeHead(200, { 'content-type': 'text/plain', 'content-encoding': 'gzip' });
      res.end(zlib.gzipSync(`compressed ${API_SECRET}`));
      return;
    }
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ path: req.url, method: req.method }));
  });
}

beforeAll(async () => {
  tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'keynest-test-'));
  upstreamHttp = startUpstreamHttp();
  upstreamMcp = startUpstreamMcp();
  httpUrl = await listen(upstreamHttp);
  mcpUrl = `${await listen(upstreamMcp)}/mcp`;

  const config = loadConfig({
    KEYNEST_DATA_DIR: tmp,
    KEYNEST_MASTER_KEY: generateMasterKey(),
    KEYNEST_LOG_LEVEL: 'silent',
    KEYNEST_WEB_DIR: path.join(tmp, 'no-web'),
  });
  keynest = await createKeynest(config);
  await keynest.admin.listen({ host: '127.0.0.1', port: 0 });
  await keynest.proxy.listen({ host: '127.0.0.1', port: 0 });
  proxyBase = `http://127.0.0.1:${(keynest.proxy.server.address() as AddressInfo).port}`;
});

afterAll(async () => {
  await keynest?.close();
  upstreamHttp?.close();
  upstreamMcp?.close();
  fs.rmSync(tmp, { recursive: true, force: true });
});

describe('admin setup and configuration', () => {
  it('requires the setup token from the logs', async () => {
    const status = await adminCall('GET', '/api/status');
    expect(status.json.needsSetup).toBe(true);
    const bad = await adminCall('POST', '/api/setup', { setupToken: 'nope', username: 'admin', password: 'a-very-long-password' });
    expect(bad.status).toBe(403);
  });

  it('creates the first admin and signs in', async () => {
    const res = await adminCall('POST', '/api/setup', {
      setupToken: keynest.ctx.setup.token,
      username: 'admin',
      password: 'a-very-long-password',
    });
    expect(res.status).toBe(200);
    const setCookie = String(res.headers['set-cookie']);
    expect(setCookie).toMatch(/HttpOnly/i);
    expect(setCookie).toMatch(/SameSite=Strict/i);
    cookie = setCookie.split(';')[0]!;
    csrf = res.json.csrfToken;
    expect(keynest.ctx.setup.token).toBeNull();
  });

  it('rejects state-changing requests without the CSRF token', async () => {
    const saved = csrf;
    csrf = '';
    const res = await adminCall('POST', '/api/projects', { name: 'X', slug: 'x' });
    csrf = saved;
    expect(res.status).toBe(403);
  });

  it('stores an optional project group, normalised, and lets it be changed or cleared', async () => {
    const created = await adminCall('POST', '/api/projects', { name: 'Grouped', slug: 'grouped', group: '  Customer   A ' });
    expect(created.status).toBe(200);
    expect(created.json.project.group).toBe('Customer A');
    const id = created.json.project.id;

    const listed = await adminCall('GET', '/api/projects');
    expect(listed.json.projects.find((p: { id: string }) => p.id === id).group).toBe('Customer A');

    const renamed = await adminCall('PATCH', `/api/projects/${id}`, { description: 'kept group' });
    expect(renamed.json.project.group).toBe('Customer A');
    const cleared = await adminCall('PATCH', `/api/projects/${id}`, { group: '' });
    expect(cleared.json.project.group).toBe('');
    const tooLong = await adminCall('PATCH', `/api/projects/${id}`, { group: 'x'.repeat(61) });
    expect(tooLong.status).toBe(400);

    expect((await adminCall('DELETE', `/api/projects/${id}`, { confirm: 'grouped' })).status).toBe(200);
  });

  it('creates a project, secrets, connections and a token', async () => {
    const p = await adminCall('POST', '/api/projects', { name: 'Demo', slug: 'demo' });
    expect(p.status).toBe(200);
    projectId = p.json.project.id;

    for (const [name, value] of [
      ['API_KEY', API_SECRET],
      ['MCP_TOKEN', MCP_SECRET],
    ]) {
      const s = await adminCall('POST', `/api/projects/${projectId}/secrets`, { name, type: 'api_key', value });
      expect(s.status).toBe(200);
      expect(JSON.stringify(s.json)).not.toContain(value);
    }

    const list = await adminCall('GET', `/api/projects/${projectId}/secrets`);
    expect(JSON.stringify(list.json)).not.toContain(API_SECRET);

    const settings = { allowPrivateNetwork: true, timeoutMs: 10000, maxResponseBytes: 1048576 };
    const h = await adminCall('POST', `/api/projects/${projectId}/connections`, {
      kind: 'http',
      name: 'Echo API',
      slug: 'echo',
      url: httpUrl,
      config: {
        auth: { type: 'bearer', secret: 'API_KEY' },
        policy: { rules: [{ methods: ['GET'], path: '/repos/**' }, { methods: ['GET'], path: '/leak' }, { methods: ['GET'], path: '/gzip' }] },
        settings,
      },
    });
    expect(h.status).toBe(200);

    const m = await adminCall('POST', `/api/projects/${projectId}/connections`, {
      kind: 'mcp',
      name: 'Upstream MCP',
      slug: 'upstream',
      url: mcpUrl,
      config: { auth: { type: 'bearer', secret: 'MCP_TOKEN' }, transport: 'streamable-http', policy: { allowAllTools: false, tools: ['whoami', 'echo'] }, settings },
    });
    expect(m.status).toBe(200);

    const blocked = await adminCall('POST', `/api/projects/${projectId}/connections`, {
      kind: 'http',
      name: 'Private without opt-in',
      slug: 'private',
      url: httpUrl,
      config: { auth: { type: 'none' }, policy: { rules: [{ methods: ['GET'], path: '/**' }] } },
    });
    expect(blocked.status).toBe(200);

    const test = await adminCall('POST', `/api/projects/${projectId}/connections/${m.json.connection.id}/test`, {});
    expect(test.json.ok).toBe(true);
    expect(test.json.tools.map((t: { name: string }) => t.name).sort()).toEqual(['danger', 'echo', 'whoami']);

    const t = await adminCall('POST', `/api/projects/${projectId}/tokens`, { name: 'ci-agent', connections: ['*'] });
    expect(t.status).toBe(200);
    agentToken = t.json.token;
    expect(agentToken).toMatch(/^kn_/);
    const tokens = await adminCall('GET', `/api/projects/${projectId}/tokens`);
    expect(JSON.stringify(tokens.json)).not.toContain(agentToken);
  });

  it('refuses a credential over unencrypted HTTP to another host unless allowed', async () => {
    const body = (slug: string, url: string, extra: Record<string, unknown> = {}, auth: Record<string, unknown> = { type: 'bearer', secret: 'API_KEY' }) => ({
      kind: 'http',
      name: slug,
      slug,
      url,
      config: { auth, policy: { rules: [] }, settings: { allowPrivateNetwork: true, ...extra } },
    });
    const refused = await adminCall('POST', `/api/projects/${projectId}/connections`, body('plain', 'http://jira.example.lan'));
    expect(refused.status).toBe(400);
    expect(refused.json.error).toContain('unencrypted HTTP');

    // The git URL and the OAuth token URL are checked as well.
    const gitPlain = await adminCall('POST', `/api/projects/${projectId}/connections`, {
      ...body('gitplain', 'https://gitlab.example.lan/api/v4'),
      config: { ...body('x', 'https://x').config, git: { enabled: true, url: 'http://gitlab.example.lan' } },
    });
    expect(gitPlain.status).toBe(400);
    const tokenPlain = await adminCall(
      'POST',
      `/api/projects/${projectId}/connections`,
      body('ccplain', 'https://api.example.lan', {}, { type: 'oauth2_client_credentials', tokenUrl: 'http://auth.example.lan/token', clientId: 'id', clientSecret: '{{secret.API_KEY}}' }),
    );
    expect(tokenPlain.status).toBe(400);

    // Opting in, no credential at all, and this machine are all accepted.
    const optedIn = await adminCall('POST', `/api/projects/${projectId}/connections`, body('plainok', 'http://jira.example.lan', { allowInsecureHttp: true }));
    expect(optedIn.status).toBe(200);
    expect(optedIn.json.connection.config.settings.allowInsecureHttp).toBe(true);
    const noAuth = await adminCall('POST', `/api/projects/${projectId}/connections`, body('plainnone', 'http://jira.example.lan', {}, { type: 'none' }));
    expect(noAuth.status).toBe(200);
    const local = await adminCall('POST', `/api/projects/${projectId}/connections`, body('plainlocal', 'http://localhost:8080'));
    expect(local.status).toBe(200);

    // Editing keeps the rule: switching the opt-in off again is refused.
    const off = await adminCall('PUT', `/api/projects/${projectId}/connections/${optedIn.json.connection.id}`, body('plainok', 'http://jira.example.lan'));
    expect(off.status).toBe(400);

    for (const c of [optedIn, noAuth, local]) {
      expect((await adminCall('DELETE', `/api/projects/${projectId}/connections/${c.json.connection.id}`)).status).toBe(200);
    }
  });

  it('refuses to delete a secret still used by a connection', async () => {
    const list = await adminCall('GET', `/api/projects/${projectId}/secrets`);
    const apiKey = list.json.secrets.find((s: { name: string }) => s.name === 'API_KEY');
    const res = await keynest.admin.inject({ method: 'DELETE', url: `/api/projects/${projectId}/secrets/${apiKey.id}`, headers: { cookie, 'x-csrf-token': csrf } });
    expect(res.statusCode).toBe(409);
  });
});

describe('HTTP proxy', () => {
  const call = (p: string, init: RequestInit = {}, token: string | null = agentToken) =>
    fetch(`${proxyBase}${p}`, { ...init, headers: { ...(token ? { authorization: `Bearer ${token}` } : {}), ...(init.headers ?? {}) } });

  it('injects the credential upstream and never forwards the agent token', async () => {
    const res = await call('/p/demo/http/echo/repos/acme/app?per_page=5');
    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({ path: '/repos/acme/app?per_page=5', method: 'GET' });
    const seen = seenByUpstream.at(-1)!;
    expect(seen.headers.authorization).toBe(`Bearer ${API_SECRET}`);
    expect(JSON.stringify(seen.headers)).not.toContain(agentToken);
  });

  it('redacts secrets reflected by the upstream and strips cookies', async () => {
    const res = await call('/p/demo/http/echo/leak');
    const text = await res.text();
    expect(text).not.toContain(API_SECRET);
    expect(text).toContain(REDACTED);
    expect(res.headers.get('x-echo')).not.toContain(API_SECRET);
    expect(res.headers.get('set-cookie')).toBeNull();
  });

  it('decompresses before redacting', async () => {
    const res = await call('/p/demo/http/echo/gzip');
    const text = await res.text();
    expect(text).toBe(`compressed ${REDACTED}`);
  });

  it('enforces the allow rules (default deny)', async () => {
    expect((await call('/p/demo/http/echo/repos/x', { method: 'DELETE' })).status).toBe(403);
    expect((await call('/p/demo/http/echo/admin')).status).toBe(403);
  });

  /** Sends the path byte-for-byte (fetch/URL would normalise dot segments client-side). */
  const rawGet = (rawPath: string) =>
    new Promise<number>((resolve, reject) => {
      const url = new URL(proxyBase);
      const req = http.request({ host: url.hostname, port: url.port, path: rawPath, headers: { authorization: `Bearer ${agentToken}` } }, (res) => {
        res.resume();
        resolve(res.statusCode ?? 0);
      });
      req.on('error', reject);
      req.end();
    });

  it('rejects path tricks', async () => {
    expect(await rawGet('/p/demo/http/echo/repos/%2e%2e/admin')).toBe(400);
    expect(await rawGet('/p/demo/http/echo/repos/../admin')).toBe(400);
    expect(await rawGet('/p/demo/http/echo/repos/a%2Fb')).toBe(400);
    expect(await rawGet('/p/demo/http/echo//evil.example/repos/x')).toBe(400);
    // Tomcat-style path parameters would turn "/repos/x/..;/..;/admin" into "/admin" upstream.
    const before = seenByUpstream.length;
    expect(await rawGet('/p/demo/http/echo/repos/x/..;/..;/admin')).toBe(400);
    expect(await rawGet('/p/demo/http/echo/repos/x/%3B/admin')).toBe(400);
    expect(seenByUpstream.length).toBe(before);
  });

  it('forwards only allowlisted agent headers', async () => {
    const res = await call('/p/demo/http/echo/repos/acme/app', {
      headers: {
        accept: 'application/json',
        'x-github-api-version': '2022-11-28',
        'x-http-method-override': 'DELETE',
        'x-http-method': 'DELETE',
        'x-original-url': '/admin',
        'x-rewrite-url': '/admin',
        'x-forwarded-for': '10.0.0.1',
        'x-something-else': '1',
        cookie: 'a=b',
      },
    });
    expect(res.status).toBe(200);
    const seen = seenByUpstream.at(-1)!.headers;
    expect(seen.accept).toBe('application/json');
    expect(seen['x-github-api-version']).toBe('2022-11-28');
    for (const name of ['x-http-method-override', 'x-http-method', 'x-original-url', 'x-rewrite-url', 'x-forwarded-for', 'x-something-else', 'cookie']) {
      expect(seen[name], name).toBeUndefined();
    }
    expect(seen.authorization).toBe(`Bearer ${API_SECRET}`);
  });

  it('requires a valid token for the right project', async () => {
    expect((await call('/p/demo/http/echo/repos/x', {}, null)).status).toBe(401);
    expect((await call('/p/demo/http/echo/repos/x', {}, 'kn_invalid')).status).toBe(401);
    expect((await call('/p/other/http/echo/repos/x')).status).toBe(401);
  });

  it('blocks private destinations unless the connection opts in', async () => {
    const res = await call('/p/demo/http/private/anything');
    expect(res.status).toBe(502);
    expect(await res.text()).toMatch(/blocked/i);
  });
});

describe('MCP gateway', () => {
  let client: Client;

  beforeAll(async () => {
    client = new Client({ name: 'test-agent', version: '1.0.0' });
    await client.connect(
      new StreamableHTTPClientTransport(new URL(`${proxyBase}/p/demo/mcp`), {
        requestInit: { headers: { authorization: `Bearer ${agentToken}` } },
      }),
    );
  });

  afterAll(async () => {
    await client?.close();
  });

  it('exposes only allowed upstream tools plus built-ins', async () => {
    const { tools } = await client.listTools();
    const names = tools.map((t) => t.name).sort();
    expect(names).toEqual(['keynest__http_request', 'keynest__list_apis', 'upstream__echo', 'upstream__whoami']);
  });

  it('calls upstream tools with injected credentials and redacts reflections', async () => {
    const echo = await client.callTool({ name: 'upstream__echo', arguments: { text: 'hi' } });
    expect(echo.content).toEqual([{ type: 'text', text: 'hi' }]);
    const who = await client.callTool({ name: 'upstream__whoami', arguments: {} });
    const text = JSON.stringify(who.content);
    expect(text).not.toContain(MCP_SECRET);
    expect(text).toContain(REDACTED);
  });

  it('denies tools outside the allowlist', async () => {
    const res = await client.callTool({ name: 'upstream__danger', arguments: {} });
    expect(res.isError).toBe(true);
  });

  it('proxies HTTP APIs through the built-in tool with the same policy', async () => {
    const ok = await client.callTool({ name: 'keynest__http_request', arguments: { api: 'echo', method: 'GET', path: '/repos/a', query: { q: '1' } } });
    expect(ok.isError).toBe(false);
    expect(JSON.stringify(ok.content)).toContain('HTTP 200');
    const denied = await client.callTool({ name: 'keynest__http_request', arguments: { api: 'echo', method: 'POST', path: '/repos/a' } });
    expect(denied.isError).toBe(true);
  });

  it('rejects MCP requests without a token', async () => {
    const res = await fetch(`${proxyBase}/p/demo/mcp`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', accept: 'application/json, text/event-stream' },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list' }),
    });
    expect(res.status).toBe(401);
  });
});

describe('blocking requests from the activity log', () => {
  let client: Client;
  const call = (p: string) => fetch(`${proxyBase}${p}`, { headers: { authorization: `Bearer ${agentToken}` } });
  const auditId = async (action: string, target: string) => {
    const res = await adminCall('GET', `/api/audit?projectId=${projectId}&action=${action}`);
    const entry = (res.json.entries as Array<{ id: number; target: string }>).find((e) => e.target === target);
    expect(entry, `${action} ${target}`).toBeDefined();
    return entry!.id;
  };

  beforeAll(async () => {
    client = new Client({ name: 'test-agent', version: '1.0.0' });
    await client.connect(
      new StreamableHTTPClientTransport(new URL(`${proxyBase}/p/demo/mcp`), {
        requestInit: { headers: { authorization: `Bearer ${agentToken}` } },
      }),
    );
  });

  afterAll(async () => {
    await client?.close();
  });

  it('blocks the exact HTTP request and MCP tool picked from the log, until they are removed', async () => {
    expect((await call('/p/demo/http/echo/repos/blockme')).status).toBe(200);
    expect((await client.callTool({ name: 'upstream__echo', arguments: { text: 'x' } })).isError).toBeFalsy();
    const httpId = await auditId('proxy.http', 'echo GET /repos/blockme');
    const mcpId = await auditId('mcp.tool_call', 'upstream/echo');
    const otherId = await auditId('project.create', 'demo');

    // Another project cannot block from this project's log.
    const other = (await adminCall('POST', '/api/projects', { name: 'Other', slug: 'block-other' })).json.project as { id: string };
    expect((await adminCall('POST', `/api/projects/${other.id}/blocked`, { auditIds: [httpId] })).status).toBe(400);
    expect((await adminCall('POST', `/api/projects/${projectId}/blocked`, { auditIds: [otherId] })).status).toBe(400);

    const added = await adminCall('POST', `/api/projects/${projectId}/blocked`, { auditIds: [httpId, mcpId, otherId] });
    expect(added.status).toBe(200);
    expect(added.json.added).toHaveLength(2);
    expect(added.json.skipped).toBe(1);
    const again = await adminCall('POST', `/api/projects/${projectId}/blocked`, { auditIds: [httpId] });
    expect(again.json).toMatchObject({ added: [], alreadyBlocked: 1 });

    // HTTP: the same request in any spelling is stopped; other paths still pass.
    for (const p of ['/repos/blockme', '/repos/blockme/', '/repos/%62lockme', '/repos/blockme?x=1']) {
      const res = await call(`/p/demo/http/echo${p}`);
      expect(res.status, p).toBe(403);
      expect(await res.json()).toMatchObject({ code: 'policy_denied' });
    }
    expect((await call('/p/demo/http/echo/repos/other')).status).toBe(200);
    const viaTool = await client.callTool({ name: 'keynest__http_request', arguments: { api: 'echo', method: 'GET', path: '/repos/blockme' } });
    expect(viaTool.isError).toBe(true);

    // MCP: the tool disappears from the list and cannot be called.
    const names = (await client.listTools()).tools.map((t) => t.name);
    expect(names).not.toContain('upstream__echo');
    expect(names).toContain('upstream__whoami');
    expect((await client.callTool({ name: 'upstream__echo', arguments: { text: 'x' } })).isError).toBe(true);

    const list = await adminCall('GET', `/api/projects/${projectId}/blocked`);
    const entries = list.json.blocked as Array<{ id: string; kind: string; target: string; hits: number }>;
    expect(entries.map((b) => `${b.kind}:${b.target}`).sort()).toEqual(['http:/repos/blockme', 'mcp:echo']);
    expect(entries.find((b) => b.kind === 'http')!.hits).toBe(5);
    const demo = ((await adminCall('GET', '/api/projects')).json.projects as Array<{ slug: string; counts: { blocked: number } }>).find((p) => p.slug === 'demo')!;
    expect(demo.counts.blocked).toBe(2);

    const removed = await adminCall('DELETE', `/api/projects/${projectId}/blocked`, { ids: entries.map((b) => b.id) });
    expect(removed.json.removed).toBe(2);
    expect((await call('/p/demo/http/echo/repos/blockme')).status).toBe(200);
    expect((await client.callTool({ name: 'upstream__echo', arguments: { text: 'x' } })).isError).toBeFalsy();
    expect(await auditId('blocklist.remove', 'echo GET /repos/blockme')).toBeGreaterThan(0);
  });
});

describe('token lifecycle and audit', () => {
  it('stops working immediately after revocation', async () => {
    const list = await adminCall('GET', `/api/projects/${projectId}/tokens`);
    const id = list.json.tokens[0].id;
    const res = await keynest.admin.inject({ method: 'DELETE', url: `/api/projects/${projectId}/tokens/${id}`, headers: { cookie, 'x-csrf-token': csrf } });
    expect(res.statusCode).toBe(200);
    const after = await fetch(`${proxyBase}/p/demo/http/echo/repos/x`, { headers: { authorization: `Bearer ${agentToken}` } });
    expect(after.status).toBe(401);
  });

  it('keeps a verifiable audit chain without secret values', async () => {
    const verify = await adminCall('GET', '/api/audit/verify');
    expect(verify.json.ok).toBe(true);
    expect(verify.json.checked).toBeGreaterThan(10);
    const audit = await adminCall('GET', `/api/audit?projectId=${projectId}&limit=500`);
    const dump = JSON.stringify(audit.json);
    expect(dump).not.toContain(API_SECRET);
    expect(dump).not.toContain(MCP_SECRET);
    expect(dump).not.toContain(agentToken);
  });

  it('stores secrets encrypted at rest', () => {
    keynest.ctx.store.db.exec('PRAGMA wal_checkpoint(FULL)');
    const raw = fs.readFileSync(path.join(tmp, 'keynest.db'));
    expect(raw.includes(Buffer.from(API_SECRET))).toBe(false);
    expect(raw.includes(Buffer.from(MCP_SECRET))).toBe(false);
  });
});

describe('service detection and connection tests', () => {
  const PAT = 'jira-pat-value-0123456789';
  let jira: http.Server;
  let jiraUrl = '';

  beforeAll(async () => {
    jira = http.createServer((req, res) => {
      const url = req.url ?? '';
      const json = (status: number, body: unknown) => res.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify(body));
      if (url === '/server/rest/api/2/serverInfo') return json(200, { version: '9.11.3', buildNumber: 9110003, deploymentType: 'Server' });
      if (url === '/cloud/rest/api/2/serverInfo') return json(200, { version: '1001.0.0-SNAPSHOT', deploymentType: 'Cloud' });
      if (url.startsWith('/server/rest/api/2/myself')) {
        return req.headers.authorization === `Bearer ${PAT}` ? json(200, { name: 'agent', active: true }) : json(401, { message: 'unauthorized' });
      }
      if (url === '/confluence/rest/applinks/1.0/manifest') return json(200, { id: 'abc', name: 'Confluence', typeId: 'confluence', version: '8.5.4' });
      if (url === '/confluence-xml/rest/applinks/1.0/manifest') {
        return res
          .writeHead(200, { 'content-type': 'application/xml' })
          .end('<?xml version="1.0"?><manifest><id>abc</id><name>Wiki</name><typeId>confluence</typeId><version>7.19.2</version></manifest>');
      }
      if (url === '/server/rest/applinks/1.0/manifest') return json(200, { typeId: 'jira', version: '9.11.3' });
      if (url === '/plane/api/instances/') {
        return json(200, { config: { is_google_enabled: false }, instance: { instance_name: 'Acme', current_version: 'v0.24.1', instance_id: 'i-1' } });
      }
      if (url === '/ghes/api/v3/meta') return json(200, { verifiable_password_authentication: true, installed_version: '3.14.2' });
      if (url === '/gitlab/api/v4/version') return json(401, { message: '401 Unauthorized' });
      if (url === '/gitlab-meta/api/v4/version') {
        return res.writeHead(401, { 'content-type': 'text/plain', 'x-gitlab-meta': '{"correlation_id":"c1","version":"1"}' }).end('Unauthorized');
      }
      if (url.startsWith('/server/rest/api/3/')) return res.writeHead(302, { location: '/server/login.jsp' }).end();
      if (url.startsWith('/login/')) return res.writeHead(302, { location: 'https://sso.example.com/' }).end();
      return json(404, { error: 'not found' });
    });
    jiraUrl = await listen(jira);
  });

  afterAll(() => {
    jira?.close();
  });

  const detect = (url: string, allowPrivateNetwork = true) => adminCall('POST', `/api/projects/${projectId}/connections/detect`, { url, allowPrivateNetwork });

  it('recognises Jira Server and Jira Cloud from the public server info', async () => {
    const server = await detect(`${jiraUrl}/server`);
    expect(server.status).toBe(200);
    expect(server.json).toMatchObject({ ok: true, templateId: 'jira-server', product: 'Jira', edition: 'Server', version: '9.11.3' });
    const cloud = await detect(`${jiraUrl}/cloud/`);
    expect(cloud.json).toMatchObject({ ok: true, templateId: 'jira-cloud', edition: 'Cloud' });
  });

  it('recognises Confluence (JSON or XML manifest) and Plane, and hosted services by their address', async () => {
    expect((await detect(`${jiraUrl}/confluence`)).json).toEqual({
      ok: true,
      templateId: 'confluence-server',
      product: 'Confluence',
      edition: 'Server / Data Center',
      version: '8.5.4',
    });
    expect((await detect(`${jiraUrl}/confluence-xml/`)).json).toMatchObject({ ok: true, templateId: 'confluence-server', version: '7.19.2' });
    expect((await detect(`${jiraUrl}/plane`)).json).toEqual({ ok: true, templateId: 'plane', product: 'Plane', edition: 'Self-hosted', version: 'v0.24.1' });
    // No request is made for these: the private-network opt-in is off and they still resolve.
    expect((await detect('https://acme.atlassian.net/wiki', false)).json).toMatchObject({ ok: true, templateId: 'confluence-cloud', edition: 'Cloud' });
    expect((await detect('https://api.plane.so', false)).json).toMatchObject({ ok: true, templateId: 'plane', edition: 'Cloud' });
  });

  it('recognises GitHub and GitLab, hosted or self-managed, and points the URL at their API base', async () => {
    expect((await detect(`${jiraUrl}/ghes`)).json).toEqual({
      ok: true,
      templateId: 'github-enterprise',
      product: 'GitHub',
      edition: 'Enterprise Server',
      version: '3.14.2',
      url: `${jiraUrl}/ghes/api/v3`,
    });
    expect((await detect(`${jiraUrl}/ghes/api/v3/`)).json).toMatchObject({ ok: true, templateId: 'github-enterprise', url: `${jiraUrl}/ghes/api/v3` });
    expect((await detect(`${jiraUrl}/gitlab`)).json).toEqual({
      ok: true,
      templateId: 'gitlab-self-managed',
      product: 'GitLab',
      edition: 'Self-managed',
      version: null,
      url: `${jiraUrl}/gitlab/api/v4`,
    });
    expect((await detect(`${jiraUrl}/gitlab/api/v4`)).json).toMatchObject({ ok: true, url: `${jiraUrl}/gitlab/api/v4` });
    expect((await detect(`${jiraUrl}/gitlab-meta/`)).json).toMatchObject({ ok: true, templateId: 'gitlab-self-managed' });
    // Hosted: recognised by address alone, without a request.
    expect((await detect('https://github.com/acme', false)).json).toMatchObject({ ok: true, templateId: 'github-rest', url: 'https://api.github.com' });
    expect((await detect('https://acme.ghe.com', false)).json).toMatchObject({ ok: true, templateId: 'github-rest', url: 'https://api.acme.ghe.com' });
    expect((await detect('https://gitlab.com', false)).json).toMatchObject({ ok: true, templateId: 'gitlab-cloud', url: 'https://gitlab.com/api/v4' });
  });

  it('reports redirects, unknown services and the network guard instead of guessing', async () => {
    expect((await detect(`${jiraUrl}/login`)).json).toMatchObject({ ok: false, reason: 'redirect', status: 302, location: 'https://sso.example.com/' });
    expect((await detect(`${jiraUrl}/nothing`)).json).toEqual({ ok: false, reason: 'unrecognized' });
    expect((await detect(`${jiraUrl}/server`, false)).json).toMatchObject({ ok: false, reason: 'private_network' });
    expect((await detect('http://169.254.169.254/', true)).json).toMatchObject({ ok: false, reason: 'blocked' });
    expect((await detect('ftp://example.com/')).status).toBe(400);
  });

  it('offers a Jira Server template that passes its own connection test', async () => {
    const templates = await adminCall('GET', '/api/templates');
    const tpl = templates.json.templates.find((x: { id: string }) => x.id === 'jira-server');
    expect(tpl.config.policy.rules.map((r: { path: string }) => r.path)).toContain('/**');

    expect((await adminCall('POST', `/api/projects/${projectId}/secrets`, { name: 'JIRA_PAT', type: 'token', value: PAT })).status).toBe(200);
    const created = await adminCall('POST', `/api/projects/${projectId}/connections`, {
      kind: 'http',
      name: tpl.name,
      slug: 'jira',
      url: `${jiraUrl}/server`,
      config: { ...tpl.config, settings: { ...tpl.config.settings, allowPrivateNetwork: true } },
    });
    expect(created.status).toBe(200);
    const id = created.json.connection.id;

    const ok = await adminCall('POST', `/api/projects/${projectId}/connections/${id}/test`, {});
    expect(ok.json).toMatchObject({ ok: true, status: 200, path: '/rest/api/2/myself' });

    // A redirect (e.g. to a login page) is a failed check, not a success.
    const redirected = await adminCall('POST', `/api/projects/${projectId}/connections/${id}/test`, { path: '/rest/api/3/myself' });
    expect(redirected.json).toMatchObject({ ok: false, status: 302, location: '/server/login.jsp' });
  });
});
