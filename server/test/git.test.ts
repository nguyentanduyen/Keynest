import { execFile, spawn, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { promisify } from 'node:util';
import type { AddressInfo } from 'node:net';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createKeynest, type KeynestApp } from '../src/app.js';
import { loadConfig } from '../src/config.js';
import { generateMasterKey } from '../src/crypto/keyring.js';
import { extractAgentToken } from '../src/proxy/agentAuth.js';
import { gitBaseUrl, parseGitRequest, parseReceivePackCommands, repoAllowed } from '../src/proxy/git.js';
import { gitConfigSchema, type HttpConnection } from '../src/services/connections.js';

const run = promisify(execFile);
const GIT_SECRET = 'glpat-git-secret-0123456789';
const hasGit = spawnSync('git', ['--version']).status === 0;

describe('git request parsing', () => {
  it('accepts only the smart HTTP endpoints', () => {
    const refs = parseGitRequest('GET', '/team/app.git/info/refs?service=git-upload-pack');
    expect(refs).toEqual({ ok: true, value: { repo: 'team/app', endpoint: 'info/refs', service: 'git-upload-pack', operation: 'fetch' } });
    const push = parseGitRequest('POST', '/a/b/c.git/git-receive-pack');
    expect(push.ok && push.value).toMatchObject({ repo: 'a/b/c', operation: 'push' });
    expect(parseGitRequest('POST', '/team/app/git-upload-pack').ok).toBe(true);
    expect(parseGitRequest('GET', '/team/a.github/info/refs?service=git-upload-pack')).toMatchObject({ value: { repo: 'team/a.github' } });

    expect(parseGitRequest('GET', '/team/app.git/info/refs')).toMatchObject({ ok: false, status: 403 }); // dumb protocol
    expect(parseGitRequest('GET', '/team/app.git/HEAD')).toMatchObject({ ok: false, status: 404 });
    expect(parseGitRequest('GET', '/team/app.git/objects/info/packs')).toMatchObject({ ok: false, status: 404 });
    expect(parseGitRequest('GET', '/team/app.git/git-upload-pack')).toMatchObject({ ok: false, status: 405 });
    expect(parseGitRequest('POST', '/team/app.git/info/refs?service=git-upload-pack')).toMatchObject({ ok: false, status: 405 });
    expect(parseGitRequest('GET', '/team/../app.git/info/refs?service=git-upload-pack')).toMatchObject({ ok: false, status: 400 });
    expect(parseGitRequest('GET', '/team/.hidden/info/refs?service=git-upload-pack').ok).toBe(false);
    expect(parseGitRequest('GET', '/info/refs?service=git-upload-pack').ok).toBe(false);
  });

  it('matches repository patterns', () => {
    expect(repoAllowed(['**'], 'a/b/c')).toBe(true);
    expect(repoAllowed(['team/*'], 'team/app')).toBe(true);
    expect(repoAllowed(['team/*'], 'team/sub/app')).toBe(false);
    expect(repoAllowed(['team/**'], 'team/sub/app')).toBe(true);
    expect(repoAllowed(['team/app'], 'team/app2')).toBe(false);
    expect(repoAllowed([], 'team/app')).toBe(false);
    expect(gitConfigSchema.safeParse({ repos: ['team/**', 'a/b-c.d', '*'] }).success).toBe(true);
    for (const bad of ['a/../b', '.hidden', 'a//b', '/a', 'a/', 'a b']) expect(gitConfigSchema.safeParse({ repos: [bad] }).success, bad).toBe(false);
  });

  it('derives the git host from the API URL', () => {
    const conn = (url: string, gitUrl?: string) => ({ url, config: { git: gitUrl ? { url: gitUrl } : undefined } }) as unknown as HttpConnection;
    expect(gitBaseUrl(conn('https://gitlab.example.com/api/v4'))).toBe('https://gitlab.example.com');
    expect(gitBaseUrl(conn('https://example.com/gitlab/api/v4'))).toBe('https://example.com/gitlab');
    expect(gitBaseUrl(conn('https://api.github.com'))).toBe('https://github.com');
    expect(gitBaseUrl(conn('https://api.acme.ghe.com'))).toBe('https://acme.ghe.com');
    expect(gitBaseUrl(conn('https://ghe.example.com/api/v3'))).toBe('https://ghe.example.com');
    expect(gitBaseUrl(conn('https://api.github.com', 'https://git.example.com/scm/'))).toBe('https://git.example.com/scm');
  });

  it('reads the ref updates of a push', () => {
    const pkt = (s: string) => `${(s.length + 4).toString(16).padStart(4, '0')}${s}`;
    const z = '0'.repeat(40);
    const a = 'a'.repeat(40);
    const b = 'b'.repeat(40);
    const data = Buffer.from(`${pkt(`${a} ${b} refs/heads/main\0report-status side-band-64k\n`)}${pkt(`${z} ${b} refs/heads/feature\n`)}${pkt(`${a} ${z} refs/tags/old\n`)}0000PACK`);
    expect(parseReceivePackCommands(data)).toEqual({ refs: ['update refs/heads/main', 'create refs/heads/feature', 'delete refs/tags/old'], complete: true });
    expect(parseReceivePackCommands(data.subarray(0, 60)).complete).toBe(false);
  });

  it('takes the Keynest token from HTTP Basic, as git sends it', () => {
    const basic = (s: string) => ({ authorization: `Basic ${Buffer.from(s).toString('base64')}` });
    expect(extractAgentToken(basic('agent:kn_abc'))).toBe('kn_abc');
    expect(extractAgentToken(basic('kn_abc:'))).toBe('kn_abc');
    expect(extractAgentToken(basic('kn_abc'))).toBe('kn_abc');
    expect(extractAgentToken(basic(':'))).toBeNull();
    expect(extractAgentToken({ authorization: 'Bearer kn_xyz' })).toBe('kn_xyz');
  });
});

/** A git server behind HTTP Basic: `git http-backend` run as a CGI script. */
function startGitServer(root: string, seen: http.IncomingHttpHeaders[]): http.Server {
  const expected = `Basic ${Buffer.from(`oauth2:${GIT_SECRET}`).toString('base64')}`;
  return http.createServer((req, res) => {
    seen.push(req.headers);
    if (req.headers.authorization !== expected) {
      res.writeHead(401, { 'www-authenticate': 'Basic realm="git"', 'content-type': 'text/plain' }).end('HTTP Basic: Access denied\n');
      return;
    }
    const url = new URL(req.url ?? '/', 'http://git.local');
    const child = spawn('git', ['http-backend'], {
      env: {
        ...process.env,
        GIT_PROJECT_ROOT: root,
        GIT_HTTP_EXPORT_ALL: '1',
        PATH_INFO: decodeURIComponent(url.pathname),
        QUERY_STRING: url.search.slice(1),
        REQUEST_METHOD: req.method ?? 'GET',
        CONTENT_TYPE: req.headers['content-type'] ?? '',
        ...(req.headers['content-length'] ? { CONTENT_LENGTH: req.headers['content-length'] } : {}),
        HTTP_CONTENT_ENCODING: req.headers['content-encoding'] ?? '',
        GIT_PROTOCOL: String(req.headers['git-protocol'] ?? ''),
        REMOTE_USER: 'tester',
        REMOTE_ADDR: '127.0.0.1',
      },
    });
    req.pipe(child.stdin);
    let head = Buffer.alloc(0);
    let started = false;
    child.stdout.on('data', (chunk: Buffer) => {
      if (started) return void res.write(chunk);
      head = Buffer.concat([head, chunk]);
      const end = head.indexOf('\r\n\r\n');
      if (end === -1) return;
      let status = 200;
      const headers: Record<string, string> = {};
      for (const line of head.subarray(0, end).toString('latin1').split('\r\n')) {
        const colon = line.indexOf(':');
        const name = line.slice(0, colon).trim();
        const value = line.slice(colon + 1).trim();
        if (name.toLowerCase() === 'status') status = Number.parseInt(value, 10);
        else headers[name] = value;
      }
      res.writeHead(status, headers);
      started = true;
      res.write(head.subarray(end + 4));
    });
    child.stdout.on('end', () => (started ? res.end() : res.writeHead(500).end()));
  });
}

describe.skipIf(!hasGit)('git through Keynest', () => {
  let keynest: KeynestApp;
  let gitServer: http.Server;
  let tmp: string;
  let proxyBase = '';
  let token = '';
  let cookie = '';
  let csrf = '';
  let projectId = '';
  const seenByGit: http.IncomingHttpHeaders[] = [];
  let gitEnv: NodeJS.ProcessEnv;

  const git = (cwd: string, ...args: string[]) =>
    run('git', ['-c', 'credential.helper=', '-c', 'user.name=Agent', '-c', 'user.email=agent@example.com', ...args], { cwd, env: gitEnv });
  const gitFails = async (cwd: string, ...args: string[]): Promise<string> => {
    try {
      await git(cwd, ...args);
    } catch (err) {
      return String((err as { stderr?: string }).stderr ?? err);
    }
    throw new Error(`git ${args.join(' ')} succeeded`);
  };
  const remote = (conn: string, repo: string, secret = token) => `${proxyBase.replace('://', `://agent:${secret}@`)}/p/demo/git/${conn}/${repo}.git`;

  async function adminCall(method: string, url: string, body?: unknown) {
    const res = await keynest.admin.inject({
      method: method as 'GET',
      url,
      headers: { cookie, ...(csrf ? { 'x-csrf-token': csrf } : {}), ...(body !== undefined ? { 'content-type': 'application/json' } : {}) },
      payload: body === undefined ? undefined : JSON.stringify(body),
    });
    return { status: res.statusCode, json: res.json() as Record<string, any>, headers: res.headers };
  }

  beforeAll(async () => {
    tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'keynest-git-'));
    const globalConfig = path.join(tmp, 'gitconfig');
    fs.writeFileSync(globalConfig, '');
    gitEnv = { ...process.env, GIT_CONFIG_GLOBAL: globalConfig, GIT_CONFIG_NOSYSTEM: '1', GIT_TERMINAL_PROMPT: '0', GCM_INTERACTIVE: 'never' };

    // Upstream repositories: team/app (one commit on main) and other/secret.
    const root = path.join(tmp, 'repos');
    for (const repo of ['team/app.git', 'other/secret.git']) {
      fs.mkdirSync(path.join(root, repo), { recursive: true });
      await git(path.join(root, repo), 'init', '--bare', '-q', '-b', 'main');
    }
    const seed = path.join(tmp, 'seed');
    fs.mkdirSync(seed);
    await git(seed, 'init', '-q', '-b', 'main');
    fs.writeFileSync(path.join(seed, 'README.md'), 'hello\n');
    await git(seed, 'add', '.');
    await git(seed, 'commit', '-q', '-m', 'initial');
    await git(seed, 'push', '-q', path.join(root, 'team/app.git'), 'main');
    await git(seed, 'push', '-q', path.join(root, 'other/secret.git'), 'main');

    gitServer = startGitServer(root, seenByGit);
    await new Promise<void>((resolve) => gitServer.listen(0, '127.0.0.1', resolve));
    const gitUrl = `http://127.0.0.1:${(gitServer.address() as AddressInfo).port}`;

    keynest = await createKeynest(
      loadConfig({ KEYNEST_DATA_DIR: path.join(tmp, 'data'), KEYNEST_MASTER_KEY: generateMasterKey(), KEYNEST_LOG_LEVEL: 'silent', KEYNEST_WEB_DIR: path.join(tmp, 'no-web') }),
    );
    await keynest.admin.listen({ host: '127.0.0.1', port: 0 });
    await keynest.proxy.listen({ host: '127.0.0.1', port: 0 });
    proxyBase = `http://127.0.0.1:${(keynest.proxy.server.address() as AddressInfo).port}`;

    const setup = await adminCall('POST', '/api/setup', { setupToken: keynest.ctx.setup.token, username: 'admin', password: 'a-very-long-password' });
    cookie = String(setup.headers['set-cookie']).split(';')[0]!;
    csrf = setup.json.csrfToken;
    projectId = (await adminCall('POST', '/api/projects', { name: 'Demo', slug: 'demo' })).json.project.id;
    for (const [name, value] of [
      ['GITLAB_TOKEN', GIT_SECRET],
      ['WRONG_TOKEN', 'glpat-wrong'],
    ]) {
      expect((await adminCall('POST', `/api/projects/${projectId}/secrets`, { name, type: 'token', value })).status).toBe(200);
    }
    const connection = (slug: string, secret: string, git: Record<string, unknown> | undefined) =>
      adminCall('POST', `/api/projects/${projectId}/connections`, {
        kind: 'http',
        name: slug,
        slug,
        url: `${gitUrl}/api/v4`,
        config: {
          auth: { type: 'bearer', secret },
          policy: { rules: [{ methods: ['GET'], path: '/**' }] },
          settings: { allowPrivateNetwork: true, timeoutMs: 10000, maxResponseBytes: 1048576 },
          ...(git ? { git } : {}),
        },
      });
    expect((await connection('gl', 'GITLAB_TOKEN', { enabled: true })).status).toBe(200);
    expect((await connection('glw', 'GITLAB_TOKEN', { enabled: true, push: true, repos: ['team/**'] })).status).toBe(200);
    expect((await connection('nogit', 'GITLAB_TOKEN', undefined)).status).toBe(200);
    expect((await connection('badcred', 'WRONG_TOKEN', { enabled: true })).status).toBe(200);
    token = (await adminCall('POST', `/api/projects/${projectId}/tokens`, { name: 'git-agent', connections: ['*'] })).json.token;
  }, 60_000);

  afterAll(async () => {
    await keynest?.close();
    gitServer?.close();
    fs.rmSync(tmp, { recursive: true, force: true });
  });

  it('clones with the Keynest token, sending only the stored credential upstream', async () => {
    await git(tmp, 'clone', '-q', remote('gl', 'team/app'), 'clone-ro');
    expect(fs.readFileSync(path.join(tmp, 'clone-ro', 'README.md'), 'utf8')).toBe('hello\n');
    const authenticated = seenByGit.filter((h) => h.authorization);
    expect(authenticated.length).toBeGreaterThan(0);
    expect(JSON.stringify(seenByGit)).not.toContain(token);
    expect(authenticated.every((h) => h.authorization === `Basic ${Buffer.from(`oauth2:${GIT_SECRET}`).toString('base64')}`)).toBe(true);
  }, 60_000);

  it('works with the token in http.extraHeader, as the token dialog suggests', async () => {
    // Same command as gitSnippet() in web/src/lib/snippets.ts, written to the isolated global config.
    await git(tmp, 'config', '--global', `http.${proxyBase}/p/demo/git/gl/.extraHeader`, `Authorization: Bearer ${token}`);
    try {
      await git(tmp, 'clone', '-q', `${proxyBase}/p/demo/git/gl/team/app.git`, 'clone-header');
      expect(fs.existsSync(path.join(tmp, 'clone-header', 'README.md'))).toBe(true);
    } finally {
      await git(tmp, 'config', '--global', '--unset', `http.${proxyBase}/p/demo/git/gl/.extraHeader`);
    }
  }, 60_000);

  it('lets two tokens of one project serve different connections from one git config', async () => {
    const key = (conn: string) => `http.${proxyBase}/p/demo/git/${conn}/.extraHeader`;
    const conns = ['gl', 'glw'];
    for (const conn of conns) {
      const scoped = (await adminCall('POST', `/api/projects/${projectId}/tokens`, { name: `only-${conn}`, connections: [conn] })).json.token as string;
      await git(tmp, 'config', '--global', key(conn), `Authorization: Bearer ${scoped}`);
    }
    try {
      for (const conn of conns) {
        expect((await git(tmp, 'ls-remote', `${proxyBase}/p/demo/git/${conn}/team/app.git`)).stdout).toContain('refs/heads/main');
      }
    } finally {
      for (const conn of conns) await git(tmp, 'config', '--global', '--unset', key(conn));
    }
  }, 60_000);

  it('refuses a push where the connection does not allow it, before reaching the git server', async () => {
    const work = path.join(tmp, 'clone-ro');
    fs.writeFileSync(path.join(work, 'change.txt'), 'x\n');
    await git(work, 'add', '.');
    await git(work, 'commit', '-q', '-m', 'change');
    const before = seenByGit.length;
    expect(await gitFails(work, 'push', '-q', 'origin', 'main')).toMatch(/Push is not allowed/);
    expect(seenByGit.length).toBe(before);
  }, 60_000);

  it('pushes and fetches where push is enabled, and audits the ref updates', async () => {
    await git(tmp, 'clone', '-q', remote('glw', 'team/app'), 'clone-rw');
    const work = path.join(tmp, 'clone-rw');
    fs.writeFileSync(path.join(work, 'feature.txt'), 'feature\n');
    await git(work, 'add', '.');
    await git(work, 'commit', '-q', '-m', 'feature');
    await git(work, 'push', '-q', 'origin', 'main', 'HEAD:refs/heads/topic');
    const head = (await git(work, 'rev-parse', 'HEAD')).stdout.trim();
    const upstream = (await git(path.join(tmp, 'repos', 'team/app.git'), 'rev-parse', 'main')).stdout.trim();
    expect(upstream).toBe(head);

    await git(path.join(tmp, 'clone-ro'), 'fetch', '-q', 'origin');
    expect((await git(path.join(tmp, 'clone-ro'), 'rev-parse', 'origin/main')).stdout.trim()).toBe(head);

    const log = await adminCall('GET', `/api/audit?projectId=${projectId}&action=proxy.git&limit=100`);
    const pushes = (log.json.entries as Array<{ target: string; outcome: string; detail: { refs?: string[] } }>).filter((e) => e.target === 'glw push team/app' && e.detail.refs);
    expect(pushes[0]?.outcome).toBe('success');
    expect(pushes[0]?.detail.refs).toEqual(['update refs/heads/main', 'create refs/heads/topic']);
  }, 60_000);

  it('keeps agents inside the allowed repositories and git-enabled connections', async () => {
    expect(await gitFails(tmp, 'ls-remote', remote('glw', 'other/secret'))).toMatch(/not allowed/);
    expect(await gitFails(tmp, 'ls-remote', remote('nogit', 'team/app'))).toMatch(/Git is not enabled/);
    expect(await gitFails(tmp, 'ls-remote', remote('gl', 'team/app', 'kn_not-a-real-token'))).toMatch(/Authentication failed|401/);
  }, 60_000);

  it('reports an upstream credential failure as a Keynest error, not a login prompt', async () => {
    const res = await fetch(`${proxyBase}/p/demo/git/badcred/team/app.git/info/refs?service=git-upload-pack`, { headers: { authorization: `Bearer ${token}` } });
    expect(res.status).toBe(502);
    expect(res.headers.get('www-authenticate')).toBeNull();
    expect(await res.text()).toMatch(/rejected the credential stored in Keynest/);
  });

  it('challenges anonymous requests and refuses the dumb protocol', async () => {
    const anon = await fetch(`${proxyBase}/p/demo/git/gl/team/app.git/info/refs?service=git-upload-pack`);
    expect(anon.status).toBe(401);
    expect(anon.headers.get('www-authenticate')).toMatch(/^Basic/);
    const dumb = await fetch(`${proxyBase}/p/demo/git/gl/team/app.git/info/refs`, { headers: { authorization: `Bearer ${token}` } });
    expect(dumb.status).toBe(403);
    const file = await fetch(`${proxyBase}/p/demo/git/gl/team/app.git/HEAD`, { headers: { authorization: `Bearer ${token}` } });
    expect(file.status).toBe(404);
  });
});
