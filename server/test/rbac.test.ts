import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createKeynest, type KeynestApp } from '../src/app.js';
import { loadConfig } from '../src/config.js';
import { generateMasterKey } from '../src/crypto/keyring.js';

// Roles: owner / admin / viewer, optionally limited to some projects.

interface Agent {
  cookie: string;
  csrf: string;
}

let tmp: string;
let keynest: KeynestApp;
let owner: Agent;
let projectA = '';
let projectB = '';
let viewerId = '';
const PASSWORD = 'a-very-long-password';

async function call(who: Agent | null, method: string, url: string, body?: unknown) {
  const res = await keynest.admin.inject({
    method: method as 'GET',
    url,
    headers: {
      ...(who ? { cookie: who.cookie, 'x-csrf-token': who.csrf } : {}),
      ...(body !== undefined ? { 'content-type': 'application/json' } : {}),
    },
    payload: body === undefined ? undefined : JSON.stringify(body),
  });
  return { status: res.statusCode, json: res.json() as Record<string, any>, cookie: String(res.headers['set-cookie'] ?? '').split(';')[0]! };
}

async function login(username: string): Promise<Agent> {
  const res = await call(null, 'POST', '/api/auth/login', { username, password: PASSWORD });
  expect(res.status).toBe(200);
  return { cookie: res.cookie, csrf: res.json.csrfToken };
}

beforeAll(async () => {
  tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'keynest-rbac-'));
  keynest = await createKeynest(
    loadConfig({ KEYNEST_DATA_DIR: tmp, KEYNEST_MASTER_KEY: generateMasterKey(), KEYNEST_LOG_LEVEL: 'silent', KEYNEST_WEB_DIR: path.join(tmp, 'no-web') }),
  );
  const setup = await call(null, 'POST', '/api/setup', { setupToken: keynest.ctx.setup.token, username: 'root', password: PASSWORD });
  owner = { cookie: setup.cookie, csrf: setup.json.csrfToken };
  expect(setup.json.user.role).toBe('owner');
  projectA = (await call(owner, 'POST', '/api/projects', { name: 'A', slug: 'a' })).json.project.id;
  projectB = (await call(owner, 'POST', '/api/projects', { name: 'B', slug: 'b' })).json.project.id;
  await call(owner, 'POST', `/api/projects/${projectA}/secrets`, { name: 'S', type: 'token', value: 'secret-value-aaaaaaaaaaaa' });
  await call(owner, 'POST', `/api/projects/${projectB}/secrets`, { name: 'S', type: 'token', value: 'secret-value-bbbbbbbbbbbb' });
});

afterAll(async () => {
  await keynest?.close();
  fs.rmSync(tmp, { recursive: true, force: true });
});

describe('roles and project scope', () => {
  it('creates users with roles; new users default to viewer', async () => {
    const v = await call(owner, 'POST', '/api/users', { username: 'viewer', password: PASSWORD, projects: [projectA] });
    expect(v.json.user).toMatchObject({ role: 'viewer', projects: [projectA] });
    viewerId = v.json.user.id;
    const a = await call(owner, 'POST', '/api/users', { username: 'scoped-admin', password: PASSWORD, role: 'admin', projects: [projectA] });
    expect(a.json.user.role).toBe('admin');
    const g = await call(owner, 'POST', '/api/users', { username: 'global-admin', password: PASSWORD, role: 'admin', projects: null });
    expect(g.json.user.projects).toBeNull();
  });

  it('viewer: reads only its projects, cannot write or manage users', async () => {
    const viewer = await login('viewer');
    const list = await call(viewer, 'GET', '/api/projects');
    expect(list.json.projects.map((p: { slug: string }) => p.slug)).toEqual(['a']);
    expect((await call(viewer, 'GET', `/api/projects/${projectA}/secrets`)).status).toBe(200);
    expect((await call(viewer, 'GET', `/api/projects/${projectB}/secrets`)).status).toBe(404);
    expect((await call(viewer, 'POST', `/api/projects/${projectA}/secrets`, { name: 'X', type: 'token', value: 'zzzzzzzzzzzzzzzzzzzz' })).status).toBe(403);
    expect((await call(viewer, 'POST', '/api/projects', { name: 'C', slug: 'c' })).status).toBe(403);
    expect((await call(viewer, 'GET', '/api/users')).status).toBe(403);
    expect((await call(viewer, 'POST', '/api/seal')).status).toBe(403);
    // Own account stays manageable.
    expect((await call(viewer, 'POST', '/api/account/totp/begin')).status).toBe(200);
  });

  it('viewer: audit log and stats only cover its projects', async () => {
    const viewer = await login('viewer');
    const audit = await call(viewer, 'GET', '/api/audit');
    expect(audit.json.entries.length).toBeGreaterThan(0);
    for (const e of audit.json.entries) expect(e.projectId).toBe(projectA);
    expect((await call(viewer, 'GET', `/api/audit?projectId=${projectB}`)).json.entries).toEqual([]);
    const stats = await call(viewer, 'GET', '/api/stats');
    expect(stats.json.inventory.projects).toBe(1);
    expect((await call(viewer, 'GET', `/api/stats?projectId=${projectB}`)).status).toBe(404);
  });

  it('scoped admin: manages its project only and cannot create projects', async () => {
    const admin = await login('scoped-admin');
    expect((await call(admin, 'POST', `/api/projects/${projectA}/secrets`, { name: 'NEW', type: 'token', value: 'zzzzzzzzzzzzzzzzzzzz' })).status).toBe(200);
    expect((await call(admin, 'POST', `/api/projects/${projectB}/secrets`, { name: 'NEW', type: 'token', value: 'zzzzzzzzzzzzzzzzzzzz' })).status).toBe(404);
    expect((await call(admin, 'POST', '/api/projects', { name: 'C', slug: 'c' })).status).toBe(403);
    expect((await call(admin, 'POST', '/api/vault/passphrase', { current: 'x', next: 'y' })).status).toBe(403);
  });

  it('admin with all projects can create projects', async () => {
    const admin = await login('global-admin');
    expect((await call(admin, 'POST', '/api/projects', { name: 'C', slug: 'c' })).status).toBe(200);
  });

  it('projects are deleted only by owners and their creator', async () => {
    const globalAdmin = await login('global-admin');
    const scopedAdmin = await login('scoped-admin');
    // Project A was created by the owner: admins with write access to it still cannot delete it.
    expect((await call(globalAdmin, 'DELETE', `/api/projects/${projectA}`, { confirm: 'a' })).status).toBe(403);
    expect((await call(scopedAdmin, 'DELETE', `/api/projects/${projectA}`, { confirm: 'a' })).status).toBe(403);

    const me = (await call(globalAdmin, 'GET', '/api/auth/session')).json.user.id;
    const mine = (await call(globalAdmin, 'POST', '/api/projects', { name: 'Mine', slug: 'mine' })).json.project;
    expect(mine.createdBy).toBe(me);
    expect((await call(globalAdmin, 'DELETE', `/api/projects/${mine.id}`, { confirm: 'mine' })).status).toBe(200);

    const other = (await call(globalAdmin, 'POST', '/api/projects', { name: 'Other', slug: 'other' })).json.project;
    expect((await call(owner, 'DELETE', `/api/projects/${other.id}`, { confirm: 'other' })).status).toBe(200);
  });

  it('settings: everyone reads them, only owners change audit retention', async () => {
    const admin = await login('global-admin');
    expect((await call(admin, 'GET', '/api/settings')).json.settings).toEqual({ auditRetentionDays: 0 });
    expect((await call(admin, 'PUT', '/api/settings', { auditRetentionDays: 30 })).status).toBe(403);
    expect((await call(owner, 'PUT', '/api/settings', { auditRetentionDays: 3 })).status).toBe(400);
    const saved = await call(owner, 'PUT', '/api/settings', { auditRetentionDays: 90 });
    expect(saved.status).toBe(200);
    expect(saved.json).toEqual({ settings: { auditRetentionDays: 90 }, pruned: 0 });
    const logged = (await call(owner, 'GET', '/api/audit?action=system.settings')).json.entries[0];
    expect(logged.detail).toMatchObject({ auditRetentionDays: { from: 0, to: 90 } });
    expect((await call(owner, 'PUT', '/api/settings', { auditRetentionDays: 0 })).json.settings).toEqual({ auditRetentionDays: 0 });
  });

  it('role changes apply to existing sessions immediately', async () => {
    const viewer = await login('viewer');
    expect((await call(owner, 'PATCH', `/api/users/${viewerId}`, { role: 'admin', projects: [projectB] })).status).toBe(200);
    expect((await call(viewer, 'GET', `/api/projects/${projectA}/secrets`)).status).toBe(404);
    expect((await call(viewer, 'POST', `/api/projects/${projectB}/secrets`, { name: 'V', type: 'token', value: 'zzzzzzzzzzzzzzzzzzzz' })).status).toBe(200);
  });

  it('keeps at least one owner', async () => {
    const me = (await call(owner, 'GET', '/api/auth/session')).json.user;
    expect((await call(owner, 'PATCH', `/api/users/${me.id}`, { role: 'viewer' })).status).toBe(400);
    const second = await call(owner, 'POST', '/api/users', { username: 'owner2', password: PASSWORD, role: 'owner' });
    expect(second.json.user.projects).toBeNull();
    const o2 = await login('owner2');
    expect((await call(o2, 'PATCH', `/api/users/${me.id}`, { role: 'admin' })).status).toBe(200);
    // owner2 is now the last owner.
    expect((await call(o2, 'DELETE', `/api/users/${second.json.user.id}`)).status).toBe(400);
  });
});
