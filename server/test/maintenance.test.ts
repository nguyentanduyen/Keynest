import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createKeynest, type KeynestApp } from '../src/app.js';
import { backup, runCli } from '../src/cli.js';
import { loadConfig, type Config } from '../src/config.js';
import { generateMasterKey, Keyring } from '../src/crypto/keyring.js';
import { Store } from '../src/db/store.js';

// Passphrase-mode vault: secret history, token edits, passphrase change, backup and offline rekey.

const PASSPHRASE = 'first passphrase 123';
const NEW_PASSPHRASE = 'second passphrase 456';
let tmp: string;
let config: Config;
let keynest: KeynestApp;
let cookie = '';
let csrf = '';
let projectId = '';
let secretId = '';
let tokenId = '';

async function call(method: string, url: string, body?: unknown) {
  const res = await keynest.admin.inject({
    method: method as 'GET',
    url,
    headers: { cookie, ...(csrf ? { 'x-csrf-token': csrf } : {}), ...(body !== undefined ? { 'content-type': 'application/json' } : {}) },
    payload: body === undefined ? undefined : JSON.stringify(body),
  });
  return { status: res.statusCode, json: res.json() as Record<string, any> };
}

const resolve = (name: string) => keynest.ctx.vault.resolve(projectId, [name]).get(name);
const silentOut = { write: () => true };

beforeAll(async () => {
  tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'keynest-maint-'));
  config = loadConfig({ KEYNEST_DATA_DIR: tmp, KEYNEST_LOG_LEVEL: 'silent', KEYNEST_WEB_DIR: path.join(tmp, 'no-web') });
  keynest = await createKeynest(config);
});

afterAll(async () => {
  await keynest?.close();
  fs.rmSync(tmp, { recursive: true, force: true });
});

describe('passphrase vault maintenance', () => {
  it('sets up with a passphrase', async () => {
    const res = await keynest.admin.inject({
      method: 'POST',
      url: '/api/setup',
      headers: { 'content-type': 'application/json' },
      payload: JSON.stringify({ setupToken: keynest.ctx.setup.token, username: 'admin', password: 'a-very-long-password', passphrase: PASSPHRASE }),
    });
    expect(res.statusCode).toBe(200);
    cookie = String(res.headers['set-cookie']).split(';')[0]!;
    csrf = res.json().csrfToken;
    const p = await call('POST', '/api/projects', { name: 'Ops', slug: 'ops' });
    projectId = p.json.project.id;
    const s = await call('POST', `/api/projects/${projectId}/secrets`, { name: 'TOKEN', type: 'token', value: 'value-one-aaaaaaaaaa' });
    secretId = s.json.secret.id;
  });

  it('lists versions and rolls back by writing a new version', async () => {
    await call('PUT', `/api/projects/${projectId}/secrets/${secretId}/value`, { value: 'value-two-bbbbbbbbbb' });
    expect(resolve('TOKEN')).toBe('value-two-bbbbbbbbbb');

    const versions = await call('GET', `/api/projects/${projectId}/secrets/${secretId}/versions`);
    expect(versions.json.versions.map((v: { version: number }) => v.version)).toEqual([2, 1]);
    expect(versions.json.versions[0]).toMatchObject({ current: true, createdBy: 'admin' });
    expect(JSON.stringify(versions.json)).not.toContain('value-');

    const rb = await call('POST', `/api/projects/${projectId}/secrets/${secretId}/rollback`, { version: 1 });
    expect(rb.status).toBe(200);
    expect(rb.json.secret.version).toBe(3);
    expect(resolve('TOKEN')).toBe('value-one-aaaaaaaaaa');

    expect((await call('POST', `/api/projects/${projectId}/secrets/${secretId}/rollback`, { version: 3 })).status).toBe(400);
    expect((await call('POST', `/api/projects/${projectId}/secrets/${secretId}/rollback`, { version: 99 })).status).toBe(404);
  });

  it('edits a token without changing its value', async () => {
    const created = await call('POST', `/api/projects/${projectId}/tokens`, { name: 'bot', connections: ['*'], expiresInDays: 7 });
    tokenId = created.json.record.id;
    const raw = created.json.token as string;

    const upd = await call('PATCH', `/api/projects/${projectId}/tokens/${tokenId}`, {
      name: 'bot-2',
      connections: ['alpha', 'beta'],
      ipAllowlist: ['10.0.0.0/8'],
      rateLimitPerMinute: 30,
      expiresInDays: null,
    });
    expect(upd.status).toBe(200);
    expect(upd.json.record).toMatchObject({ name: 'bot-2', connections: ['alpha', 'beta'], ipAllowlist: ['10.0.0.0/8'], rateLimitPerMinute: 30, expiresAt: null });
    expect(keynest.ctx.tokens.resolve(raw)?.config.connections).toEqual(['alpha', 'beta']);

    expect((await call('PATCH', `/api/projects/${projectId}/tokens/${tokenId}`, { ipAllowlist: ['not-an-ip'] })).status).toBe(400);
    await call('DELETE', `/api/projects/${projectId}/tokens/${tokenId}`);
    expect((await call('PATCH', `/api/projects/${projectId}/tokens/${tokenId}`, { name: 'x' })).status).toBe(400);
  });

  it('changes the passphrase and unseals only with the new one', async () => {
    expect((await call('POST', '/api/vault/passphrase', { current: 'wrong passphrase 000', next: NEW_PASSPHRASE })).status).toBe(400);
    expect((await call('POST', '/api/vault/passphrase', { current: PASSPHRASE, next: 'short' })).status).toBe(400);
    expect((await call('POST', '/api/vault/passphrase', { current: PASSPHRASE, next: NEW_PASSPHRASE })).status).toBe(200);
    expect(resolve('TOKEN')).toBe('value-one-aaaaaaaaaa');

    keynest.ctx.keyring.seal();
    await expect(keynest.ctx.keyring.unsealWithPassphrase(PASSPHRASE)).rejects.toThrow();
    await keynest.ctx.keyring.unsealWithPassphrase(NEW_PASSPHRASE);
    expect(resolve('TOKEN')).toBe('value-one-aaaaaaaaaa');
  });

  it('backs up a consistent, still-encrypted copy while running', async () => {
    const file = await backup(config, path.join(tmp, 'backups', 'copy.db'));
    const copy = new Store(file);
    expect(copy.get<{ n: number }>('SELECT COUNT(*) AS n FROM projects')?.n).toBe(1);
    const blobs = copy.all<{ ciphertext: Uint8Array }>('SELECT ciphertext FROM secret_versions');
    expect(blobs.length).toBeGreaterThan(0);
    for (const b of blobs) expect(Buffer.from(b.ciphertext).toString('latin1')).not.toContain('value-one');
    copy.close();
    await expect(backup(config, file)).rejects.toThrow(/already exists/);
  });

  it('refuses to wrap new project keys after an outside rekey, instead of corrupting data', async () => {
    const other = new Store(config.dbPath);
    const ring = new Keyring(other, { ...config, masterKey: null });
    await ring.unsealWithPassphrase(NEW_PASSPHRASE);
    await ring.rekeyToPassphrase(PASSPHRASE);
    other.close();

    const res = await call('POST', '/api/projects', { name: 'Late', slug: 'late' });
    expect(res.status).toBeGreaterThanOrEqual(500);
    expect(keynest.ctx.keyring.sealed).toBe(true);
    await keynest.ctx.keyring.unsealWithPassphrase(PASSPHRASE);
    expect((await call('POST', '/api/projects', { name: 'Late', slug: 'late' })).status).toBe(200);
  });

  it('rekeys offline from passphrase to a key file and back', async () => {
    await keynest.close();
    const keyFile = path.join(tmp, 'master.key');
    fs.writeFileSync(keyFile, generateMasterKey());
    const ppFile = path.join(tmp, 'pp.txt');
    fs.writeFileSync(ppFile, `${PASSPHRASE}\n`);
    const env = { KEYNEST_DATA_DIR: tmp, KEYNEST_LOG_LEVEL: 'silent', KEYNEST_WEB_DIR: path.join(tmp, 'no-web') };

    expect(await runCli(['rekey', '--to', 'file', '--new-key-file', keyFile, '--passphrase-file', ppFile], env, silentOut, silentOut)).toBe(0);

    // Restart in file mode: auto-unseals, secrets intact.
    keynest = await createKeynest(loadConfig({ ...env, KEYNEST_MASTER_KEY_FILE: keyFile }));
    expect(keynest.ctx.keyring.sealed).toBe(false);
    expect(resolve('TOKEN')).toBe('value-one-aaaaaaaaaa');
    await keynest.close();

    // A wrong current key is rejected and leaves the vault untouched.
    const wrongKey = path.join(tmp, 'wrong.key');
    fs.writeFileSync(wrongKey, generateMasterKey());
    expect(await runCli(['rekey', '--to', 'passphrase'], { ...env, KEYNEST_MASTER_KEY_FILE: wrongKey, KEYNEST_NEW_PASSPHRASE: NEW_PASSPHRASE }, silentOut, silentOut)).toBe(1);

    // Back to a passphrase.
    expect(await runCli(['rekey', '--to', 'passphrase'], { ...env, KEYNEST_MASTER_KEY_FILE: keyFile, KEYNEST_NEW_PASSPHRASE: NEW_PASSPHRASE }, silentOut, silentOut)).toBe(0);
    keynest = await createKeynest(loadConfig(env));
    expect(keynest.ctx.keyring.sealed).toBe(true);
    await keynest.ctx.keyring.unsealWithPassphrase(NEW_PASSPHRASE);
    expect(resolve('TOKEN')).toBe('value-one-aaaaaaaaaa');
    expect((await keynest.ctx.audit.verify()).ok).toBe(true);
  });
});
