import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { describe, expect, it } from 'vitest';
import { decrypt, encrypt } from '../src/crypto/aead.js';
import { parseMasterKey } from '../src/crypto/keyring.js';
import { hashPassword, verifyPassword } from '../src/crypto/password.js';
import { base32Encode, totpAt, verifyTotp } from '../src/crypto/totp.js';
import { renderTemplate } from '../src/proxy/auth.js';
import { isAddressBlocked, isLoopbackUrl, isUnencryptedUrl } from '../src/proxy/netguard.js';
import { assertEndpoint } from '../src/proxy/oauthFlow.js';
import { MIGRATIONS } from '../src/db/migrations.js';
import { Store } from '../src/db/store.js';
import { compilePathPattern, isHttpAllowed, sanitizeAgentPath } from '../src/proxy/policy.js';
import { headerForwarder } from '../src/proxy/headers.js';
import { REDACTED, Redactor } from '../src/proxy/redact.js';
import { buildAllowList, ipAllowed } from '../src/services/agentTokens.js';
import { connectionInputSchema, unencryptedUrls } from '../src/services/connections.js';
import { TEMPLATES } from '../src/templates.js';

describe('aead', () => {
  const key = Buffer.alloc(32, 7);
  it('round-trips', () => {
    const blob = encrypt(key, Buffer.from('hello'), 'aad-1');
    expect(decrypt(key, blob, 'aad-1').toString()).toBe('hello');
  });
  it('rejects a ciphertext moved to another location (AAD mismatch)', () => {
    const blob = encrypt(key, Buffer.from('hello'), 'project-a:secret-1:1');
    expect(() => decrypt(key, blob, 'project-b:secret-1:1')).toThrow();
  });
  it('rejects tampering', () => {
    const blob = encrypt(key, Buffer.from('hello'), 'x');
    blob[blob.length - 1]! ^= 1;
    expect(() => decrypt(key, blob, 'x')).toThrow();
  });
  it('parses master keys in base64 and hex only when 32 bytes', () => {
    expect(parseMasterKey(Buffer.alloc(32, 1).toString('base64')).length).toBe(32);
    expect(parseMasterKey('ab'.repeat(32)).length).toBe(32);
    expect(() => parseMasterKey('short')).toThrow();
  });
});

describe('password hashing', () => {
  it('verifies the right password only', async () => {
    const hash = await hashPassword('correct horse battery');
    expect(await verifyPassword('correct horse battery', hash)).toBe(true);
    expect(await verifyPassword('wrong horse battery', hash)).toBe(false);
  });
});

describe('totp', () => {
  // RFC 6238 test secret "12345678901234567890" (SHA-1), T=59s → 94287082 (8 digits) → 287082 (6 digits)
  const secret = base32Encode(Buffer.from('12345678901234567890'));
  it('matches the RFC 6238 vector', () => {
    expect(totpAt(secret, 1)).toBe('287082');
  });
  it('rejects replay of an already used step', () => {
    const now = 59_000;
    const step = verifyTotp(secret, '287082', 0, now);
    expect(step).toBe(1);
    expect(verifyTotp(secret, '287082', step!, now)).toBeNull();
  });
});

describe('agent path sanitisation', () => {
  it('accepts normal paths and keeps the query', () => {
    expect(sanitizeAgentPath('/repos/a/b?x=1')).toEqual({ ok: true, path: '/repos/a/b', search: '?x=1' });
    expect(sanitizeAgentPath('')).toMatchObject({ ok: true, path: '/' });
  });
  it.each([
    '/repos/../admin',
    '/repos/./x',
    '/repos/%2e%2e/admin',
    '/repos/a%2Fb',
    '/repos\\a',
    '//evil.com/x',
    '/a%00b',
    '/a\r\nHost: x',
    '/a#frag',
    'relative',
    '/a%zz',
    // Servlet path parameters: Tomcat/Jetty resolve "/a/..;/b" to "/b".
    '/rest/api/2/..;/..;/..;/rest/pat/latest/tokens',
    '/rest/api/2/issue;jsessionid=x',
    '/rest/api/2/%3B/x',
    '/rest/api/2/%3b/x',
  ])('rejects %j', (p) => {
    expect(sanitizeAgentPath(p).ok).toBe(false);
  });
});

describe('path patterns', () => {
  it('* matches one segment, ** any depth', () => {
    expect(compilePathPattern('/repos/*/issues').test('/repos/x/issues')).toBe(true);
    expect(compilePathPattern('/repos/*/issues').test('/repos/x/y/issues')).toBe(false);
    expect(compilePathPattern('/repos/**').test('/repos')).toBe(true);
    expect(compilePathPattern('/repos/**').test('/repos/a/b/c')).toBe(true);
    expect(compilePathPattern('/repos/**').test('/reposx')).toBe(false);
    expect(compilePathPattern('/user').test('/user/')).toBe(true);
    expect(compilePathPattern('/a.b').test('/aXb')).toBe(false);
  });
  it('is default-deny and method-specific', () => {
    const policy = { rules: [{ methods: ['GET' as const], path: '/repos/**' }] };
    expect(isHttpAllowed(policy, 'GET', '/repos/x')).toBe(true);
    expect(isHttpAllowed(policy, 'DELETE', '/repos/x')).toBe(false);
    expect(isHttpAllowed(policy, 'GET', '/user')).toBe(false);
    expect(isHttpAllowed({ rules: [] }, 'GET', '/')).toBe(false);
  });
  it('lets deny rules win over allow rules, whatever their order', () => {
    const rules = [
      { methods: ['POST' as const], path: '/rest/pat/**', deny: true },
      { methods: ['GET' as const, 'POST' as const], path: '/**' },
    ];
    for (const policy of [{ rules }, { rules: [...rules].reverse() }]) {
      expect(isHttpAllowed(policy, 'POST', '/rest/pat/latest/tokens')).toBe(false);
      expect(isHttpAllowed(policy, 'GET', '/rest/pat/latest/tokens')).toBe(true);
      expect(isHttpAllowed(policy, 'POST', '/rest/api/2/issue')).toBe(true);
    }
    // A deny rule on its own allows nothing.
    expect(isHttpAllowed({ rules: [rules[0]!] }, 'GET', '/x')).toBe(false);
  });
});

describe('agent header forwarding', () => {
  it('forwards the allowlist plus the connection extras, never routing or method overrides', () => {
    const fwd = headerForwarder(['X-Custom', 'x-http-method-override']);
    expect(fwd('Accept')).toBe(true);
    expect(fwd('content-type')).toBe(true);
    expect(fwd('x-custom')).toBe(true);
    for (const name of ['x-http-method-override', 'X-HTTP-Method', 'x-original-url', 'x-rewrite-url', 'x-forwarded-for', 'authorization', 'cookie', 'host', 'x-unknown']) {
      expect(fwd(name), name).toBe(false);
    }
  });
  it('schema refuses extras that are never forwarded', () => {
    const conn = (forwardHeaders: string[]) =>
      connectionInputSchema.safeParse({ kind: 'http', name: 'n', slug: 's', url: 'https://x.example', config: { auth: { type: 'none' }, settings: { forwardHeaders } } });
    expect(conn(['X-Custom']).success).toBe(true);
    expect(conn(['X-HTTP-Method-Override']).success).toBe(false);
    expect(conn(['x-forwarded-host']).success).toBe(false);
    expect(conn(['bad header']).success).toBe(false);
  });
});

describe('redactor', () => {
  const secret = 'ghp_SuperSecretValue123';
  const r = new Redactor([secret]);
  it('redacts raw, base64, url-encoded and JSON-escaped forms', () => {
    expect(r.string(`token=${secret}`)).toBe(`token=${REDACTED}`);
    expect(r.string(Buffer.from(secret).toString('base64'))).toBe(REDACTED);
    expect(r.buffer(Buffer.from(`{"t":"${secret}"}`)).toString()).toBe(`{"t":"${REDACTED}"}`);
    expect(r.json({ nested: [{ v: `x${secret}y` }] })).toEqual({ nested: [{ v: `x${REDACTED}y` }] });
  });
  it('redacts hex, case-folded and lower-case URL escapes', () => {
    const tricky = 'Pa ss/w0rd+Key=42!';
    const rr = new Redactor([tricky]);
    expect(rr.string(Buffer.from(tricky).toString('hex'))).toBe(REDACTED);
    expect(rr.string(Buffer.from(tricky).toString('hex').toUpperCase())).toBe(REDACTED);
    expect(rr.string(tricky.toUpperCase())).toBe(REDACTED);
    expect(rr.string(encodeURIComponent(tricky).replace(/%[0-9A-F]{2}/g, (m) => m.toLowerCase()))).toBe(REDACTED);
    expect(rr.string(new URLSearchParams({ q: tricky }).toString())).toBe(`q=${REDACTED}`);
  });
  it('finds a secret inside a larger base64 blob at any byte alignment', () => {
    const value = 'sk-live-0123456789abcdefXYZ';
    const rr = new Redactor([value]);
    for (const prefix of ['', 'a', 'ab', 'abc', '{"authorization":"Bearer ']) {
      for (const variant of ['base64', 'base64url'] as const) {
        const blob = Buffer.from(`${prefix}${value}","more":"data"}`).toString(variant);
        expect(rr.string(blob)).toContain(REDACTED);
      }
    }
  });
  it('ignores very short values to avoid mangling output', () => {
    expect(new Redactor(['abc']).string('abcabc')).toBe('abcabc');
  });
});

describe('templates', () => {
  it('renders only secret placeholders', () => {
    expect(renderTemplate('Token {{secret.A}}', new Map([['A', 'xyz']]))).toBe('Token xyz');
  });
  it('schema rejects unknown placeholders and reserved headers', () => {
    const base = { kind: 'http', name: 'n', slug: 's', url: 'https://x.example', config: { policy: { rules: [] } } };
    expect(
      connectionInputSchema.safeParse({ ...base, config: { ...base.config, auth: { type: 'custom', headers: [{ name: 'X', value: '{{env.HOME}}' }] } } }).success,
    ).toBe(false);
    expect(
      connectionInputSchema.safeParse({ ...base, config: { ...base.config, auth: { type: 'custom', headers: [{ name: 'Host', value: 'a' }] } } }).success,
    ).toBe(false);
    expect(connectionInputSchema.safeParse({ ...base, url: 'https://user:pw@x.example', config: { ...base.config, auth: { type: 'none' } } }).success).toBe(false);
    expect(connectionInputSchema.safeParse({ ...base, slug: 'keynest', config: { ...base.config, auth: { type: 'none' } } }).success).toBe(false);
  });
});

describe('connection templates', () => {
  it.each(TEMPLATES.map((t) => [t.id, t] as const))('%s is a valid connection', (_id, tpl) => {
    const parsed = connectionInputSchema.safeParse({ kind: tpl.kind, name: tpl.name, slug: tpl.slug, url: tpl.url, config: tpl.config });
    expect(parsed.success, JSON.stringify(parsed.error?.issues)).toBe(true);
  });
  it('gives each template of a family a distinct id', () => {
    const jira = TEMPLATES.filter((t) => t.family === 'jira').map((t) => t.id);
    expect(jira.sort()).toEqual(['jira-cloud', 'jira-server']);
    const confluence = TEMPLATES.filter((t) => t.family === 'confluence').map((t) => t.id);
    expect(confluence.sort()).toEqual(['confluence-cloud', 'confluence-server']);
    const github = TEMPLATES.filter((t) => t.family === 'github').map((t) => t.id);
    expect(github.sort()).toEqual(['github-enterprise', 'github-rest']);
    const gitlab = TEMPLATES.filter((t) => t.family === 'gitlab').map((t) => t.id);
    expect(gitlab.sort()).toEqual(['gitlab-cloud', 'gitlab-self-managed']);
  });
  it.each([
    ['jira-server', 'GET', '/rest/agile/1.0/board/27/sprint'],
    ['jira-server', 'POST', '/rest/agile/1.0/sprint'],
    ['jira-server', 'PUT', '/rest/api/2/issue/PROJ-1'],
    ['jira-cloud', 'DELETE', '/rest/api/3/issue/ABC-1'],
    ['confluence-server', 'PUT', '/rest/api/content/123'],
    ['confluence-cloud', 'POST', '/api/v2/pages'],
    ['plane', 'PATCH', '/api/v1/workspaces/acme/projects/p1/work-items/i1/'],
    ['plane', 'DELETE', '/api/v1/workspaces/acme/projects/p1/work-items/i1/'],
    ['github-enterprise', 'POST', '/repos/o/r/pulls'],
    ['gitlab-cloud', 'GET', '/projects/42/repository/tree'],
    ['gitlab-cloud', 'POST', '/projects/42/merge_requests'],
    ['gitlab-self-managed', 'PUT', '/projects/42/issues/7'],
    ['gitlab-self-managed', 'DELETE', '/projects/42/repository/branches/feature'],
  ])('gives the %s template the whole API (%s %s)', (id, method, path) => {
    const tpl = TEMPLATES.find((t) => t.id === id)!;
    const policy = (tpl.config as { policy: Parameters<typeof isHttpAllowed>[0] }).policy;
    expect(isHttpAllowed(policy, method, path)).toBe(true);
  });
  it('denies everything when a connection is saved without rules', () => {
    const input = { kind: 'http', name: 'API', slug: 'api', url: 'https://api.example.com', config: { auth: { type: 'none' } } };
    const parsed = connectionInputSchema.parse(input) as { config: { policy: Parameters<typeof isHttpAllowed>[0] } };
    expect(parsed.config.policy.rules).toEqual([]);
    expect(isHttpAllowed(parsed.config.policy, 'GET', '/')).toBe(false);
    const empty = connectionInputSchema.parse({ ...input, config: { ...input.config, policy: { rules: [] } } }) as typeof parsed;
    expect(isHttpAllowed(empty.config.policy, 'GET', '/')).toBe(false);
  });
  it.each([
    // Endpoints that would hand the agent a credential of its own, or access for another account.
    ['jira-server', 'POST', '/rest/pat/latest/tokens'],
    ['jira-server', 'GET', '/rest/pat/latest/tokens'],
    ['jira-server', 'POST', '/rest/oauth2/latest/client'],
    ['jira-server', 'POST', '/rest/api/2/user'],
    ['jira-server', 'PUT', '/rest/api/2/myself/password'],
    ['jira-server', 'POST', '/rest/api/2/group/user'],
    ['jira-server', 'POST', '/rest/webhooks/1.0/webhook'],
    ['jira-cloud', 'POST', '/rest/api/3/user'],
    ['confluence-server', 'POST', '/rest/pat/latest/tokens'],
    ['confluence-server', 'POST', '/rest/api/admin/user'],
    ['confluence-cloud', 'POST', '/rest/webhooks/1.0/webhook'],
    ['github-rest', 'POST', '/user/keys'],
    ['github-rest', 'POST', '/repos/o/r/keys'],
    ['github-rest', 'PUT', '/repos/o/r/collaborators/someone'],
    ['github-rest', 'POST', '/repos/o/r/hooks'],
    ['github-rest', 'POST', '/repos/o/r/actions/runners/registration-token'],
    ['github-rest', 'POST', '/user/emails'],
    ['openai', 'POST', '/organization/admin_api_keys'],
    ['openai', 'POST', '/organization/projects/p/service_accounts'],
    ['plane', 'GET', '/api/users/api-tokens/'],
    ['github-enterprise', 'POST', '/repos/o/r/keys'],
    ['github-enterprise', 'POST', '/admin/users/someone/authorizations'],
    ['github-enterprise', 'POST', '/admin/users'],
    ['gitlab-cloud', 'POST', '/user/personal_access_tokens'],
    ['gitlab-cloud', 'GET', '/personal_access_tokens'],
    ['gitlab-cloud', 'POST', '/projects/42/access_tokens'],
    ['gitlab-cloud', 'POST', '/groups/7/deploy_tokens'],
    ['gitlab-cloud', 'POST', '/projects/42/deploy_keys'],
    ['gitlab-cloud', 'GET', '/projects/42/variables'],
    ['gitlab-cloud', 'POST', '/user/runners'],
    ['gitlab-cloud', 'POST', '/projects/42/triggers'],
    ['gitlab-cloud', 'POST', '/projects/42/members'],
    ['gitlab-cloud', 'POST', '/projects/42/hooks'],
    ['gitlab-cloud', 'POST', '/projects/42/remote_mirrors'],
    ['gitlab-cloud', 'POST', '/user/emails'],
    ['gitlab-self-managed', 'POST', '/users'],
    ['gitlab-self-managed', 'POST', '/users/5/impersonation_tokens'],
    ['gitlab-self-managed', 'POST', '/applications'],
    ['vercel-rest', 'POST', '/v3/user/tokens'],
    ['vercel-rest', 'GET', '/v6/user/tokens'],
    ['vercel-rest', 'DELETE', '/v3/user/tokens/tok_1'],
    ['vercel-rest', 'GET', '/v10/projects/web/env'],
    ['vercel-rest', 'GET', '/v1/projects/web/env/env_1'],
    ['vercel-rest', 'GET', '/v1/env'],
    ['vercel-rest', 'GET', '/v1/env/env_1'],
    ['vercel-rest', 'POST', '/v2/teams/team_1/members'],
    ['vercel-rest', 'POST', '/v1/access-groups'],
    ['vercel-rest', 'POST', '/v1/projects/web/members'],
    ['vercel-rest', 'POST', '/v1/webhooks'],
    ['vercel-rest', 'POST', '/v1/drains'],
    ['vercel-rest', 'PATCH', '/v1/projects/web/protection-bypass'],
    ['vercel-rest', 'POST', '/v1/projects/web/token'],
    ['vercel-rest', 'POST', '/v1/global-config/ecfg_1/token'],
    ['cloudflare-rest', 'POST', '/user/tokens'],
    ['cloudflare-rest', 'GET', '/user/tokens'],
    ['cloudflare-rest', 'PUT', '/user/tokens/t1/value'],
    ['cloudflare-rest', 'POST', '/accounts/a1/tokens'],
    ['cloudflare-rest', 'DELETE', '/accounts/a1/tokens/t1'],
    ['cloudflare-rest', 'POST', '/accounts/a1/members'],
    ['cloudflare-rest', 'POST', '/accounts/a1/access/service_tokens'],
    ['cloudflare-rest', 'GET', '/accounts/a1/access/service_tokens'],
    ['cloudflare-rest', 'POST', '/accounts/a1/access/apps/app1/policies'],
    ['cloudflare-rest', 'GET', '/accounts/a1/cfd_tunnel/tn1/token'],
    ['cloudflare-rest', 'POST', '/accounts/a1/r2/temp-access-credentials'],
    ['cloudflare-rest', 'POST', '/zones/z1/logpush/jobs'],
    ['cloudflare-rest', 'POST', '/accounts/a1/alerting/v3/destinations/webhooks'],
    ['netlify-rest', 'POST', '/oauth/tickets'],
    ['netlify-rest', 'POST', '/oauth/tickets/t1/exchange'],
    ['netlify-rest', 'POST', '/deploy_keys'],
    ['netlify-rest', 'GET', '/accounts/a1/env'],
    ['netlify-rest', 'GET', '/accounts/a1/env/API_KEY'],
    ['netlify-rest', 'GET', '/sites/s1/env'],
    ['netlify-rest', 'GET', '/accounts/a1/ai-gateway/token'],
    ['netlify-rest', 'POST', '/acme/members'],
    ['netlify-rest', 'PUT', '/acme/members/m1'],
    ['netlify-rest', 'POST', '/hooks'],
    ['netlify-rest', 'POST', '/sites/s1/build_hooks'],
    ['netlify-rest', 'PUT', '/dns_zones/z1/transfer'],
    ['supabase-management', 'GET', '/v1/projects/abc/api-keys'],
    ['supabase-management', 'POST', '/v1/projects/abc/api-keys'],
    ['supabase-management', 'PUT', '/v1/projects/abc/api-keys/legacy'],
    ['supabase-management', 'GET', '/v1/projects/abc/secrets'],
    ['supabase-management', 'GET', '/v1/projects/abc/config/auth'],
    ['supabase-management', 'POST', '/v1/projects/abc/config/auth/signing-keys'],
    ['supabase-management', 'POST', '/v1/oauth/token'],
    ['supabase-management', 'POST', '/v1/projects/abc/cli/login-role'],
    ['supabase-management', 'PUT', '/v1/projects/abc/jit-access'],
    ['supabase-management', 'POST', '/v1/projects/abc/network-restrictions/apply'],
    ['supabase-management', 'PUT', '/v1/projects/abc/ssl-enforcement'],
    ['supabase-management', 'POST', '/v1/projects/abc/database/webhooks/enable'],
    ['supabase-management', 'POST', '/v2/organizations/acme/invitations'],
    ['supabase-data', 'POST', '/auth/v1/admin/users'],
    ['supabase-data', 'POST', '/auth/v1/admin/generate_link'],
    ['supabase-data', 'GET', '/pg/meta'],
    ['railway-graphql', 'GET', '/graphql/v2'],
    ['railway-graphql', 'POST', '/graphql/internal'],
    ['railway-project', 'POST', '/'],
  ])('denies the %s template %s %s', (id, method, path) => {
    const tpl = TEMPLATES.find((t) => t.id === id)!;
    const policy = (tpl.config as { policy: Parameters<typeof isHttpAllowed>[0] }).policy;
    expect(isHttpAllowed(policy, method, path)).toBe(false);
  });
  it('keeps the everyday reads and writes allowed next to the deny rules', () => {
    const allowed = (id: string, method: string, path: string) =>
      isHttpAllowed((TEMPLATES.find((t) => t.id === id)!.config as { policy: Parameters<typeof isHttpAllowed>[0] }).policy, method, path);
    expect(allowed('jira-server', 'GET', '/rest/api/2/myself')).toBe(true);
    expect(allowed('jira-server', 'GET', '/rest/api/2/user/search')).toBe(true);
    expect(allowed('jira-server', 'POST', '/rest/api/2/issueLink')).toBe(true);
    expect(allowed('github-rest', 'GET', '/repos/o/r/hooks')).toBe(true);
    expect(allowed('openai', 'POST', '/responses')).toBe(true);
    expect(allowed('gitlab-cloud', 'GET', '/user')).toBe(true);
    expect(allowed('gitlab-cloud', 'GET', '/projects/42/members')).toBe(true);
    expect(allowed('gitlab-cloud', 'GET', '/projects/42/hooks')).toBe(true);
    expect(allowed('gitlab-self-managed', 'GET', '/users/5')).toBe(true);
    expect(allowed('github-enterprise', 'GET', '/user')).toBe(true);
    expect(allowed('vercel-rest', 'GET', '/v2/user')).toBe(true);
    expect(allowed('vercel-rest', 'GET', '/v9/projects')).toBe(true);
    expect(allowed('vercel-rest', 'POST', '/v13/deployments')).toBe(true);
    expect(allowed('vercel-rest', 'GET', '/v3/teams/team_1/members')).toBe(true);
    expect(allowed('vercel-rest', 'GET', '/v1/webhooks')).toBe(true);
    expect(allowed('vercel-ai-gateway', 'POST', '/chat/completions')).toBe(true);
    expect(allowed('cloudflare-rest', 'GET', '/user/tokens/verify')).toBe(true);
    expect(allowed('cloudflare-rest', 'GET', '/accounts/a1/tokens/verify')).toBe(true);
    expect(allowed('cloudflare-rest', 'GET', '/user')).toBe(true);
    expect(allowed('cloudflare-rest', 'GET', '/zones')).toBe(true);
    expect(allowed('cloudflare-rest', 'POST', '/zones/z1/dns_records')).toBe(true);
    expect(allowed('cloudflare-rest', 'PUT', '/accounts/a1/workers/scripts/api')).toBe(true);
    expect(allowed('cloudflare-rest', 'GET', '/accounts/a1/members')).toBe(true);
    expect(allowed('netlify-rest', 'GET', '/user')).toBe(true);
    expect(allowed('netlify-rest', 'GET', '/sites')).toBe(true);
    expect(allowed('netlify-rest', 'POST', '/sites/s1/deploys')).toBe(true);
    expect(allowed('netlify-rest', 'POST', '/sites/s1/builds')).toBe(true);
    expect(allowed('netlify-rest', 'GET', '/acme/members')).toBe(true);
    expect(allowed('netlify-rest', 'GET', '/hooks')).toBe(true);
    expect(allowed('supabase-management', 'GET', '/v1/profile')).toBe(true);
    expect(allowed('supabase-management', 'GET', '/v1/projects')).toBe(true);
    expect(allowed('supabase-management', 'POST', '/v1/projects/abc/database/query')).toBe(true);
    expect(allowed('supabase-management', 'POST', '/v1/projects/abc/functions/deploy')).toBe(true);
    expect(allowed('supabase-management', 'GET', '/v1/organizations/acme/members')).toBe(true);
    expect(allowed('supabase-data', 'GET', '/rest/v1/todos')).toBe(true);
    expect(allowed('supabase-data', 'PATCH', '/rest/v1/todos')).toBe(true);
    expect(allowed('supabase-data', 'POST', '/storage/v1/object/avatars/a.png')).toBe(true);
    expect(allowed('supabase-data', 'POST', '/functions/v1/hello')).toBe(true);
    expect(allowed('supabase-data', 'GET', '/auth/v1/admin/users')).toBe(true);
    expect(allowed('railway-graphql', 'POST', '/graphql/v2')).toBe(true);
    expect(allowed('railway-project', 'POST', '/graphql/v2')).toBe(true);
  });
  it('gives the GitHub template the whole API too', () => {
    const tpl = TEMPLATES.find((t) => t.id === 'github-rest')!;
    const policy = (tpl.config as { policy: Parameters<typeof isHttpAllowed>[0] }).policy;
    expect(isHttpAllowed(policy, 'GET', '/repos/o/r/issues')).toBe(true);
    expect(isHttpAllowed(policy, 'POST', '/repos/o/r/issues')).toBe(true);
  });
});

describe('network guard', () => {
  it.each(['169.254.169.254', 'fe80::1', '::ffff:169.254.169.254', '224.0.0.1'])('always blocks %s', (ip) => {
    expect(isAddressBlocked(ip, true)).toBe(true);
  });
  it.each(['127.0.0.1', '10.1.2.3', '192.168.1.1', '::1', 'fd12::1', '::ffff:127.0.0.1', '::ffff:7f00:1'])('blocks private %s unless allowed', (ip) => {
    expect(isAddressBlocked(ip, false)).toBe(true);
    expect(isAddressBlocked(ip, true)).toBe(false);
  });
  it('allows public addresses', () => {
    expect(isAddressBlocked('140.82.112.3', false)).toBe(false);
    expect(isAddressBlocked('2606:4700::1111', false)).toBe(false);
  });
});

describe('ip allowlist', () => {
  it('matches CIDRs including IPv4-mapped addresses', () => {
    const list = buildAllowList(['10.0.0.0/8', '192.168.1.5']);
    expect(ipAllowed(list, '10.2.3.4')).toBe(true);
    expect(ipAllowed(list, '::ffff:10.2.3.4')).toBe(true);
    expect(ipAllowed(list, '192.168.1.6')).toBe(false);
    expect(ipAllowed(null, '1.2.3.4')).toBe(true);
  });
});

describe('audit sink', () => {
  it('mirrors each entry with its chain hash and survives a failing sink', async () => {
    const { Store } = await import('../src/db/store.js');
    const { AuditLog } = await import('../src/services/audit.js');
    const lines: string[] = [];
    const store = new Store(':memory:');
    const log = new AuditLog(store, (line) => lines.push(line));
    log.record({ actorType: 'system', action: 'a.one', outcome: 'success' });
    log.record({ actorType: 'user', actorName: 'root', action: 'a.two', outcome: 'denied', detail: { why: 'x' } });
    const [first, second] = lines.map((l) => JSON.parse(l) as Record<string, unknown>);
    expect(first).toMatchObject({ type: 'keynest.audit', action: 'a.one' });
    expect(second).toMatchObject({ action: 'a.two', prev_hash: first!.hash, detail: { why: 'x' } });
    const rows = log.list({});
    expect(rows[0]!.hash).toBe(second!.hash);

    const broken = new AuditLog(store, () => {
      throw new Error('disk full');
    });
    expect(() => broken.record({ actorType: 'system', action: 'a.three', outcome: 'success' })).not.toThrow();
    expect((await broken.verify()).ok).toBe(true);
    store.close();
  });
});

describe('unencrypted transport', () => {
  it('treats only http:// to another host as unencrypted', () => {
    for (const url of ['http://localhost:9443', 'http://api.localhost', 'http://127.0.0.1', 'http://127.5.6.7:80', 'http://[::1]:8080', 'http://[::ffff:127.0.0.1]/']) {
      expect(isLoopbackUrl(new URL(url))).toBe(true);
      expect(isUnencryptedUrl(url)).toBe(false);
    }
    for (const url of ['http://jira.example.com', 'http://10.0.0.5', 'http://192.168.1.2:8080', 'http://[fd00::1]/', 'http://localhost.example.com']) {
      expect(isUnencryptedUrl(url)).toBe(true);
    }
    expect(isUnencryptedUrl('https://jira.example.com')).toBe(false);
    expect(isUnencryptedUrl('not a url')).toBe(false);
  });

  it('accepts discovered http endpoints only on loopback or with the opt-in', () => {
    expect(() => assertEndpoint('http://10.0.0.5/token', 'token endpoint', false)).toThrow('HTTPS');
    expect(assertEndpoint('http://127.0.0.1:4000/token', 'token endpoint', false)).toBe('http://127.0.0.1:4000/token');
    expect(assertEndpoint('http://10.0.0.5/token', 'token endpoint', true)).toBe('http://10.0.0.5/token');
  });

  it('lists every URL a connection sends its credential to over plain HTTP', () => {
    const settings = { allowPrivateNetwork: true, allowInsecureHttp: false, timeoutMs: 1000, maxResponseBytes: 1024 };
    const policy = { rules: [] };
    expect(
      unencryptedUrls({
        url: 'https://gitlab.example.com/api/v4',
        config: { auth: { type: 'bearer', secret: 'T' }, policy, settings, git: { enabled: true, push: false, url: 'http://gitlab.example.com', repos: ['**'], username: 'oauth2' } },
      }),
    ).toEqual(['http://gitlab.example.com']);
    // A git URL that is not used does not count.
    expect(
      unencryptedUrls({
        url: 'https://gitlab.example.com/api/v4',
        config: { auth: { type: 'bearer', secret: 'T' }, policy, settings, git: { enabled: false, push: false, url: 'http://gitlab.example.com', repos: ['**'], username: 'oauth2' } },
      }),
    ).toEqual([]);
  });

  it('migration 8 keeps connections that already use plain HTTP working', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'keynest-mig-'));
    const file = path.join(dir, 'k.db');
    const old = new DatabaseSync(file);
    for (const sql of MIGRATIONS.slice(0, 7)) old.exec(sql);
    old.exec('PRAGMA user_version = 7');
    old.prepare("INSERT INTO projects (id, slug, name, dek_wrapped, created_at, updated_at) VALUES ('p', 'p', 'P', x'00', 0, 0)").run();
    const insert = old.prepare("INSERT INTO connections (id, project_id, slug, name, kind, url, config, created_at, updated_at) VALUES (?, 'p', ?, ?, 'http', ?, ?, 0, 0)");
    const cfg = (auth: unknown, extra: Record<string, unknown> = {}) =>
      JSON.stringify({ auth, policy: { rules: [] }, settings: { allowPrivateNetwork: true, timeoutMs: 30000, maxResponseBytes: 1024 }, ...extra });
    insert.run('a', 'a', 'a', 'http://jira.lan', cfg({ type: 'bearer', secret: 'T' }));
    insert.run('b', 'b', 'b', 'https://jira.lan', cfg({ type: 'bearer', secret: 'T' }));
    insert.run('c', 'c', 'c', 'http://jira.lan', cfg({ type: 'none' }));
    insert.run('d', 'd', 'd', 'https://gl.lan/api/v4', cfg({ type: 'bearer', secret: 'T' }, { git: { enabled: true, url: 'HTTP://gl.lan' } }));
    insert.run('e', 'e', 'e', 'https://api.lan', cfg({ type: 'oauth2_client_credentials', tokenUrl: 'http://auth.lan/t', clientId: 'i', clientSecret: 's' }));
    insert.run('f', 'f', 'f', 'http://jira.lan', JSON.stringify({ auth: { type: 'bearer', secret: 'T' }, policy: { rules: [] } }));
    old.close();

    const store = new Store(file);
    const flags = Object.fromEntries(
      store.all<{ id: string; config: string }>('SELECT id, config FROM connections ORDER BY id').map((r) => [r.id, (JSON.parse(r.config) as { settings?: { allowInsecureHttp?: boolean } }).settings?.allowInsecureHttp ?? false]),
    );
    expect(flags).toEqual({ a: true, b: false, c: false, d: true, e: true, f: true });
    store.close();
    fs.rmSync(dir, { recursive: true, force: true });
  });
});
