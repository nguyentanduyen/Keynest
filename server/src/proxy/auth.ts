import { sha256Hex } from '../crypto/random.js';
import { referencedSecrets, TEMPLATE_RE, type AuthConfig } from '../services/connections.js';
import type { OAuthGrantService } from '../services/oauthGrants.js';
import type { Vault } from '../services/vault.js';
import { guardedFetch } from './netguard.js';
import { Redactor } from './redact.js';

/** What a connection's auth configuration resolves to for one upstream request. */
export interface ResolvedAuth {
  headers: Record<string, string>;
  query: Array<[string, string]>;
  /** Every sensitive value involved, for response redaction. */
  sensitive: string[];
  redactor: Redactor;
}

/**
 * Renders an admin-defined template. Agent input never reaches this function:
 * it only ever sees templates stored in the connection configuration.
 */
export function renderTemplate(template: string, values: Map<string, string>): string {
  return template.replace(TEMPLATE_RE, (_, name: string) => {
    const value = values.get(name);
    if (value === undefined) throw new Error(`Secret "${name}" is not available`);
    return value;
  });
}

interface CachedToken {
  accessToken: string;
  expiresAt: number;
}

/** Caches OAuth2 client-credentials access tokens in memory (never persisted). */
export class OAuthTokenCache {
  private readonly tokens = new Map<string, CachedToken>();
  private readonly inflight = new Map<string, Promise<CachedToken>>();

  clear(): void {
    this.tokens.clear();
  }

  invalidate(cacheKeyPrefix: string): void {
    for (const key of this.tokens.keys()) if (key.startsWith(cacheKeyPrefix)) this.tokens.delete(key);
  }

  async get(key: string, fetcher: () => Promise<CachedToken>): Promise<string> {
    const cached = this.tokens.get(key);
    if (cached && cached.expiresAt - 60_000 > Date.now()) return cached.accessToken;
    let pending = this.inflight.get(key);
    if (!pending) {
      pending = fetcher().finally(() => this.inflight.delete(key));
      this.inflight.set(key, pending);
    }
    const token = await pending;
    this.tokens.set(key, token);
    return token.accessToken;
  }
}

export interface AuthContext {
  vault: Vault;
  oauth: OAuthTokenCache;
  grants: OAuthGrantService;
  projectId: string;
  connectionId: string;
  connectionUrl: string;
  allowPrivateNetwork: boolean;
  timeoutMs: number;
}

export async function resolveAuth(auth: AuthConfig, ctx: AuthContext): Promise<ResolvedAuth> {
  const values = ctx.vault.resolve(ctx.projectId, referencedSecrets(auth));
  const sensitive = [...values.values()];
  const headers: Record<string, string> = {};
  const query: Array<[string, string]> = [];

  switch (auth.type) {
    case 'none':
      break;
    case 'bearer':
      headers['authorization'] = `Bearer ${values.get(auth.secret)!}`;
      break;
    case 'basic': {
      const encoded = Buffer.from(`${renderTemplate(auth.username, values)}:${renderTemplate(auth.password, values)}`, 'utf8').toString('base64');
      headers['authorization'] = `Basic ${encoded}`;
      sensitive.push(encoded);
      break;
    }
    case 'custom':
      for (const h of auth.headers) headers[h.name.toLowerCase()] = renderTemplate(h.value, values);
      for (const q of auth.query) query.push([q.name, renderTemplate(q.value, values)]);
      break;
    case 'oauth2_client_credentials': {
      const clientId = renderTemplate(auth.clientId, values);
      const clientSecret = renderTemplate(auth.clientSecret, values);
      const cacheKey = `${ctx.connectionId}:${sha256Hex(JSON.stringify([auth.tokenUrl, clientId, clientSecret, auth.scope, auth.audience]))}`;
      const accessToken = await ctx.oauth.get(cacheKey, () =>
        fetchClientCredentialsToken(auth, clientId, clientSecret, ctx.allowPrivateNetwork, ctx.timeoutMs),
      );
      headers['authorization'] = `Bearer ${accessToken}`;
      sensitive.push(accessToken);
      if (auth.clientAuth === 'basic') sensitive.push(Buffer.from(`${clientId}:${clientSecret}`).toString('base64'));
      break;
    }
    case 'oauth2_authorization_code': {
      const grant = await ctx.grants.accessToken({
        projectId: ctx.projectId,
        connectionId: ctx.connectionId,
        connectionUrl: ctx.connectionUrl,
        auth,
        allowPrivateNetwork: ctx.allowPrivateNetwork,
        timeoutMs: ctx.timeoutMs,
      });
      headers['authorization'] = `Bearer ${grant.token}`;
      sensitive.push(...grant.sensitive);
      break;
    }
  }
  return { headers, query, sensitive, redactor: new Redactor(sensitive) };
}

async function fetchClientCredentialsToken(
  auth: Extract<AuthConfig, { type: 'oauth2_client_credentials' }>,
  clientId: string,
  clientSecret: string,
  allowPrivate: boolean,
  timeoutMs: number,
): Promise<CachedToken> {
  const body = new URLSearchParams({ grant_type: 'client_credentials' });
  if (auth.scope) body.set('scope', auth.scope);
  if (auth.audience) body.set('audience', auth.audience);
  const headers: Record<string, string> = {
    'content-type': 'application/x-www-form-urlencoded',
    accept: 'application/json',
  };
  if (auth.clientAuth === 'basic') {
    headers['authorization'] = `Basic ${Buffer.from(`${encodeURIComponent(clientId)}:${encodeURIComponent(clientSecret)}`).toString('base64')}`;
  } else {
    body.set('client_id', clientId);
    body.set('client_secret', clientSecret);
  }
  const res = await guardedFetch(allowPrivate, timeoutMs)(auth.tokenUrl, { method: 'POST', headers, body: body.toString() });
  if (!res.ok) {
    // Do not echo the token endpoint's body: it may contain the submitted credentials.
    throw new Error(`OAuth2 token endpoint returned HTTP ${res.status}`);
  }
  const json = (await res.json()) as { access_token?: unknown; expires_in?: unknown };
  if (typeof json.access_token !== 'string' || !json.access_token) throw new Error('OAuth2 token endpoint returned no access_token');
  const expiresIn = typeof json.expires_in === 'number' && json.expires_in > 0 ? json.expires_in : 3600;
  return { accessToken: json.access_token, expiresAt: Date.now() + expiresIn * 1000 };
}
