/**
 * OAuth 2.1 authorization-code protocol pieces used to connect a connection on the
 * admin's behalf: discovery (MCP authorization: RFC 9728 protected resource metadata,
 * RFC 8414 / OIDC authorization server metadata), dynamic client registration
 * (RFC 7591), PKCE (RFC 7636) and token requests with resource indicators (RFC 8707).
 *
 * Every request goes through the network guard of the connection. Error bodies from
 * the authorization server are never echoed: they may contain submitted credentials.
 */
import { createHash, randomBytes } from 'node:crypto';
import type { FetchLike } from '@modelcontextprotocol/sdk/shared/transport.js';
import { isLoopbackUrl } from './netguard.js';

const MAX_JSON_BYTES = 256 * 1024;

export interface AuthServerMetadata {
  issuer: string | null;
  authorizationEndpoint: string;
  tokenEndpoint: string;
  registrationEndpoint: string | null;
  /** RFC 9207: the server returns `iss` in the redirect, which must then match. */
  issParameterSupported: boolean;
}

export interface Discovery {
  /** RFC 8707 resource indicator to request tokens for, when the server names one. */
  resource: string | null;
  scope: string | null;
  metadata: AuthServerMetadata;
}

export interface ClientCredentials {
  clientId: string;
  clientSecret?: string;
  /** How the secret is sent to the token endpoint. */
  auth: 'basic' | 'body' | 'none';
}

export interface TokenSet {
  accessToken: string;
  refreshToken: string | null;
  expiresAt: number | null;
  scope: string | null;
}

/** The token endpoint answered with an OAuth error (RFC 6749 §5.2). */
export class OAuthTokenError extends Error {
  constructor(
    readonly status: number,
    readonly code: string | null,
  ) {
    super(`Token endpoint returned HTTP ${status}${code ? ` (${code})` : ''}`);
  }

  /** The grant itself is dead: an administrator has to sign in again. */
  get needsReauth(): boolean {
    return this.code === 'invalid_grant' || this.code === 'invalid_client' || this.code === 'unauthorized_client';
  }
}

// ------------------------------------------------------------------- PKCE

export function pkcePair(): { verifier: string; challenge: string } {
  const verifier = randomBytes(32).toString('base64url'); // 43 unreserved characters
  const challenge = createHash('sha256').update(verifier).digest('base64url');
  return { verifier, challenge };
}

// -------------------------------------------------------------- discovery

/**
 * Endpoints discovered from a server the admin pointed at are only trusted if they
 * use HTTPS. Plain HTTP is accepted on this machine (loopback) and, elsewhere, only
 * when the connection explicitly allows unencrypted HTTP. Allowing private networks
 * is a different decision and does not allow HTTP.
 */
export function assertEndpoint(value: unknown, label: string, allowInsecure: boolean): string {
  if (typeof value !== 'string') throw new Error(`Authorization server metadata has no ${label}`);
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    throw new Error(`Invalid ${label} in authorization server metadata`);
  }
  if (url.protocol !== 'https:' && !(url.protocol === 'http:' && (allowInsecure || isLoopbackUrl(url)))) {
    throw new Error(`The ${label} must use HTTPS (${url.origin}); allow unencrypted HTTP on the connection to accept it`);
  }
  if (url.username || url.password || url.hash) throw new Error(`Invalid ${label} in authorization server metadata`);
  return url.href;
}

async function readJson(res: Response): Promise<Record<string, unknown> | null> {
  const type = res.headers.get('content-type') ?? '';
  if (!type.includes('json')) return null;
  const text = await res.text();
  if (text.length > MAX_JSON_BYTES) throw new Error('Authorization metadata is too large');
  try {
    const json = JSON.parse(text) as unknown;
    return json && typeof json === 'object' && !Array.isArray(json) ? (json as Record<string, unknown>) : null;
  } catch {
    return null;
  }
}

async function getJson(fetcher: FetchLike, url: string): Promise<Record<string, unknown> | null> {
  const res = await fetcher(url, { method: 'GET', headers: { accept: 'application/json' } });
  if (res.status !== 200) {
    await res.body?.cancel().catch(() => undefined);
    return null;
  }
  return readJson(res);
}

function wellKnown(base: URL, name: string): string[] {
  const path = base.pathname.replace(/\/+$/, '');
  const urls = path ? [`${base.origin}/.well-known/${name}${path}`] : [];
  urls.push(`${base.origin}/.well-known/${name}`);
  return urls;
}

function authParam(header: string | null, name: string): string | null {
  if (!header) return null;
  const match = new RegExp(`${name}="([^"]*)"`, 'i').exec(header);
  return match ? match[1]! : null;
}

/**
 * Finds the authorization server for a resource (an MCP server or HTTP API):
 *   1. an unauthenticated request → 401 with `WWW-Authenticate: Bearer resource_metadata=…`
 *   2. otherwise /.well-known/oauth-protected-resource[/path]
 *   3. the authorization server's /.well-known/oauth-authorization-server or
 *      openid-configuration (path-aware, RFC 8414 §3.1)
 *   4. servers without metadata (MCP 2025-03-26): /authorize, /token, /register on the origin.
 */
export async function discover(resourceUrl: string, fetcher: FetchLike, allowInsecure: boolean): Promise<Discovery> {
  const resource = new URL(resourceUrl);
  let prm: Record<string, unknown> | null = null;
  let challengeScope: string | null = null;

  const probe = await fetcher(resource.href, { method: 'GET', headers: { accept: 'application/json, text/event-stream' } }).catch(() => null);
  if (probe) {
    const header = probe.headers.get('www-authenticate');
    await probe.body?.cancel().catch(() => undefined);
    if (probe.status === 401) {
      challengeScope = authParam(header, 'scope');
      const metadataUrl = authParam(header, 'resource_metadata');
      if (metadataUrl) {
        const url = new URL(metadataUrl, resource);
        if (url.origin !== resource.origin) throw new Error('Protected resource metadata must be on the server\'s own origin');
        prm = await getJson(fetcher, url.href);
      }
    }
  }
  if (!prm) {
    for (const url of wellKnown(resource, 'oauth-protected-resource')) {
      prm = await getJson(fetcher, url);
      if (prm) break;
    }
  }

  let advertisedResource: string | null = null;
  let issuerUrl = new URL(resource.origin);
  let scope = challengeScope;
  if (prm) {
    if (typeof prm.resource === 'string') {
      const named = new URL(prm.resource);
      if (named.origin !== resource.origin) throw new Error('Protected resource metadata names a different server');
      advertisedResource = named.href;
    }
    const servers = Array.isArray(prm.authorization_servers) ? prm.authorization_servers : [];
    if (typeof servers[0] !== 'string') throw new Error('Protected resource metadata lists no authorization server');
    issuerUrl = new URL(assertEndpoint(servers[0], 'authorization server', allowInsecure));
    if (!scope && Array.isArray(prm.scopes_supported)) scope = prm.scopes_supported.filter((s) => typeof s === 'string').join(' ') || null;
  }

  const candidates = [
    ...wellKnown(issuerUrl, 'oauth-authorization-server'),
    ...wellKnown(issuerUrl, 'openid-configuration'),
  ];
  const issuerPath = issuerUrl.pathname.replace(/\/+$/, '');
  if (issuerPath) candidates.push(`${issuerUrl.origin}${issuerPath}/.well-known/openid-configuration`);
  let asm: Record<string, unknown> | null = null;
  for (const url of [...new Set(candidates)]) {
    asm = await getJson(fetcher, url);
    if (asm) break;
  }

  if (!asm) {
    if (prm) throw new Error(`No authorization server metadata found for ${issuerUrl.origin}`);
    // Legacy MCP servers acting as their own authorization server.
    return {
      resource: null,
      scope,
      metadata: {
        issuer: null,
        authorizationEndpoint: `${resource.origin}/authorize`,
        tokenEndpoint: `${resource.origin}/token`,
        registrationEndpoint: `${resource.origin}/register`,
        issParameterSupported: false,
      },
    };
  }

  let issuer: string | null = null;
  if (typeof asm.issuer === 'string') {
    // Guard against mix-up: metadata must describe the server it was fetched from.
    if (new URL(asm.issuer).origin !== issuerUrl.origin) throw new Error('Authorization server metadata has a mismatched issuer');
    issuer = asm.issuer;
  }
  const methods = asm.code_challenge_methods_supported;
  if (Array.isArray(methods) && !methods.includes('S256')) throw new Error('The authorization server does not support PKCE (S256)');
  return {
    resource: advertisedResource,
    scope,
    metadata: {
      issuer,
      authorizationEndpoint: assertEndpoint(asm.authorization_endpoint, 'authorization endpoint', allowInsecure),
      tokenEndpoint: assertEndpoint(asm.token_endpoint, 'token endpoint', allowInsecure),
      registrationEndpoint: asm.registration_endpoint ? assertEndpoint(asm.registration_endpoint, 'registration endpoint', allowInsecure) : null,
      issParameterSupported: asm.authorization_response_iss_parameter_supported === true,
    },
  };
}

// ------------------------------------------------------------ registration

export async function registerClient(fetcher: FetchLike, registrationEndpoint: string, redirectUri: string): Promise<ClientCredentials> {
  const res = await fetcher(registrationEndpoint, {
    method: 'POST',
    headers: { 'content-type': 'application/json', accept: 'application/json' },
    body: JSON.stringify({
      client_name: 'Keynest',
      redirect_uris: [redirectUri],
      grant_types: ['authorization_code', 'refresh_token'],
      response_types: ['code'],
      token_endpoint_auth_method: 'none',
    }),
  });
  if (res.status !== 200 && res.status !== 201) {
    await res.body?.cancel().catch(() => undefined);
    throw new Error(`Client registration failed with HTTP ${res.status}`);
  }
  const json = await readJson(res);
  if (!json || typeof json.client_id !== 'string' || !json.client_id) throw new Error('Client registration returned no client_id');
  const secret = typeof json.client_secret === 'string' && json.client_secret ? json.client_secret : undefined;
  const method = json.token_endpoint_auth_method;
  return {
    clientId: json.client_id,
    clientSecret: secret,
    auth: !secret || method === 'none' ? 'none' : method === 'client_secret_post' ? 'body' : 'basic',
  };
}

// ------------------------------------------------------------------ tokens

export function authorizationUrl(
  endpoint: string,
  params: { clientId: string; redirectUri: string; state: string; challenge: string; scope: string | null; resource: string | null },
): string {
  const url = new URL(endpoint);
  url.searchParams.set('response_type', 'code');
  url.searchParams.set('client_id', params.clientId);
  url.searchParams.set('redirect_uri', params.redirectUri);
  url.searchParams.set('state', params.state);
  url.searchParams.set('code_challenge', params.challenge);
  url.searchParams.set('code_challenge_method', 'S256');
  if (params.scope) url.searchParams.set('scope', params.scope);
  if (params.resource) url.searchParams.set('resource', params.resource);
  return url.href;
}

export async function requestToken(
  fetcher: FetchLike,
  tokenEndpoint: string,
  params: Record<string, string | null | undefined>,
  client: ClientCredentials,
): Promise<TokenSet> {
  const body = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) if (v) body.set(k, v);
  const headers: Record<string, string> = { 'content-type': 'application/x-www-form-urlencoded', accept: 'application/json' };
  if (client.auth === 'basic' && client.clientSecret !== undefined) {
    headers['authorization'] = `Basic ${Buffer.from(`${encodeURIComponent(client.clientId)}:${encodeURIComponent(client.clientSecret)}`).toString('base64')}`;
  } else {
    body.set('client_id', client.clientId);
    if (client.auth === 'body' && client.clientSecret !== undefined) body.set('client_secret', client.clientSecret);
  }
  const res = await fetcher(tokenEndpoint, { method: 'POST', headers, body: body.toString() });
  const json = await readJson(res).catch(() => null);
  if (res.status !== 200) {
    const code = json && typeof json.error === 'string' && /^[a-z_]{1,64}$/.test(json.error) ? json.error : null;
    throw new OAuthTokenError(res.status, code);
  }
  if (!json || typeof json.access_token !== 'string' || !json.access_token) throw new Error('Token endpoint returned no access_token');
  if (typeof json.token_type === 'string' && json.token_type.toLowerCase() !== 'bearer') {
    throw new Error(`Unsupported token type "${json.token_type.slice(0, 20)}"`);
  }
  const expiresIn = typeof json.expires_in === 'number' ? json.expires_in : Number(json.expires_in);
  return {
    accessToken: json.access_token,
    refreshToken: typeof json.refresh_token === 'string' && json.refresh_token ? json.refresh_token : null,
    expiresAt: Number.isFinite(expiresIn) && expiresIn > 0 ? Date.now() + expiresIn * 1000 : null,
    scope: typeof json.scope === 'string' ? json.scope : null,
  };
}
