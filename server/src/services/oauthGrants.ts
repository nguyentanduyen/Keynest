import { randomToken } from '../crypto/random.js';
import type { Store } from '../db/store.js';
import { guardedFetch } from '../proxy/netguard.js';
import {
  authorizationUrl,
  discover,
  OAuthTokenError,
  pkcePair,
  registerClient,
  requestToken,
  type ClientCredentials,
  type TokenSet,
} from '../proxy/oauthFlow.js';
import { badRequest, HttpError } from '../util/errors.js';
import type { AuditLog } from './audit.js';
import { TEMPLATE_RE, type AuthConfig, type Connection } from './connections.js';
import type { Vault } from './vault.js';

type AuthCodeConfig = Extract<AuthConfig, { type: 'oauth2_authorization_code' }>;

const STATE_TTL_MS = 10 * 60_000;
const MAX_PENDING = 200;
const REFRESH_MARGIN_MS = 60_000;

/** What an agent call needs from a connection to get its OAuth access token. */
export interface GrantTarget {
  projectId: string;
  connectionId: string;
  connectionUrl: string;
  auth: AuthCodeConfig;
  allowPrivateNetwork: boolean;
  timeoutMs: number;
}

/** Shown to admins. Never contains token material. */
export interface OAuthStatus {
  state: 'not_connected' | 'connected' | 'reauth_required';
  expiresAt: number | null;
  refreshable: boolean;
  scope: string | null;
  issuer: string | null;
  error: string | null;
  connectedBy: string | null;
  connectedAt: number | null;
  refreshedAt: number | null;
}

/** The encrypted part of a grant. */
interface GrantSecret {
  /** Client registered by Keynest (RFC 7591); absent when the admin configured one. */
  registered?: ClientCredentials & { registrationEndpoint: string; redirectUri: string };
  tokens?: TokenSet;
  /** Where the tokens may be sent and refreshed: fixed at sign-in time. */
  binding?: { origin: string; tokenEndpoint: string; resource: string | null; scope: string | null };
}

interface GrantRow {
  connection_id: string;
  project_id: string;
  ciphertext: Uint8Array;
  status: string;
  expires_at: number | null;
  refreshable: number;
  scope: string | null;
  issuer: string | null;
  error: string | null;
  connected_by: string | null;
  connected_at: number | null;
  refreshed_at: number | null;
}

interface Pending {
  projectId: string;
  connectionId: string;
  user: { id: string; username: string };
  verifier: string;
  redirectUri: string;
  tokenEndpoint: string;
  issuer: string | null;
  issRequired: boolean;
  client: ClientCredentials;
  resource: string | null;
  scope: string | null;
  origin: string;
  expiresAt: number;
}

export interface CallbackResult {
  projectId: string;
  connectionId: string;
  user: { id: string; username: string };
  ok: boolean;
  /** Short, safe error code for the UI and the audit log. */
  error?: string;
}

/** Raised when a connection has no usable grant: an administrator must sign in. */
export class ReauthRequiredError extends Error {}

const grantAad = (projectId: string, connectionId: string) => `keynest:oauth:${projectId}:${connectionId}`;

function render(template: string, values: Map<string, string>): string {
  return template.replace(TEMPLATE_RE, (_, name: string) => {
    const value = values.get(name);
    if (value === undefined) throw new Error(`Secret "${name}" is not available`);
    return value;
  });
}

/**
 * OAuth 2.1 authorization-code grants for connections ("sign in with …"): an admin signs
 * in once in the browser, Keynest keeps the access and refresh tokens encrypted and uses
 * them for agent calls. Agents never see them.
 */
export class OAuthGrantService {
  private readonly pending = new Map<string, Pending>();
  private readonly refreshing = new Map<string, Promise<TokenSet>>();

  constructor(
    private readonly store: Store,
    private readonly vault: Vault,
    private readonly audit: AuditLog,
  ) {}

  /** Forget in-progress sign-ins (e.g. when the vault is sealed). */
  clearPending(): void {
    this.pending.clear();
  }

  status(conn: Connection): OAuthStatus | null {
    if (conn.config.auth.type !== 'oauth2_authorization_code') return null;
    const row = this.row(conn.id);
    if (!row || row.status === 'pending') {
      return { state: 'not_connected', expiresAt: null, refreshable: false, scope: null, issuer: null, error: null, connectedBy: null, connectedAt: null, refreshedAt: null };
    }
    return {
      state: row.status === 'connected' ? 'connected' : 'reauth_required',
      expiresAt: row.expires_at,
      refreshable: row.refreshable === 1,
      scope: row.scope,
      issuer: row.issuer,
      error: row.error,
      connectedBy: row.connected_by,
      connectedAt: row.connected_at,
      refreshedAt: row.refreshed_at,
    };
  }

  /** Begins sign-in: returns the authorization URL to send the admin's browser to. */
  async start(conn: Connection, user: { id: string; username: string }, redirectUri: string): Promise<{ authorizeUrl: string; issuer: string | null }> {
    const auth = conn.config.auth;
    if (auth.type !== 'oauth2_authorization_code') throw badRequest('This connection does not use OAuth sign-in');
    const settings = conn.config.settings;
    const fetcher = guardedFetch(settings.allowPrivateNetwork, settings.timeoutMs);

    let endpoints: { authorizationEndpoint: string; tokenEndpoint: string; registrationEndpoint: string | null; issuer: string | null; issParameterSupported: boolean };
    let discovered: { resource: string | null; scope: string | null } = { resource: null, scope: null };
    try {
      if (auth.authorizationUrl && auth.tokenUrl) {
        endpoints = { authorizationEndpoint: auth.authorizationUrl, tokenEndpoint: auth.tokenUrl, registrationEndpoint: null, issuer: null, issParameterSupported: false };
      } else {
        const d = await discover(conn.url, fetcher, settings.allowPrivateNetwork);
        endpoints = d.metadata;
        discovered = { resource: d.resource, scope: d.scope };
      }
    } catch (err) {
      throw badRequest(`Could not discover the authorization server: ${(err as Error).message}`);
    }

    const client = await this.clientFor(conn, auth, endpoints.registrationEndpoint, redirectUri, fetcher);
    const resource = auth.resource ?? discovered.resource ?? (conn.kind === 'mcp' ? conn.url : null);
    const scope = auth.scope ?? discovered.scope;
    const { verifier, challenge } = pkcePair();
    const state = randomToken(32);
    this.prunePending();
    this.pending.set(state, {
      projectId: conn.projectId,
      connectionId: conn.id,
      user,
      verifier,
      redirectUri,
      tokenEndpoint: endpoints.tokenEndpoint,
      issuer: endpoints.issuer,
      issRequired: endpoints.issParameterSupported,
      client,
      resource,
      scope,
      origin: new URL(conn.url).origin,
      expiresAt: Date.now() + STATE_TTL_MS,
    });
    return {
      authorizeUrl: authorizationUrl(endpoints.authorizationEndpoint, { clientId: client.clientId, redirectUri, state, challenge, scope, resource }),
      issuer: endpoints.issuer,
    };
  }

  /**
   * Finishes sign-in from the browser redirect. The request carries no session cookie
   * (it comes from another site), so it is bound to the sign-in by the one-time `state`
   * and to the browser that started it by PKCE.
   */
  async complete(query: Record<string, string | undefined>, getConnection: (projectId: string, id: string) => Connection | undefined): Promise<CallbackResult> {
    const pending = query.state ? this.pending.get(query.state) : undefined;
    if (!pending || pending.expiresAt < Date.now()) {
      if (query.state) this.pending.delete(query.state);
      throw new HttpError(400, 'This sign-in link has expired or was already used. Start again from Keynest.', 'oauth_state');
    }
    this.pending.delete(query.state!);
    const result = { projectId: pending.projectId, connectionId: pending.connectionId, user: pending.user };

    if (query.error) return { ...result, ok: false, error: /^[a-z_]{1,64}$/.test(query.error) ? query.error : 'authorization_failed' };
    if (pending.issuer && (query.iss ? query.iss !== pending.issuer : pending.issRequired)) return { ...result, ok: false, error: 'issuer_mismatch' };
    if (!query.code) return { ...result, ok: false, error: 'missing_code' };

    const conn = getConnection(pending.projectId, pending.connectionId);
    if (!conn || conn.config.auth.type !== 'oauth2_authorization_code' || new URL(conn.url).origin !== pending.origin) {
      return { ...result, ok: false, error: 'connection_changed' };
    }
    const settings = conn.config.settings;
    let tokens: TokenSet;
    try {
      tokens = await requestToken(
        guardedFetch(settings.allowPrivateNetwork, settings.timeoutMs),
        pending.tokenEndpoint,
        { grant_type: 'authorization_code', code: query.code, redirect_uri: pending.redirectUri, code_verifier: pending.verifier, resource: pending.resource },
        pending.client,
      );
    } catch (err) {
      return { ...result, ok: false, error: err instanceof OAuthTokenError && err.code ? err.code : 'token_request_failed' };
    }

    const secret = this.readSecret(pending.projectId, pending.connectionId) ?? {};
    secret.tokens = tokens;
    secret.binding = { origin: pending.origin, tokenEndpoint: pending.tokenEndpoint, resource: pending.resource, scope: pending.scope };
    const now = Date.now();
    this.write(pending.projectId, pending.connectionId, secret, {
      status: 'connected',
      issuer: pending.issuer ?? new URL(pending.tokenEndpoint).origin,
      error: null,
      connectedBy: pending.user.username,
      connectedAt: now,
      refreshedAt: null,
    });
    return { ...result, ok: true };
  }

  disconnect(connectionId: string): void {
    this.store.run('DELETE FROM oauth_grants WHERE connection_id = ?', connectionId);
  }

  /** Drops the grant when a connection stops using OAuth sign-in. */
  connectionChanged(connectionId: string): void {
    const row = this.store.get<{ config: string }>('SELECT config FROM connections WHERE id = ?', connectionId);
    if (row && (JSON.parse(row.config) as { auth: { type: string } }).auth.type === 'oauth2_authorization_code') return;
    this.disconnect(connectionId);
  }

  /** The current access token for an agent call, refreshed first when it is about to expire. */
  async accessToken(target: GrantTarget): Promise<{ token: string; sensitive: string[] }> {
    const row = this.row(target.connectionId);
    if (!row || row.status !== 'connected') throw this.reauthError();
    const secret = this.readSecret(target.projectId, target.connectionId);
    if (!secret?.tokens || !secret.binding) throw this.reauthError();
    if (secret.binding.origin !== new URL(target.connectionUrl).origin) {
      // The connection now points elsewhere: never send these tokens to the new server.
      throw new ReauthRequiredError('The connection URL changed since sign-in. An administrator must sign in again in Keynest.');
    }
    let tokens = secret.tokens;
    if (tokens.expiresAt !== null && tokens.expiresAt - REFRESH_MARGIN_MS <= Date.now()) {
      let inflight = this.refreshing.get(target.connectionId);
      if (!inflight) {
        inflight = this.refresh(target, secret).finally(() => this.refreshing.delete(target.connectionId));
        this.refreshing.set(target.connectionId, inflight);
      }
      tokens = await inflight;
    }
    const sensitive = [tokens.accessToken];
    if (tokens.refreshToken) sensitive.push(tokens.refreshToken);
    if (secret.registered?.clientSecret) sensitive.push(secret.registered.clientSecret);
    return { token: tokens.accessToken, sensitive };
  }

  // ---------------------------------------------------------------- private

  private async refresh(target: GrantTarget, secret: GrantSecret): Promise<TokenSet> {
    const old = secret.tokens!;
    const binding = secret.binding!;
    if (!old.refreshToken) {
      this.markReauth(target, 'Access token expired and the server issued no refresh token');
      throw this.reauthError();
    }
    let client: ClientCredentials;
    try {
      client = secret.registered ?? this.configuredClient(target.projectId, target.auth)!;
    } catch (err) {
      throw new Error(`Could not prepare client credentials: ${(err as Error).message}`);
    }
    if (!client) throw this.reauthError();
    let fresh: TokenSet;
    try {
      fresh = await requestToken(
        guardedFetch(target.allowPrivateNetwork, target.timeoutMs),
        binding.tokenEndpoint,
        { grant_type: 'refresh_token', refresh_token: old.refreshToken, resource: binding.resource },
        client,
      );
    } catch (err) {
      if (err instanceof OAuthTokenError && err.needsReauth) {
        this.markReauth(target, `Refresh rejected (${err.code})`);
        throw this.reauthError();
      }
      throw new Error(`Token refresh failed: ${(err as Error).message}`);
    }
    // Refresh tokens may rotate (OAuth 2.1); keep the old one only when no new one is issued.
    const tokens: TokenSet = { ...fresh, refreshToken: fresh.refreshToken ?? old.refreshToken, scope: fresh.scope ?? old.scope };
    const latest = this.readSecret(target.projectId, target.connectionId) ?? secret;
    latest.tokens = tokens;
    this.store.run(
      'UPDATE oauth_grants SET ciphertext = ?, expires_at = ?, refreshable = ?, scope = ?, refreshed_at = ?, updated_at = ? WHERE connection_id = ?',
      this.vault.sealData(target.projectId, grantAad(target.projectId, target.connectionId), JSON.stringify(latest)),
      tokens.expiresAt,
      tokens.refreshToken ? 1 : 0,
      tokens.scope,
      Date.now(),
      Date.now(),
      target.connectionId,
    );
    return tokens;
  }

  private async clientFor(
    conn: Connection,
    auth: AuthCodeConfig,
    registrationEndpoint: string | null,
    redirectUri: string,
    fetcher: ReturnType<typeof guardedFetch>,
  ): Promise<ClientCredentials> {
    try {
      const configured = this.configuredClient(conn.projectId, auth);
      if (configured) return configured;
    } catch (err) {
      throw badRequest(`Client credentials: ${(err as Error).message}`);
    }
    if (!registrationEndpoint) {
      throw badRequest('The authorization server does not support automatic client registration. Enter a client ID (and secret) from the provider.');
    }
    const secret = this.readSecret(conn.projectId, conn.id) ?? {};
    const known = secret.registered;
    if (known && known.registrationEndpoint === registrationEndpoint && known.redirectUri === redirectUri) return known;
    let registered: ClientCredentials;
    try {
      registered = await registerClient(fetcher, registrationEndpoint, redirectUri);
    } catch (err) {
      throw badRequest(`Could not register Keynest with the authorization server: ${(err as Error).message}`);
    }
    secret.registered = { ...registered, registrationEndpoint, redirectUri };
    if (this.row(conn.id)) {
      this.store.run(
        'UPDATE oauth_grants SET ciphertext = ?, updated_at = ? WHERE connection_id = ?',
        this.vault.sealData(conn.projectId, grantAad(conn.projectId, conn.id), JSON.stringify(secret)),
        Date.now(),
        conn.id,
      );
    } else {
      this.write(conn.projectId, conn.id, secret, { status: 'pending', issuer: null, error: null, connectedBy: null, connectedAt: null, refreshedAt: null });
    }
    return registered;
  }

  private configuredClient(projectId: string, auth: AuthCodeConfig): ClientCredentials | null {
    if (!auth.clientId) return null;
    const names = new Set<string>();
    for (const tpl of [auth.clientId, auth.clientSecret ?? '']) for (const m of tpl.matchAll(TEMPLATE_RE)) names.add(m[1]!);
    const values = this.vault.resolve(projectId, names);
    const clientSecret = auth.clientSecret ? render(auth.clientSecret, values) : undefined;
    return { clientId: render(auth.clientId, values), clientSecret, auth: clientSecret === undefined ? 'none' : auth.clientAuth };
  }

  private markReauth(target: GrantTarget, error: string): void {
    this.store.run("UPDATE oauth_grants SET status = 'reauth_required', error = ?, updated_at = ? WHERE connection_id = ?", error, Date.now(), target.connectionId);
    this.audit.record({
      actorType: 'system',
      projectId: target.projectId,
      action: 'connection.oauth_refresh',
      target: target.connectionId,
      outcome: 'error',
      detail: { error },
    });
  }

  private reauthError(): ReauthRequiredError {
    return new ReauthRequiredError('This connection needs an administrator to sign in (OAuth) in Keynest.');
  }

  private row(connectionId: string): GrantRow | undefined {
    return this.store.get<GrantRow>('SELECT * FROM oauth_grants WHERE connection_id = ?', connectionId);
  }

  private readSecret(projectId: string, connectionId: string): GrantSecret | null {
    const row = this.row(connectionId);
    if (!row) return null;
    return JSON.parse(this.vault.openData(projectId, grantAad(projectId, connectionId), row.ciphertext)) as GrantSecret;
  }

  private write(
    projectId: string,
    connectionId: string,
    secret: GrantSecret,
    meta: { status: string; issuer: string | null; error: string | null; connectedBy: string | null; connectedAt: number | null; refreshedAt: number | null },
  ): void {
    const tokens = secret.tokens;
    this.store.run(
      `INSERT INTO oauth_grants (connection_id, project_id, ciphertext, status, expires_at, refreshable, scope, issuer, error, connected_by, connected_at, refreshed_at, updated_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
       ON CONFLICT(connection_id) DO UPDATE SET ciphertext = excluded.ciphertext, status = excluded.status, expires_at = excluded.expires_at,
         refreshable = excluded.refreshable, scope = excluded.scope, issuer = excluded.issuer, error = excluded.error,
         connected_by = excluded.connected_by, connected_at = excluded.connected_at, refreshed_at = excluded.refreshed_at, updated_at = excluded.updated_at`,
      connectionId,
      projectId,
      this.vault.sealData(projectId, grantAad(projectId, connectionId), JSON.stringify(secret)),
      meta.status,
      tokens?.expiresAt ?? null,
      tokens?.refreshToken ? 1 : 0,
      tokens?.scope ?? secret.binding?.scope ?? null,
      meta.issuer,
      meta.error,
      meta.connectedBy,
      meta.connectedAt,
      meta.refreshedAt,
      Date.now(),
    );
  }

  private prunePending(): void {
    const now = Date.now();
    for (const [key, p] of this.pending) if (p.expiresAt < now) this.pending.delete(key);
    while (this.pending.size >= MAX_PENDING) this.pending.delete(this.pending.keys().next().value!);
  }
}
