// Shapes returned by the Keynest admin API.

export interface Status {
  version: string;
  needsSetup: boolean;
  initialized: boolean;
  sealed: boolean;
  unsealMode: 'file' | 'passphrase';
  proxy: { port: number; publicUrl: string | null; tls: boolean };
}

export const ROLES = ['owner', 'admin', 'viewer'] as const;
export type Role = (typeof ROLES)[number];

export interface User {
  id: string;
  username: string;
  role: Role;
  /** Project ids the user is limited to; null = all projects. */
  projects: string[] | null;
  totpEnabled: boolean;
  lastLoginAt: number | null;
  createdAt: number;
}

export interface Session {
  user: User;
  csrfToken: string;
}

export interface Project {
  id: string;
  slug: string;
  name: string;
  description: string;
  /** Sidebar group label; '' = ungrouped. */
  group: string;
  /** User id of the creator (may delete the project); null if unknown. */
  createdBy: string | null;
  createdAt: number;
  updatedAt: number;
  counts?: { secrets: number; connections: number; tokens: number; blocked?: number };
}

export const SECRET_TYPES = ['api_key', 'token', 'password', 'client_id', 'client_secret', 'certificate', 'other'] as const;
export type SecretType = (typeof SECRET_TYPES)[number];

export interface Secret {
  id: string;
  name: string;
  type: SecretType;
  description: string;
  version: number;
  hint: string;
  createdAt: number;
  updatedAt: number;
}

export const HTTP_METHODS = ['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'] as const;
export type HttpMethod = (typeof HTTP_METHODS)[number];

export type AuthConfig =
  | { type: 'none' }
  | { type: 'bearer'; secret: string }
  | { type: 'basic'; username: string; password: string }
  | { type: 'custom'; headers: Array<{ name: string; value: string }>; query: Array<{ name: string; value: string }> }
  | {
      type: 'oauth2_client_credentials';
      tokenUrl: string;
      clientId: string;
      clientSecret: string;
      scope?: string;
      audience?: string;
      clientAuth: 'basic' | 'body';
    }
  | {
      type: 'oauth2_authorization_code';
      authorizationUrl?: string;
      tokenUrl?: string;
      clientId?: string;
      clientSecret?: string;
      scope?: string;
      resource?: string;
      clientAuth: 'basic' | 'body';
    };

/** OAuth sign-in state of a connection (no token material). */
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

export interface ConnectionSettings {
  allowPrivateNetwork: boolean;
  /** Plain http:// to a host other than this machine is accepted (credentials travel unencrypted). */
  allowInsecureHttp?: boolean;
  timeoutMs: number;
  maxResponseBytes: number;
  /** Read-only GET used by "Test" and right after saving. */
  testPath?: string;
  /** Extra agent request headers passed upstream, on top of the built-in allowlist. */
  forwardHeaders?: string[];
}

/** Git over HTTPS through Keynest (clone, fetch, pull; push only with its own flag). */
export interface GitConfig {
  enabled: boolean;
  push: boolean;
  /** Where repositories are served; left out, it follows from the API URL. */
  url?: string;
  /** Repository path patterns: group/repo, group/*, group/**. */
  repos: string[];
  /** Username sent with the token upstream. */
  username: string;
}

export interface HttpRule {
  methods: HttpMethod[];
  path: string;
  /** Deny rules win over allow rules. */
  deny?: boolean;
}

interface ConnectionBase {
  id: string;
  projectId: string;
  slug: string;
  name: string;
  description: string;
  url: string;
  enabled: boolean;
  createdAt: number;
  updatedAt: number;
  /** Present when the connection uses OAuth sign-in. */
  oauth?: OAuthStatus;
}

export type Connection =
  | (ConnectionBase & { kind: 'http'; config: { auth: AuthConfig; policy: { rules: HttpRule[] }; settings: ConnectionSettings; git?: GitConfig } })
  | (ConnectionBase & {
      kind: 'mcp';
      config: {
        auth: AuthConfig;
        transport: 'streamable-http' | 'sse';
        policy: { allowAllTools: boolean; tools: string[] };
        settings: ConnectionSettings;
      };
    });

export interface AgentToken {
  id: string;
  projectId: string;
  name: string;
  prefix: string;
  connections: string[];
  ipAllowlist: string[];
  rateLimitPerMinute: number;
  expiresAt: number | null;
  revokedAt: number | null;
  lastUsedAt: number | null;
  lastUsedIp: string | null;
  createdAt: number;
  status: 'active' | 'expired' | 'revoked';
}

export interface AuditEntry {
  id: number;
  ts: number;
  actorType: 'user' | 'agent' | 'system';
  actorId: string | null;
  actorName: string | null;
  projectId: string | null;
  action: string;
  target: string | null;
  outcome: 'success' | 'denied' | 'error';
  detail: Record<string, unknown> | null;
  ip: string | null;
}

/** A request blocked from the activity log (server/src/services/blocklist.ts). */
export interface BlockedRequest {
  id: string;
  projectId: string;
  kind: 'http' | 'mcp';
  connection: string;
  /** HTTP method; '' for MCP tools. */
  method: string;
  /** HTTP path, or MCP tool name. */
  target: string;
  createdBy: string | null;
  createdName: string | null;
  createdAt: number;
  hits: number;
  lastHitAt: number | null;
}

export interface Template {
  id: string;
  name: string;
  category: string;
  description: string;
  kind: 'http' | 'mcp';
  slug: string;
  url: string;
  urlHint?: string;
  family?: string;
  secrets: Array<{ name: string; type: SecretType; description: string }>;
  config: Record<string, unknown>;
}

export interface ToolInfo {
  name: string;
  title: string | null;
  description: string;
  readOnly: boolean | null;
  destructive: boolean | null;
}

export interface Stats {
  range: { from: number; to: number; days: number };
  inventory: { projects: number; secrets: number; connections: number; tokens: number } | null;
  totals: { success: number; denied: number; error: number };
  last24h: { success: number; denied: number; error: number };
  perDay: Array<{ day: string; success: number; denied: number; error: number }>;
  /** Only for "today" (a `since` query): hour buckets from the local midnight. */
  perHour?: Array<{ hour: number; success: number; denied: number; error: number }>;
  byConnection: Array<{ projectId: string; project: string | null; slug: string; calls: number; denied: number; errors: number; lastTs: number }>;
  byAgent: Array<{ name: string; calls: number }>;
  byProject: Array<{ id: string; slug: string; calls: number }>;
}

export interface SecretVersion {
  version: number;
  createdAt: number;
  createdBy: string | null;
  current: boolean;
}

/** Result of POST /projects/:pid/connections/detect. */
export type DetectResult =
  | { ok: true; templateId: string; product: string; edition: string; version: string | null; url?: string }
  | { ok: false; reason: 'unrecognized' }
  | { ok: false; reason: 'private_network'; host: string }
  | { ok: false; reason: 'blocked'; host: string }
  | { ok: false; reason: 'redirect'; status: number; location: string | null }
  | { ok: false; reason: 'unreachable'; error: string };
