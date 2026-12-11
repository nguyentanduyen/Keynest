import { z } from 'zod';
import { newId } from '../crypto/random.js';
import type { Store } from '../db/store.js';
import { isNeverForwarded } from '../proxy/headers.js';
import { isUnencryptedUrl } from '../proxy/netguard.js';
import { badRequest, conflict, notFound } from '../util/errors.js';
import { SLUG_RE, type Vault } from './vault.js';

export const HTTP_METHODS = ['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'] as const;
export type HttpMethod = (typeof HTTP_METHODS)[number];

/** Only `{{secret.NAME}}` placeholders are allowed in admin-defined auth templates. */
export const TEMPLATE_RE = /\{\{\s*secret\.([A-Za-z][A-Za-z0-9_.-]{0,63})\s*\}\}/g;

/** Headers the auth config may not set: they are controlled by Keynest itself. */
const RESERVED_HEADERS = new Set([
  'host',
  'content-length',
  'transfer-encoding',
  'connection',
  'keep-alive',
  'upgrade',
  'te',
  'trailer',
  'proxy-connection',
  'accept-encoding',
]);

const templateSchema = z
  .string()
  .max(4000)
  .superRefine((value, ctx) => {
    const rest = value.replace(TEMPLATE_RE, '');
    if (rest.includes('{{') || rest.includes('}}')) {
      ctx.addIssue({ code: 'custom', message: 'Only {{secret.NAME}} placeholders are supported' });
    }
    if (/[\r\n\0]/.test(rest)) ctx.addIssue({ code: 'custom', message: 'Templates must not contain line breaks' });
  });

const secretRefSchema = z.string().regex(/^[A-Za-z][A-Za-z0-9_.-]{0,63}$/, 'Invalid secret name');

const headerNameSchema = z
  .string()
  .regex(/^[!#$%&'*+.^_`|~0-9A-Za-z-]{1,100}$/, 'Invalid header name')
  .refine((n) => !RESERVED_HEADERS.has(n.toLowerCase()), 'This header is managed by Keynest');

const httpUrlSchema = z
  .string()
  .max(2000)
  .superRefine((value, ctx) => {
    let url: URL;
    try {
      url = new URL(value);
    } catch {
      ctx.addIssue({ code: 'custom', message: 'Invalid URL' });
      return;
    }
    if (url.protocol !== 'https:' && url.protocol !== 'http:') ctx.addIssue({ code: 'custom', message: 'URL must use http or https' });
    if (url.username || url.password) ctx.addIssue({ code: 'custom', message: 'Put credentials in secrets, not in the URL' });
    if (url.hash) ctx.addIssue({ code: 'custom', message: 'URL must not contain a fragment' });
  });

export const authSchema = z.discriminatedUnion('type', [
  z.object({ type: z.literal('none') }),
  z.object({ type: z.literal('bearer'), secret: secretRefSchema }),
  z.object({ type: z.literal('basic'), username: templateSchema, password: templateSchema }),
  z.object({
    type: z.literal('custom'),
    headers: z.array(z.object({ name: headerNameSchema, value: templateSchema })).max(20).default([]),
    query: z.array(z.object({ name: z.string().min(1).max(100), value: templateSchema })).max(20).default([]),
  }),
  z.object({
    type: z.literal('oauth2_client_credentials'),
    tokenUrl: httpUrlSchema,
    clientId: templateSchema,
    clientSecret: templateSchema,
    scope: z.string().max(1000).optional(),
    audience: z.string().max(1000).optional(),
    clientAuth: z.enum(['basic', 'body']).default('basic'),
  }),
  // Interactive sign-in (authorization code + PKCE). Leave the URLs empty to discover
  // them from the server (MCP authorization / RFC 9728 + RFC 8414) and the client ID
  // empty to register Keynest automatically (RFC 7591).
  z
    .object({
      type: z.literal('oauth2_authorization_code'),
      authorizationUrl: httpUrlSchema.optional(),
      tokenUrl: httpUrlSchema.optional(),
      clientId: templateSchema.optional(),
      clientSecret: templateSchema.optional(),
      scope: z.string().max(1000).optional(),
      resource: httpUrlSchema.optional(),
      clientAuth: z.enum(['basic', 'body']).default('basic'),
    })
    .refine((a) => !a.authorizationUrl === !a.tokenUrl, {
      message: 'Set both the authorization and token URLs, or neither to discover them',
      path: ['tokenUrl'],
    })
    .refine((a) => !a.clientSecret || a.clientId, { message: 'A client secret needs a client ID', path: ['clientId'] }),
]);
export type AuthConfig = z.infer<typeof authSchema>;

const settingsSchema = z
  .object({
    allowPrivateNetwork: z.boolean().default(false),
    /**
     * Allow plain http:// to hosts other than this machine. Credentials and data then cross
     * the network unencrypted, so a connection with a credential needs this set to use one.
     */
    allowInsecureHttp: z.boolean().default(false),
    timeoutMs: z.number().int().min(1000).max(300_000).default(30_000),
    maxResponseBytes: z
      .number()
      .int()
      .min(1024)
      .max(100 * 1024 * 1024)
      .default(20 * 1024 * 1024),
    /** Read-only GET used by the admin "Test" action (and right after saving). */
    testPath: z
      .string()
      .max(2000)
      .regex(/^\/[^\s#\\]*$/, 'Test path starts with "/" and must not contain spaces, "#" or "\\"')
      .optional(),
    /** Extra agent request headers to pass upstream, on top of the built-in allowlist. */
    forwardHeaders: z
      .array(
        z
          .string()
          .regex(/^[!#$%&'*+.^_`|~0-9A-Za-z-]{1,100}$/, 'Invalid header name')
          .transform((n) => n.toLowerCase())
          .refine((n) => !isNeverForwarded(n), 'This header is never forwarded (credentials, routing or method override)'),
      )
      .max(50)
      .optional(),
  })
  .default({ allowPrivateNetwork: false, allowInsecureHttp: false, timeoutMs: 30_000, maxResponseBytes: 20 * 1024 * 1024 });
export type ConnectionSettings = z.infer<typeof settingsSchema>;

export const httpRuleSchema = z.object({
  methods: z.array(z.enum(HTTP_METHODS)).min(1),
  path: z
    .string()
    .max(500)
    .regex(/^\/[^\s?#\\]*$/, 'Path patterns start with "/" and must not contain spaces, "?", "#" or "\\"'),
  /** A deny rule blocks what it matches even if an allow rule matches too. */
  deny: z.boolean().optional(),
});
export type HttpRule = z.infer<typeof httpRuleSchema>;

/** Every method on every path: the whole API, limited by the credential and by deny rules. */
export const FULL_ACCESS_RULES: HttpRule[] = [{ methods: [...HTTP_METHODS], path: '/**' }];

/**
 * Git over HTTPS (smart HTTP) through /p/:project/git/:connection/<repo>.git, with the
 * connection's credential sent upstream as HTTP Basic. Off unless enabled; push needs its own flag.
 */
export const gitConfigSchema = z.object({
  enabled: z.boolean().default(false),
  /** Allow git push (receive-pack). Clone, fetch and pull need only `enabled`. */
  push: z.boolean().default(false),
  /** Where repositories are served; left out, it follows from the API URL (…/api/v4 → its root). */
  url: httpUrlSchema.optional(),
  /** Repository paths an agent may reach: "group/repo", "group/*", "group/**", "**". */
  repos: z
    .array(z.string().regex(/^(?:\*\*|\*|[A-Za-z0-9_][A-Za-z0-9_.+-]*)(?:\/(?:\*\*|\*|[A-Za-z0-9_][A-Za-z0-9_.+-]*))*$/, 'Repository patterns look like group/repo, group/* or group/**'))
    .max(200)
    .default(['**']),
  /** Username sent with the credential ("oauth2" suits GitLab tokens; GitHub accepts any). */
  username: z
    .string()
    .regex(/^[^:\s]{1,100}$/, 'Username must not contain ":" or spaces')
    .default('oauth2'),
});
export type GitConfig = z.infer<typeof gitConfigSchema>;

export const httpConfigSchema = z.object({
  auth: authSchema,
  // Default deny: rules left out (or an empty list) allow nothing.
  policy: z.object({ rules: z.array(httpRuleSchema).max(200).default([]) }).default({ rules: [] }),
  settings: settingsSchema,
  git: gitConfigSchema.optional(),
});
export type HttpConnectionConfig = z.infer<typeof httpConfigSchema>;

export const mcpConfigSchema = z.object({
  auth: authSchema,
  transport: z.enum(['streamable-http', 'sse']).default('streamable-http'),
  policy: z
    .object({
      allowAllTools: z.boolean().default(false),
      tools: z.array(z.string().min(1).max(200)).max(1000).default([]),
    })
    .default({ allowAllTools: false, tools: [] }),
  settings: settingsSchema,
});
export type McpConnectionConfig = z.infer<typeof mcpConfigSchema>;

const baseInputSchema = z.object({
  name: z.string().trim().min(1).max(100),
  slug: z
    .string()
    .regex(SLUG_RE, 'Slug must be 1-32 lowercase letters, digits or dashes')
    .refine((s) => s !== 'keynest', '"keynest" is reserved for built-in tools'),
  description: z.string().max(1000).default(''),
  url: httpUrlSchema,
  enabled: z.boolean().default(true),
});

export const connectionInputSchema = z.discriminatedUnion('kind', [
  baseInputSchema.extend({ kind: z.literal('http'), config: httpConfigSchema }),
  baseInputSchema.extend({ kind: z.literal('mcp'), config: mcpConfigSchema }),
]);
export type ConnectionInput = z.infer<typeof connectionInputSchema>;

interface ConnectionRow {
  id: string;
  project_id: string;
  slug: string;
  name: string;
  description: string;
  kind: 'http' | 'mcp';
  url: string;
  config: string;
  enabled: number;
  created_at: number;
  updated_at: number;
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
}
export type HttpConnection = ConnectionBase & { kind: 'http'; config: HttpConnectionConfig };
export type McpConnection = ConnectionBase & { kind: 'mcp'; config: McpConnectionConfig };
export type Connection = HttpConnection | McpConnection;

function fromRow(row: ConnectionRow): Connection {
  const base: ConnectionBase = {
    id: row.id,
    projectId: row.project_id,
    slug: row.slug,
    name: row.name,
    description: row.description,
    url: row.url,
    enabled: row.enabled === 1,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
  const raw = JSON.parse(row.config) as unknown;
  return row.kind === 'http'
    ? { ...base, kind: 'http', config: httpConfigSchema.parse(raw) }
    : { ...base, kind: 'mcp', config: mcpConfigSchema.parse(raw) };
}

/** Secret names referenced by a connection's auth configuration. */
export function referencedSecrets(auth: AuthConfig): Set<string> {
  const names = new Set<string>();
  const scan = (tpl: string | undefined) => {
    if (!tpl) return;
    for (const match of tpl.matchAll(TEMPLATE_RE)) names.add(match[1]!);
  };
  switch (auth.type) {
    case 'none':
      break;
    case 'bearer':
      names.add(auth.secret);
      break;
    case 'basic':
      scan(auth.username);
      scan(auth.password);
      break;
    case 'custom':
      for (const h of auth.headers) scan(h.value);
      for (const q of auth.query) scan(q.value);
      break;
    case 'oauth2_client_credentials':
    case 'oauth2_authorization_code':
      scan(auth.clientId);
      scan(auth.clientSecret);
      break;
  }
  return names;
}

export class ConnectionService {
  private readonly listeners: Array<(connectionId: string) => void> = [];

  constructor(
    private readonly store: Store,
    private readonly vault: Vault,
  ) {}

  /** Called whenever a connection changes so caches (MCP clients, tool lists) can reset. */
  onChange(listener: (connectionId: string) => void): void {
    this.listeners.push(listener);
  }

  list(projectId: string): Connection[] {
    return this.store
      .all<ConnectionRow>('SELECT * FROM connections WHERE project_id = ? ORDER BY name COLLATE NOCASE', projectId)
      .map(fromRow);
  }

  get(projectId: string, id: string): Connection {
    const row = this.store.get<ConnectionRow>('SELECT * FROM connections WHERE id = ? AND project_id = ?', id, projectId);
    if (!row) throw notFound('Connection not found');
    return fromRow(row);
  }

  findBySlug(projectId: string, slug: string): Connection | undefined {
    const row = this.store.get<ConnectionRow>('SELECT * FROM connections WHERE project_id = ? AND slug = ?', projectId, slug);
    return row ? fromRow(row) : undefined;
  }

  create(projectId: string, raw: unknown): Connection {
    this.vault.getProjectRow(projectId);
    const input = parseInput(raw);
    this.assertSecretsExist(projectId, input.config.auth);
    if (this.findBySlug(projectId, input.slug)) throw conflict('A connection with this slug already exists in the project');
    const id = newId();
    const now = Date.now();
    this.store.run(
      'INSERT INTO connections (id, project_id, slug, name, description, kind, url, config, enabled, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
      id,
      projectId,
      input.slug,
      input.name,
      input.description,
      input.kind,
      normalizeUrl(input.kind, input.url),
      JSON.stringify(input.config),
      input.enabled,
      now,
      now,
    );
    return this.get(projectId, id);
  }

  update(projectId: string, id: string, raw: unknown): Connection {
    const existing = this.get(projectId, id);
    const input = parseInput(raw);
    if (input.kind !== existing.kind) throw badRequest('The kind of a connection cannot be changed');
    this.assertSecretsExist(projectId, input.config.auth);
    const other = this.findBySlug(projectId, input.slug);
    if (other && other.id !== id) throw conflict('A connection with this slug already exists in the project');
    this.store.run(
      'UPDATE connections SET slug = ?, name = ?, description = ?, url = ?, config = ?, enabled = ?, updated_at = ? WHERE id = ?',
      input.slug,
      input.name,
      input.description,
      normalizeUrl(input.kind, input.url),
      JSON.stringify(input.config),
      input.enabled,
      Date.now(),
      id,
    );
    this.emit(id);
    return this.get(projectId, id);
  }

  delete(projectId: string, id: string): Connection {
    const existing = this.get(projectId, id);
    this.store.run('DELETE FROM connections WHERE id = ?', id);
    this.emit(id);
    return existing;
  }

  /** Names of connections that use the given secret (used to block unsafe deletes). */
  usersOfSecret(projectId: string, secretName: string): string[] {
    return this.list(projectId)
      .filter((c) => referencedSecrets(c.config.auth).has(secretName))
      .map((c) => c.name);
  }

  private assertSecretsExist(projectId: string, auth: AuthConfig): void {
    const existing = this.vault.secretNames(projectId);
    const missing = [...referencedSecrets(auth)].filter((n) => !existing.has(n));
    if (missing.length) throw badRequest(`Unknown secret(s) in auth configuration: ${missing.join(', ')}`);
  }

  private emit(id: string): void {
    for (const listener of this.listeners) listener(id);
  }
}

/**
 * The URLs of a connection that Keynest sends requests (and credentials) to and that would
 * cross the network unencrypted: http:// to a host other than this machine.
 */
export function unencryptedUrls(conn: { url: string; config: HttpConnectionConfig | McpConnectionConfig }): string[] {
  const auth = conn.config.auth;
  const candidates: Array<string | undefined> = [conn.url];
  if (auth.type === 'oauth2_client_credentials') candidates.push(auth.tokenUrl);
  if (auth.type === 'oauth2_authorization_code') candidates.push(auth.authorizationUrl, auth.tokenUrl);
  if ('git' in conn.config && conn.config.git?.enabled) candidates.push(conn.config.git.url);
  return candidates.filter((u): u is string => !!u && isUnencryptedUrl(u));
}

/**
 * Checked when a connection is created or changed, never when one is read: connections
 * saved before this rule keep working (migration 8 set the flag on the ones it concerns).
 */
function assertTransportAllowed(input: ConnectionInput): void {
  if (input.config.auth.type === 'none' || input.config.settings.allowInsecureHttp) return;
  const insecure = unencryptedUrls(input);
  if (!insecure.length) return;
  throw badRequest(
    `${insecure.map((u) => new URL(u).origin).join(', ')} uses unencrypted HTTP, so the credential and data would cross the network in clear text. ` +
      'Use https://, or allow unencrypted HTTP in the connection settings if this network is trusted.',
    { formErrors: [], fieldErrors: { url: ['Use https:// or allow unencrypted HTTP'] } },
  );
}

function parseInput(raw: unknown): ConnectionInput {
  const result = connectionInputSchema.safeParse(raw);
  if (!result.success) {
    throw badRequest('Invalid connection configuration', z.flattenError(result.error));
  }
  assertTransportAllowed(result.data);
  return result.data;
}

function normalizeUrl(kind: 'http' | 'mcp', value: string): string {
  const url = new URL(value);
  if (kind === 'http') {
    url.pathname = url.pathname.replace(/\/+$/, '') || '/';
    return url.toString().replace(/\/$/, '') || url.origin;
  }
  return url.toString();
}
