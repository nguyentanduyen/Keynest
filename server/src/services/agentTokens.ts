import { BlockList, isIP } from 'node:net';
import { z } from 'zod';
import { AGENT_TOKEN_PREFIX, generateAgentToken, newId, sha256Hex } from '../crypto/random.js';
import type { Store } from '../db/store.js';
import { badRequest, notFound } from '../util/errors.js';
import { SLUG_RE, type Vault } from './vault.js';

export const tokenInputSchema = z.object({
  name: z.string().trim().min(1).max(100),
  /** Connection slugs this token may use; ["*"] means every connection in the project. */
  connections: z.array(z.union([z.literal('*'), z.string().regex(SLUG_RE)])).min(1).max(200),
  expiresInDays: z.number().int().min(1).max(3650).nullable().default(90),
  ipAllowlist: z.array(z.string().max(64)).max(100).default([]),
  rateLimitPerMinute: z.number().int().min(1).max(100_000).default(600),
});

/**
 * Editable fields of an existing token. `expiresInDays` counts from now; null
 * removes the expiry; omitted keeps it. The secret token value never changes.
 */
export const tokenUpdateSchema = z
  .object({
    name: z.string().trim().min(1).max(100),
    connections: tokenInputSchema.shape.connections,
    expiresInDays: z.number().int().min(1).max(3650).nullable(),
    ipAllowlist: z.array(z.string().max(64)).max(100),
    rateLimitPerMinute: z.number().int().min(1).max(100_000),
  })
  .partial();

export interface TokenConfig {
  connections: string[];
  ipAllowlist: string[];
  rateLimitPerMinute: number;
}

interface TokenRow {
  id: string;
  project_id: string;
  name: string;
  token_hash: string;
  token_prefix: string;
  config: string;
  expires_at: number | null;
  revoked_at: number | null;
  last_used_at: number | null;
  last_used_ip: string | null;
  created_at: number;
  created_by: string | null;
}

export interface AgentTokenDto {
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

export interface ResolvedToken {
  id: string;
  name: string;
  projectId: string;
  config: TokenConfig;
  allowList: BlockList | null;
}

function toDto(row: TokenRow): AgentTokenDto {
  const config = JSON.parse(row.config) as TokenConfig;
  const now = Date.now();
  return {
    id: row.id,
    projectId: row.project_id,
    name: row.name,
    prefix: row.token_prefix,
    connections: config.connections,
    ipAllowlist: config.ipAllowlist,
    rateLimitPerMinute: config.rateLimitPerMinute,
    expiresAt: row.expires_at,
    revokedAt: row.revoked_at,
    lastUsedAt: row.last_used_at,
    lastUsedIp: row.last_used_ip,
    createdAt: row.created_at,
    status: row.revoked_at ? 'revoked' : row.expires_at && row.expires_at <= now ? 'expired' : 'active',
  };
}

export function buildAllowList(entries: string[]): BlockList | null {
  if (entries.length === 0) return null;
  const list = new BlockList();
  for (const entry of entries) {
    const [addr, prefixRaw] = entry.trim().split('/');
    const family = addr ? isIP(addr) : 0;
    if (!addr || family === 0) throw badRequest(`Invalid IP or CIDR: ${entry}`);
    const type = family === 4 ? 'ipv4' : 'ipv6';
    if (prefixRaw === undefined) {
      list.addAddress(addr, type);
    } else {
      const prefix = Number(prefixRaw);
      if (!Number.isInteger(prefix) || prefix < 0 || prefix > (family === 4 ? 32 : 128)) throw badRequest(`Invalid CIDR: ${entry}`);
      list.addSubnet(addr, prefix, type);
    }
  }
  return list;
}

export function ipAllowed(list: BlockList | null, ip: string): boolean {
  if (!list) return true;
  const mapped = ip.startsWith('::ffff:') && isIP(ip.slice(7)) === 4 ? ip.slice(7) : ip;
  const family = isIP(mapped);
  if (family === 0) return false;
  return list.check(mapped, family === 4 ? 'ipv4' : 'ipv6');
}

/**
 * Agent credentials. The plaintext token is returned exactly once at creation;
 * only its SHA-256 digest is stored, so a database leak does not leak tokens.
 */
export class AgentTokenService {
  private readonly lastTouch = new Map<string, number>();

  constructor(
    private readonly store: Store,
    private readonly vault: Vault,
  ) {}

  list(projectId: string): AgentTokenDto[] {
    return this.store
      .all<TokenRow>('SELECT * FROM agent_tokens WHERE project_id = ? ORDER BY revoked_at IS NOT NULL, created_at DESC', projectId)
      .map(toDto);
  }

  create(projectId: string, raw: unknown, userId: string | null): { token: string; record: AgentTokenDto } {
    this.vault.getProjectRow(projectId);
    const parsed = tokenInputSchema.safeParse(raw);
    if (!parsed.success) throw badRequest('Invalid token configuration', z.flattenError(parsed.error));
    const input = parsed.data;
    buildAllowList(input.ipAllowlist); // validate
    const connections = input.connections.includes('*') ? ['*'] : [...new Set(input.connections)];
    const token = generateAgentToken();
    const id = newId();
    const now = Date.now();
    const config: TokenConfig = {
      connections,
      ipAllowlist: input.ipAllowlist.map((s) => s.trim()),
      rateLimitPerMinute: input.rateLimitPerMinute,
    };
    this.store.run(
      `INSERT INTO agent_tokens (id, project_id, name, token_hash, token_prefix, config, expires_at, created_at, created_by)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      id,
      projectId,
      input.name,
      sha256Hex(token),
      token.slice(0, AGENT_TOKEN_PREFIX.length + 6),
      JSON.stringify(config),
      input.expiresInDays ? now + input.expiresInDays * 86_400_000 : null,
      now,
      userId,
    );
    const row = this.store.get<TokenRow>('SELECT * FROM agent_tokens WHERE id = ?', id)!;
    return { token, record: toDto(row) };
  }

  update(projectId: string, id: string, raw: unknown): AgentTokenDto {
    const row = this.store.get<TokenRow>('SELECT * FROM agent_tokens WHERE id = ? AND project_id = ?', id, projectId);
    if (!row) throw notFound('Token not found');
    if (row.revoked_at) throw badRequest('A revoked token cannot be changed');
    const parsed = tokenUpdateSchema.safeParse(raw);
    if (!parsed.success) throw badRequest('Invalid token configuration', z.flattenError(parsed.error));
    const input = parsed.data;
    const config = JSON.parse(row.config) as TokenConfig;
    if (input.connections) config.connections = input.connections.includes('*') ? ['*'] : [...new Set(input.connections)];
    if (input.ipAllowlist) {
      buildAllowList(input.ipAllowlist); // validate
      config.ipAllowlist = input.ipAllowlist.map((s) => s.trim());
    }
    if (input.rateLimitPerMinute) config.rateLimitPerMinute = input.rateLimitPerMinute;
    const expiresAt =
      input.expiresInDays === undefined ? row.expires_at : input.expiresInDays === null ? null : Date.now() + input.expiresInDays * 86_400_000;
    this.store.run(
      'UPDATE agent_tokens SET name = ?, config = ?, expires_at = ? WHERE id = ?',
      input.name ?? row.name,
      JSON.stringify(config),
      expiresAt,
      id,
    );
    return toDto(this.store.get<TokenRow>('SELECT * FROM agent_tokens WHERE id = ?', id)!);
  }

  revoke(projectId: string, id: string): AgentTokenDto {
    const row = this.store.get<TokenRow>('SELECT * FROM agent_tokens WHERE id = ? AND project_id = ?', id, projectId);
    if (!row) throw notFound('Token not found');
    if (!row.revoked_at) this.store.run('UPDATE agent_tokens SET revoked_at = ? WHERE id = ?', Date.now(), id);
    return toDto(this.store.get<TokenRow>('SELECT * FROM agent_tokens WHERE id = ?', id)!);
  }

  /** Looks a presented token up by digest. Returns null for unknown, revoked or expired tokens. */
  resolve(presented: string): ResolvedToken | null {
    if (!presented.startsWith(AGENT_TOKEN_PREFIX) || presented.length > 200) return null;
    const row = this.store.get<TokenRow>('SELECT * FROM agent_tokens WHERE token_hash = ?', sha256Hex(presented));
    if (!row || row.revoked_at) return null;
    if (row.expires_at && row.expires_at <= Date.now()) return null;
    const config = JSON.parse(row.config) as TokenConfig;
    return { id: row.id, name: row.name, projectId: row.project_id, config, allowList: buildAllowList(config.ipAllowlist) };
  }

  /** Records last use, throttled to one write per token per minute. */
  touch(id: string, ip: string): void {
    const now = Date.now();
    if (now - (this.lastTouch.get(id) ?? 0) < 60_000) return;
    this.lastTouch.set(id, now);
    this.store.run('UPDATE agent_tokens SET last_used_at = ?, last_used_ip = ? WHERE id = ?', now, ip, id);
  }
}
