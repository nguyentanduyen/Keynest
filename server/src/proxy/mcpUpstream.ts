import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { SSEClientTransport } from '@modelcontextprotocol/sdk/client/sse.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';
import type { FetchLike } from '@modelcontextprotocol/sdk/shared/transport.js';
import { McpError, ToolListChangedNotificationSchema, type CallToolResult, type Tool } from '@modelcontextprotocol/sdk/types.js';
import type { McpConnection } from '../services/connections.js';
import type { OAuthGrantService } from '../services/oauthGrants.js';
import type { Vault } from '../services/vault.js';
import { resolveAuth, type OAuthTokenCache } from './auth.js';
import { guardedFetch } from './netguard.js';
import type { Redactor } from './redact.js';

const TOOL_CACHE_MS = 60_000;

interface Entry {
  key: string;
  client: Promise<Client>;
  tools?: { list: Tool[]; at: number };
}

/**
 * Pool of MCP clients, one per upstream connection. Credentials are injected by a
 * custom fetch on every HTTP request the SDK makes, so refreshed OAuth tokens and
 * rotated secrets apply without reconnecting, and the agent-facing side never sees them.
 */
export class McpUpstreamPool {
  private readonly entries = new Map<string, Entry>();

  constructor(
    private readonly deps: { vault: Vault; oauth: OAuthTokenCache; grants: OAuthGrantService; version: string },
  ) {}

  private authContext(conn: McpConnection) {
    return {
      vault: this.deps.vault,
      oauth: this.deps.oauth,
      grants: this.deps.grants,
      projectId: conn.projectId,
      connectionId: conn.id,
      connectionUrl: conn.url,
      allowPrivateNetwork: conn.config.settings.allowPrivateNetwork,
      timeoutMs: conn.config.settings.timeoutMs,
    };
  }

  async redactorFor(conn: McpConnection): Promise<Redactor> {
    return (await resolveAuth(conn.config.auth, this.authContext(conn))).redactor;
  }

  private createClient(conn: McpConnection): Promise<Client> {
    const base = new URL(conn.url);
    const outbound = guardedFetch(conn.config.settings.allowPrivateNetwork, null);
    const fetchWithAuth: FetchLike = async (input, init) => {
      const url = new URL(String(input));
      if (url.origin !== base.origin) {
        throw new Error(`Refusing request to ${url.origin}: not the configured MCP server origin`);
      }
      const auth = await resolveAuth(conn.config.auth, this.authContext(conn));
      const headers = new Headers(init?.headers);
      for (const [name, value] of Object.entries(auth.headers)) headers.set(name, value);
      for (const [k] of auth.query) url.searchParams.delete(k);
      for (const [k, v] of auth.query) url.searchParams.append(k, v);
      return outbound(url, { ...init, headers });
    };

    const transport =
      conn.config.transport === 'sse'
        ? new SSEClientTransport(base, { fetch: fetchWithAuth })
        : new StreamableHTTPClientTransport(base, { fetch: fetchWithAuth });
    const client = new Client({ name: 'keynest-gateway', version: this.deps.version }, { capabilities: {} });
    client.setNotificationHandler(ToolListChangedNotificationSchema, () => {
      const entry = this.entries.get(conn.id);
      if (entry) entry.tools = undefined;
    });
    client.onclose = () => {
      const entry = this.entries.get(conn.id);
      if (entry && entry.key === this.key(conn)) this.entries.delete(conn.id);
    };
    return client
      .connect(transport, { timeout: conn.config.settings.timeoutMs })
      .then(() => client)
      .catch(async (err: unknown) => {
        await client.close().catch(() => undefined);
        throw err;
      });
  }

  private key(conn: McpConnection): string {
    return `${conn.id}:${conn.updatedAt}`;
  }

  private entry(conn: McpConnection): Entry {
    const key = this.key(conn);
    const existing = this.entries.get(conn.id);
    if (existing && existing.key === key) return existing;
    if (existing) this.dispose(conn.id);
    const entry: Entry = { key, client: this.createClient(conn) };
    entry.client.catch(() => {
      if (this.entries.get(conn.id) === entry) this.entries.delete(conn.id);
    });
    this.entries.set(conn.id, entry);
    return entry;
  }

  async listTools(conn: McpConnection, opts: { fresh?: boolean } = {}): Promise<Tool[]> {
    const attempt = async (): Promise<Tool[]> => {
      const entry = this.entry(conn);
      if (!opts.fresh && entry.tools && Date.now() - entry.tools.at < TOOL_CACHE_MS) return entry.tools.list;
      const client = await entry.client;
      const tools: Tool[] = [];
      let cursor: string | undefined;
      for (let page = 0; page < 50; page++) {
        const res = await client.listTools(cursor ? { cursor } : undefined, { timeout: conn.config.settings.timeoutMs });
        tools.push(...res.tools);
        cursor = res.nextCursor;
        if (!cursor) break;
      }
      entry.tools = { list: tools, at: Date.now() };
      return tools;
    };
    try {
      return await attempt();
    } catch (err) {
      if (err instanceof McpError) throw err;
      // Listing is idempotent: drop a possibly stale session and retry once.
      this.dispose(conn.id);
      return attempt();
    }
  }

  async callTool(conn: McpConnection, name: string, args: Record<string, unknown> | undefined, signal?: AbortSignal): Promise<CallToolResult> {
    const client = await this.entry(conn).client;
    try {
      return (await client.callTool({ name, arguments: args }, undefined, {
        timeout: conn.config.settings.timeoutMs,
        signal,
      })) as CallToolResult;
    } catch (err) {
      // Tool calls are not retried (they may not be idempotent), but a broken
      // transport is dropped so the next call reconnects.
      if (!(err instanceof McpError)) this.dispose(conn.id);
      throw err;
    }
  }

  invalidate(connectionId: string): void {
    this.dispose(connectionId);
  }

  private dispose(connectionId: string): void {
    const entry = this.entries.get(connectionId);
    if (!entry) return;
    this.entries.delete(connectionId);
    entry.client.then((c) => c.close()).catch(() => undefined);
  }

  async closeAll(): Promise<void> {
    const all = [...this.entries.values()];
    this.entries.clear();
    await Promise.allSettled(all.map((e) => e.client.then((c) => c.close())));
  }
}
