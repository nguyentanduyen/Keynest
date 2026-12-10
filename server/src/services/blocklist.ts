import type { Store } from '../db/store.js';
import { newId } from '../crypto/random.js';
import { HTTP_METHODS } from './connections.js';

/**
 * Requests blocked by hand, usually picked from the activity log.
 *
 * One entry is one exact request: an HTTP method + path on an HTTP connection (whether the
 * agent calls the proxy URL or the keynest__http_request tool), or one tool of an MCP
 * connection. A block wins over the connection's allow rules and lasts until it is removed.
 * Patterns belong in the connection's deny rules; this list is for "stop that call".
 */

export type BlockKind = 'http' | 'mcp';

export interface BlockSpec {
  kind: BlockKind;
  /** Connection slug. */
  connection: string;
  /** HTTP method; '' for MCP tools. */
  method: string;
  /** HTTP: normalised path (no query). MCP: tool name. */
  target: string;
}

export interface BlockedRequest extends BlockSpec {
  id: string;
  projectId: string;
  createdBy: string | null;
  createdName: string | null;
  createdAt: number;
  hits: number;
  lastHitAt: number | null;
}

interface BlockRow {
  id: string;
  project_id: string;
  kind: BlockKind;
  connection: string;
  method: string;
  target: string;
  created_by: string | null;
  created_name: string | null;
  created_at: number;
  hits: number;
  last_hit_at: number | null;
}

/** Tools of the Keynest gateway itself; blocking them would block every HTTP API at once. */
const BUILTIN_SLUG = 'keynest';

function fromRow(r: BlockRow): BlockedRequest {
  return {
    id: r.id,
    projectId: r.project_id,
    kind: r.kind,
    connection: r.connection,
    method: r.method,
    target: r.target,
    createdBy: r.created_by,
    createdName: r.created_name,
    createdAt: r.created_at,
    hits: r.hits,
    lastHitAt: r.last_hit_at,
  };
}

/**
 * The form a path is stored and compared in: no query, percent-encoding of ordinary
 * characters decoded (so "/a%62c" cannot slip past a block on "/abc"), no trailing slash.
 * The proxy already rejects encoded "/", "." and "\" before this runs.
 */
export function normalizeBlockPath(raw: string): string {
  let path = raw.split('?')[0] || '/';
  try {
    path = decodeURIComponent(path);
  } catch {
    // Malformed encoding: keep it raw; the proxy rejects such paths anyway.
  }
  if (path.length > 1) path = path.replace(/\/+$/, '') || '/';
  return path;
}

/**
 * The request an activity-log entry describes, or null when it cannot be blocked
 * (other actions, the gateway's own tools, entries without a connection).
 *   proxy.http     "<slug> <METHOD> <path>"
 *   mcp.tool_call  "<slug>/<tool>"
 */
export function blockSpecFromAudit(action: string, target: string | null): BlockSpec | null {
  if (!target) return null;
  if (action === 'proxy.http') {
    const m = /^([a-z0-9-]{1,32}) ([A-Z]+) (\/\S{0,4095})$/.exec(target);
    if (!m || !(HTTP_METHODS as readonly string[]).includes(m[2]!)) return null;
    return { kind: 'http', connection: m[1]!, method: m[2]!, target: normalizeBlockPath(m[3]!) };
  }
  if (action === 'mcp.tool_call') {
    const idx = target.indexOf('/');
    if (idx <= 0) return null;
    const connection = target.slice(0, idx);
    const tool = target.slice(idx + 1);
    if (connection === BUILTIN_SLUG || !/^[a-z0-9-]{1,32}$/.test(connection) || !tool || tool.length > 200) return null;
    return { kind: 'mcp', connection, method: '', target: tool };
  }
  return null;
}

export function describeBlock(spec: BlockSpec): string {
  return spec.kind === 'http' ? `${spec.connection} ${spec.method} ${spec.target}` : `${spec.connection}/${spec.target}`;
}

export class BlocklistService {
  constructor(private readonly store: Store) {}

  list(projectId: string): BlockedRequest[] {
    return this.store
      .all<BlockRow>('SELECT * FROM blocked_requests WHERE project_id = ? ORDER BY created_at DESC, connection, target', projectId)
      .map(fromRow);
  }

  count(projectId: string): number {
    return this.store.get<{ n: number }>('SELECT COUNT(*) AS n FROM blocked_requests WHERE project_id = ?', projectId)?.n ?? 0;
  }

  /** Adds the requests not blocked yet; returns only the new entries. */
  add(projectId: string, specs: BlockSpec[], by: { id: string; username: string } | null): BlockedRequest[] {
    const now = Date.now();
    return this.store.tx(() => {
      const added: BlockedRequest[] = [];
      for (const spec of specs) {
        const id = newId();
        const { changes } = this.store.run(
          `INSERT OR IGNORE INTO blocked_requests (id, project_id, kind, connection, method, target, created_by, created_name, created_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
          id,
          projectId,
          spec.kind,
          spec.connection,
          spec.method,
          spec.target,
          by?.id ?? null,
          by?.username ?? null,
          now,
        );
        if (changes) added.push(fromRow(this.store.get<BlockRow>('SELECT * FROM blocked_requests WHERE id = ?', id)!));
      }
      return added;
    });
  }

  /** Removes the given entries of the project; returns the ones that existed. */
  remove(projectId: string, ids: string[]): BlockedRequest[] {
    return this.store.tx(() => {
      const removed: BlockedRequest[] = [];
      for (const id of ids) {
        const row = this.store.get<BlockRow>('SELECT * FROM blocked_requests WHERE id = ? AND project_id = ?', id, projectId);
        if (!row) continue;
        this.store.run('DELETE FROM blocked_requests WHERE id = ?', id);
        removed.push(fromRow(row));
      }
      return removed;
    });
  }

  /** True (and counted as a hit) when this HTTP request is blocked. `path` is the sanitised agent path. */
  checkHttp(projectId: string, connection: string, method: string, path: string): boolean {
    return this.hit(projectId, 'http', connection, method.toUpperCase(), normalizeBlockPath(path));
  }

  /** True (and counted as a hit) when this MCP tool is blocked. */
  checkTool(projectId: string, connection: string, tool: string): boolean {
    return this.hit(projectId, 'mcp', connection, '', tool);
  }

  /** Blocked tool names of one MCP connection, to leave them out of tools/list. */
  blockedTools(projectId: string, connection: string): Set<string> {
    const rows = this.store.all<{ target: string }>(
      "SELECT target FROM blocked_requests WHERE project_id = ? AND kind = 'mcp' AND connection = ?",
      projectId,
      connection,
    );
    return new Set(rows.map((r) => r.target));
  }

  private hit(projectId: string, kind: BlockKind, connection: string, method: string, target: string): boolean {
    const { changes } = this.store.run(
      `UPDATE blocked_requests SET hits = hits + 1, last_hit_at = ?
       WHERE project_id = ? AND kind = ? AND connection = ? AND method = ? AND target = ?`,
      Date.now(),
      projectId,
      kind,
      connection,
      method,
      target,
    );
    return changes > 0;
  }
}
