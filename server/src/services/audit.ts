import { sha256Hex } from '../crypto/random.js';
import type { Store } from '../db/store.js';
import { auditStatsSince, auditStatsSummary, countAuditRow, type StatsSinceSummary, type StatsSummary } from './auditStats.js';

export type ActorType = 'user' | 'agent' | 'system';
export type Outcome = 'success' | 'denied' | 'error';

export interface AuditInput {
  actorType: ActorType;
  actorId?: string | null;
  actorName?: string | null;
  projectId?: string | null;
  action: string;
  target?: string | null;
  outcome: Outcome;
  /** Metadata only. Never put secret values, request bodies or tokens here. */
  detail?: Record<string, unknown> | null;
  ip?: string | null;
}

export interface AuditRow {
  id: number;
  ts: number;
  actor_type: ActorType;
  actor_id: string | null;
  actor_name: string | null;
  project_id: string | null;
  action: string;
  target: string | null;
  outcome: Outcome;
  detail: string | null;
  ip: string | null;
  prev_hash: string;
  hash: string;
}

const GENESIS = '0'.repeat(64);
/** Rows verified between two yields to the event loop. */
const VERIFY_CHUNK = 2000;
/** Rows deleted per transaction when pruning. */
const PRUNE_CHUNK = 2000;
const DAY_MS = 86_400_000;

/** meta key: days to keep entries (0 or missing = forever). */
const RETENTION_KEY = 'audit_retention_days';
/** meta key: id and hash of the last pruned entry; the oldest kept entry chains to it. */
const ANCHOR_KEY = 'audit_anchor';

export const RETENTION_MIN_DAYS = 7;
export const RETENTION_MAX_DAYS = 3650;

export interface VerifyResult {
  ok: boolean;
  checked: number;
  brokenAt?: number;
  /** Entries up to this id were removed by retention; checking starts after it. */
  prunedThrough?: number;
}

interface Anchor {
  id: number;
  hash: string;
}

function entryHash(prev: string, row: Omit<AuditRow, 'id' | 'prev_hash' | 'hash'>): string {
  const canonical = JSON.stringify([
    row.ts,
    row.actor_type,
    row.actor_id,
    row.actor_name,
    row.project_id,
    row.action,
    row.target,
    row.outcome,
    row.detail,
    row.ip,
  ]);
  return sha256Hex(`${prev}|${canonical}`);
}

/**
 * Append-only audit log. Each row stores the hash of the previous row, so editing
 * or deleting a row in the database breaks the chain and is detected by verify().
 * Retention removes the oldest rows only, keeping the last removed hash as an anchor.
 */
export type AuditSink = (line: string) => void;

export class AuditLog {
  private lastHash: string;

  /**
   * @param sink optional off-host copy (e.g. stdout for a log shipper). It receives
   *   the entry with its chain hash, so a remote copy can prove the local log was
   *   not rewritten later.
   */
  constructor(
    private readonly store: Store,
    private readonly sink?: AuditSink,
  ) {
    this.lastHash = store.get<{ hash: string }>('SELECT hash FROM audit_log ORDER BY id DESC LIMIT 1')?.hash ?? this.anchor()?.hash ?? GENESIS;
  }

  private anchor(): Anchor | null {
    const raw = this.store.getMeta(ANCHOR_KEY);
    return raw ? (JSON.parse(raw) as Anchor) : null;
  }

  record(input: AuditInput): void {
    const row = {
      ts: Date.now(),
      actor_type: input.actorType,
      actor_id: input.actorId ?? null,
      actor_name: input.actorName ?? null,
      project_id: input.projectId ?? null,
      action: input.action,
      target: input.target ?? null,
      outcome: input.outcome,
      detail: input.detail ? JSON.stringify(input.detail) : null,
      ip: input.ip ?? null,
    };
    const prevHash = this.lastHash;
    const hash = entryHash(prevHash, row);
    this.store.tx(() => {
      this.store.run(
        `INSERT INTO audit_log (ts, actor_type, actor_id, actor_name, project_id, action, target, outcome, detail, ip, prev_hash, hash)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        row.ts,
        row.actor_type,
        row.actor_id,
        row.actor_name,
        row.project_id,
        row.action,
        row.target,
        row.outcome,
        row.detail,
        row.ip,
        this.lastHash,
        hash,
      );
      countAuditRow(this.store, row);
    });
    this.lastHash = hash;
    if (this.sink) {
      try {
        this.sink(JSON.stringify({ type: 'keynest.audit', ...row, detail: input.detail ?? null, prev_hash: prevHash, hash }));
      } catch {
        // A failing sink must never break the request being audited.
      }
    }
  }

  /**
   * Newest entries first. `projectIds` limits results to those projects (null = no limit;
   * [] = nothing); `action` is a prefix (`secret.` or `proxy.http`).
   */
  list(opts: { projectId?: string; projectIds?: string[] | null; before?: number; limit?: number; action?: string; actorType?: string }): AuditRow[] {
    const where: string[] = [];
    const params: (string | number)[] = [];
    if (opts.projectIds) {
      where.push(opts.projectIds.length ? `project_id IN (${opts.projectIds.map(() => '?').join(', ')})` : '0');
      params.push(...opts.projectIds);
    }
    if (opts.projectId) {
      where.push('project_id = ?');
      params.push(opts.projectId);
    }
    if (opts.before) {
      where.push('id < ?');
      params.push(opts.before);
    }
    if (opts.actorType) {
      where.push('actor_type = ?');
      params.push(opts.actorType);
    }
    const limit = Math.min(Math.max(opts.limit ?? 100, 1), 500);
    const query = (extra: string[], extraParams: string[]) => {
      const all = [...where, ...extra];
      const sql = `SELECT * FROM audit_log ${all.length ? `WHERE ${all.join(' AND ')}` : ''} ORDER BY id DESC LIMIT ${limit}`;
      return this.store.all<AuditRow>(sql, ...params, ...extraParams);
    };
    if (!opts.action) return query([], []);
    // A prefix matches a few distinct actions. Walking idx_audit_action once per action keeps
    // each walk in id order; one range over the index would sort every matching row.
    return this.actionsWithPrefix(opts.action)
      .flatMap((action) => query(['action = ?'], [action]))
      .sort((a, b) => b.id - a.id)
      .slice(0, limit);
  }

  /** The entries with these ids that are still in the log, in id order. */
  byIds(ids: number[]): AuditRow[] {
    if (!ids.length) return [];
    return this.store.all<AuditRow>(`SELECT * FROM audit_log WHERE id IN (${ids.map(() => '?').join(', ')}) ORDER BY id`, ...ids);
  }

  /** Distinct logged actions starting with `prefix`, found with one index seek each. */
  private actionsWithPrefix(prefix: string): string[] {
    const upper = `${prefix}\u{10FFFF}`;
    const next = (after: string, inclusive: boolean) =>
      this.store.get<{ a: string | null }>(`SELECT min(action) AS a FROM audit_log WHERE action ${inclusive ? '>=' : '>'} ? AND action < ?`, after, upper)?.a ?? null;
    const found: string[] = [];
    for (let a = next(prefix, true); a !== null; a = next(a, false)) found.push(a);
    return found;
  }

  // ------------------------------------------------------- verify and prune

  /** Verify and prune both walk the chain in chunks: they run one at a time. */
  private queue: Promise<unknown> = Promise.resolve();
  private closing = false;
  private verifying: Promise<VerifyResult> | null = null;

  private exclusive<T>(fn: () => Promise<T>): Promise<T> {
    const run = this.queue.then(fn, fn);
    this.queue = run.catch(() => undefined);
    return run;
  }

  /** Yields to the event loop; false once close() was called. */
  private async pause(): Promise<boolean> {
    await new Promise<void>((resolve) => setImmediate(resolve));
    return !this.closing;
  }

  /** Stops chunked work at its next pause and waits for it. Call before closing the store. */
  async close(): Promise<void> {
    this.closing = true;
    await this.queue;
  }

  /**
   * Checks the hash chain from the oldest kept entry. Reads in chunks and yields between them,
   * so a long log does not stall the server; entries added meanwhile are left for the next
   * run. Concurrent calls share one run.
   */
  verify(): Promise<VerifyResult> {
    this.verifying ??= this.exclusive(() => this.runVerify()).finally(() => {
      this.verifying = null;
    });
    return this.verifying;
  }

  private async runVerify(): Promise<VerifyResult> {
    const end = this.store.get<{ id: number | null }>('SELECT max(id) AS id FROM audit_log')?.id ?? 0;
    const anchor = this.anchor();
    const base = anchor ? { prunedThrough: anchor.id } : {};
    let prev = anchor?.hash ?? GENESIS;
    let checked = 0;
    let after = 0;
    for (;;) {
      const rows = this.store.all<AuditRow>('SELECT * FROM audit_log WHERE id > ? AND id <= ? ORDER BY id LIMIT ?', after, end, VERIFY_CHUNK);
      for (const row of rows) {
        if (row.prev_hash !== prev || entryHash(prev, row) !== row.hash) {
          return { ok: false, checked, brokenAt: row.id, ...base };
        }
        prev = row.hash;
        checked++;
      }
      if (rows.length < VERIFY_CHUNK) return { ok: true, checked, ...base };
      after = rows[rows.length - 1]!.id;
      if (!(await this.pause())) throw new Error('The audit log is closing');
    }
  }

  /** Days entries are kept; 0 = forever. */
  retentionDays(): number {
    const days = Number(this.store.getMeta(RETENTION_KEY) ?? 0);
    return Number.isInteger(days) && days > 0 ? days : 0;
  }

  setRetentionDays(days: number): void {
    if (!Number.isInteger(days) || (days !== 0 && (days < RETENTION_MIN_DAYS || days > RETENTION_MAX_DAYS))) {
      throw new Error(`Retention must be 0 (keep forever) or ${RETENTION_MIN_DAYS}-${RETENTION_MAX_DAYS} days`);
    }
    this.store.setMeta(RETENTION_KEY, String(days));
  }

  /**
   * Deletes entries older than the retention period, oldest first, in chunks. The hash of the
   * last deleted entry is kept as the anchor the oldest kept entry chains to, so the rest of
   * the log still verifies; the prune itself is logged as `system.audit_prune`.
   */
  prune(now = Date.now()): Promise<{ deleted: number }> {
    return this.exclusive(() => this.runPrune(now));
  }

  private async runPrune(now: number): Promise<{ deleted: number }> {
    const days = this.retentionDays();
    if (!days) return { deleted: 0 };
    const firstKept = this.firstIdFrom(now - days * DAY_MS);
    let deleted = 0;
    let anchor: Anchor | null = null;
    for (;;) {
      const last = this.store.get<Anchor>(
        'SELECT id, hash FROM (SELECT id, hash FROM audit_log WHERE id < ? ORDER BY id LIMIT ?) ORDER BY id DESC LIMIT 1',
        firstKept,
        PRUNE_CHUNK,
      );
      if (!last) break;
      deleted += this.store.tx(() => {
        const { changes } = this.store.run('DELETE FROM audit_log WHERE id <= ?', last.id);
        this.store.setMeta(ANCHOR_KEY, JSON.stringify(last));
        return changes;
      });
      anchor = last;
      if (!(await this.pause())) break;
    }
    if (anchor) {
      this.record({
        actorType: 'system',
        action: 'system.audit_prune',
        outcome: 'success',
        detail: { deleted, throughId: anchor.id, anchorHash: anchor.hash, retentionDays: days },
      });
    }
    return { deleted };
  }

  /**
   * Smallest id logged at or after `ts` (max id + 1 if none), by binary search on the primary
   * key: timestamps grow with ids. If the clock was set back, entries near the boundary may
   * be kept or removed a little early or late.
   */
  private firstIdFrom(ts: number): number {
    const at = (id: number) => this.store.get<{ id: number; ts: number }>('SELECT id, ts FROM audit_log WHERE id >= ? ORDER BY id LIMIT 1', id);
    let lo = this.store.get<{ id: number | null }>('SELECT min(id) AS id FROM audit_log')?.id ?? 1;
    let hi = (this.store.get<{ id: number | null }>('SELECT max(id) AS id FROM audit_log')?.id ?? 0) + 1;
    while (lo < hi) {
      const mid = Math.floor((lo + hi) / 2);
      const row = at(mid);
      if (!row || row.ts >= ts) hi = mid;
      else lo = row.id + 1;
    }
    return at(lo)?.id ?? lo;
  }

  /** Dashboard figures from the rollup tables (see auditStats.ts). */
  stats(opts: { days: number; now: number; scope: string[] | null; projectId?: string }): StatsSummary {
    return auditStatsSummary(this.store, opts);
  }

  /** Dashboard figures since a recent moment, such as the viewer's local midnight (see auditStatsSince). */
  statsSince(opts: { since: number; now: number; scope: string[] | null; projectId?: string }): StatsSinceSummary {
    return auditStatsSince(this.store, this.firstIdFrom(opts.since), opts);
  }
}
