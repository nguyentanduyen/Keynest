import type { Store } from '../db/store.js';

/**
 * Rollups of agent traffic for the dashboard, kept next to the audit log so /stats never
 * scans raw rows. They are derived data, outside the hash chain: `rebuildAuditStats`
 * recomputes them from `audit_log` at any time.
 *
 * - `audit_stats_daily`: per UTC day, project, connection slug, agent and outcome. The
 *   dashboard window starts on a day boundary, so daily buckets give exact totals.
 * - `audit_stats_hourly`: per hour, project and outcome, only for the "last 24 hours" figure.
 */

export const STATS_ACTIONS = ['proxy.http', 'proxy.git', 'mcp.tool_call', 'agent.auth'] as const;

const HOUR_MS = 3_600_000;
const DAY_MS = 86_400_000;

type Outcome = 'success' | 'denied' | 'error';

export interface StatsRow {
  ts: number;
  actor_type: string;
  actor_name: string | null;
  project_id: string | null;
  action: string;
  target: string | null;
  outcome: string;
}

const normOutcome = (o: string): Outcome => (o === 'success' || o === 'denied' ? o : 'error');

/** Connection slug of an agent call: the target up to the first space or slash ('' for none). */
export function statsSlug(action: string, target: string | null): string {
  if (action === 'agent.auth' || !target) return '';
  return target.split(/[ /]/, 1)[0] ?? target;
}

const UPSERT_DAILY = `
  INSERT INTO audit_stats_daily (day, project_id, slug, agent, outcome, calls, last_ts) VALUES (?, ?, ?, ?, ?, 1, ?)
  ON CONFLICT (day, project_id, slug, agent, outcome) DO UPDATE SET calls = calls + 1, last_ts = max(last_ts, excluded.last_ts)`;
const UPSERT_HOURLY = `
  INSERT INTO audit_stats_hourly (hour, project_id, outcome, calls) VALUES (?, ?, ?, 1)
  ON CONFLICT (hour, project_id, outcome) DO UPDATE SET calls = calls + 1`;

/** Hourly buckets are only read for the last 24 hours; older ones are dropped. */
const HOURLY_KEEP_MS = 48 * HOUR_MS;
const lastPrune = new WeakMap<Store, number>();

/** Counts one audit row in the rollups, if it is agent traffic. Call inside the insert's transaction. */
export function countAuditRow(store: Store, row: StatsRow): void {
  if (row.actor_type !== 'agent' || !(STATS_ACTIONS as readonly string[]).includes(row.action)) return;
  const outcome = normOutcome(row.outcome);
  const project = row.project_id ?? '';
  const hour = Math.floor(row.ts / HOUR_MS) * HOUR_MS;
  store.run(UPSERT_DAILY, Math.floor(row.ts / DAY_MS) * DAY_MS, project, statsSlug(row.action, row.target), row.actor_name ?? '', outcome, row.ts);
  store.run(UPSERT_HOURLY, hour, project, outcome);
  if (hour > (lastPrune.get(store) ?? 0)) {
    store.run('DELETE FROM audit_stats_hourly WHERE hour < ?', hour - HOURLY_KEEP_MS);
    lastPrune.set(store, hour);
  }
}

// Same rules as countAuditRow/statsSlug, in SQL, for backfilling from audit_log.
const SOURCE = `
  FROM (
    SELECT ts,
           coalesce(project_id, '') AS project_id,
           coalesce(actor_name, '') AS agent,
           CASE WHEN outcome IN ('success', 'denied') THEN outcome ELSE 'error' END AS outcome,
           CASE
             WHEN action = 'agent.auth' OR target IS NULL OR target = '' THEN ''
             WHEN instr(target, ' ') = 0 AND instr(target, '/') = 0 THEN target
             WHEN instr(target, ' ') = 0 THEN substr(target, 1, instr(target, '/') - 1)
             WHEN instr(target, '/') = 0 THEN substr(target, 1, instr(target, ' ') - 1)
             ELSE substr(target, 1, min(instr(target, ' '), instr(target, '/')) - 1)
           END AS slug
    FROM audit_log
    WHERE actor_type = 'agent' AND action IN (${STATS_ACTIONS.map((a) => `'${a}'`).join(', ')})
  )`;

/** SQL that empties the rollups and recomputes them from audit_log. */
export const REBUILD_AUDIT_STATS_SQL = `
  DELETE FROM audit_stats_daily;
  DELETE FROM audit_stats_hourly;
  INSERT INTO audit_stats_daily (day, project_id, slug, agent, outcome, calls, last_ts)
    SELECT (ts / ${DAY_MS}) * ${DAY_MS}, project_id, slug, agent, outcome, count(*), max(ts) ${SOURCE}
    GROUP BY 1, project_id, slug, agent, outcome;
  INSERT INTO audit_stats_hourly (hour, project_id, outcome, calls)
    SELECT (ts / ${HOUR_MS}) * ${HOUR_MS}, project_id, outcome, count(*) ${SOURCE}
    WHERE ts >= (CAST(strftime('%s', 'now') AS INTEGER) * 1000 / ${HOUR_MS}) * ${HOUR_MS} - ${HOURLY_KEEP_MS}
    GROUP BY 1, project_id, outcome;
`;

export function rebuildAuditStats(store: Store): void {
  store.tx(() => store.db.exec(REBUILD_AUDIT_STATS_SQL));
}

type Counts = Record<Outcome, number>;
const zero = (): Counts => ({ success: 0, denied: 0, error: 0 });

export interface StatsSummary {
  range: { from: number; to: number; days: number };
  totals: Counts;
  /** The last 24 whole or partial hours: may include up to an hour more than 24h. */
  last24h: Counts;
  perDay: Array<{ day: string } & Counts>;
  byConnection: Array<{ projectId: string; slug: string; calls: number; denied: number; errors: number; lastTs: number }>;
  byAgent: Array<{ name: string; calls: number }>;
  byProject: Array<{ id: string; calls: number }>;
}

/**
 * Dashboard figures for the last `days` days (UTC, today included).
 * `scope` limits to those projects (null = no limit; [] = nothing); `projectId` to one project.
 */
export function auditStatsSummary(
  store: Store,
  opts: { days: number; now: number; scope: string[] | null; projectId?: string },
): StatsSummary {
  const { days, now } = opts;
  const from = Math.floor((now - (days - 1) * DAY_MS) / DAY_MS) * DAY_MS;

  let filter = '';
  const fp: string[] = [];
  if (opts.projectId) {
    filter = 'AND project_id = ?';
    fp.push(opts.projectId);
  } else if (opts.scope) {
    filter = opts.scope.length ? `AND project_id IN (${opts.scope.map(() => '?').join(', ')})` : 'AND 0';
    fp.push(...opts.scope);
  }

  const perDayMap = new Map<string, Counts>();
  for (let t = from; t <= now; t += DAY_MS) perDayMap.set(new Date(t).toISOString().slice(0, 10), zero());
  const totals = zero();
  for (const r of store.all<{ day: number; outcome: Outcome; n: number }>(
    `SELECT day, outcome, sum(calls) AS n FROM audit_stats_daily WHERE day >= ? ${filter} GROUP BY day, outcome`,
    from,
    ...fp,
  )) {
    totals[r.outcome] += r.n;
    const day = perDayMap.get(new Date(r.day).toISOString().slice(0, 10));
    if (day) day[r.outcome] += r.n;
  }

  const last24h = zero();
  for (const r of store.all<{ outcome: Outcome; n: number }>(
    `SELECT outcome, sum(calls) AS n FROM audit_stats_hourly WHERE hour >= ? ${filter} GROUP BY outcome`,
    Math.floor((now - DAY_MS) / HOUR_MS) * HOUR_MS,
    ...fp,
  )) {
    last24h[r.outcome] += r.n;
  }

  const byConnection = store.all<StatsSummary['byConnection'][number]>(
    `SELECT project_id AS projectId, slug, sum(calls) AS calls,
            sum(CASE WHEN outcome = 'denied' THEN calls ELSE 0 END) AS denied,
            sum(CASE WHEN outcome = 'error' THEN calls ELSE 0 END) AS errors,
            max(last_ts) AS lastTs
     FROM audit_stats_daily WHERE day >= ? AND slug <> '' ${filter}
     GROUP BY project_id, slug ORDER BY calls DESC, project_id, slug LIMIT 50`,
    from,
    ...fp,
  );
  const byAgent = store.all<{ name: string; calls: number }>(
    `SELECT agent AS name, sum(calls) AS calls FROM audit_stats_daily WHERE day >= ? AND agent <> '' ${filter}
     GROUP BY agent ORDER BY calls DESC, agent LIMIT 8`,
    from,
    ...fp,
  );
  const byProject = store.all<{ id: string; calls: number }>(
    `SELECT project_id AS id, sum(calls) AS calls FROM audit_stats_daily WHERE day >= ? AND project_id <> '' ${filter}
     GROUP BY project_id ORDER BY calls DESC, project_id LIMIT 8`,
    from,
    ...fp,
  );

  return {
    range: { from, to: now, days },
    totals,
    last24h,
    perDay: [...perDayMap.entries()].map(([day, v]) => ({ day, ...v })),
    byConnection,
    byAgent,
    byProject,
  };
}
