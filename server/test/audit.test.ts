import { afterEach, describe, expect, it, vi } from 'vitest';
import { Store } from '../src/db/store.js';
import { AuditLog, type AuditInput } from '../src/services/audit.js';
import { rebuildAuditStats, statsSlug } from '../src/services/auditStats.js';

const HOUR = 3_600_000;
const DAY = 86_400_000;

afterEach(() => {
  vi.useRealTimers();
});

/** Deterministic pseudo-random numbers, so a failure can be replayed. */
function rng(seed: number) {
  let s = seed;
  return () => {
    s = (s * 1_103_515_245 + 12_345) % 2 ** 31;
    return s / 2 ** 31;
  };
}

/** Records `count` mixed entries spread over `spanDays` before `end`, oldest first. */
function fill(log: AuditLog, count: number, end: number, spanDays: number, seed = 1) {
  const rand = rng(seed);
  const pick = <T>(a: readonly T[]) => a[Math.floor(rand() * a.length)]!;
  const projects = ['p1', 'p2', 'p3', null] as const;
  const agents = ['a1', 'a2', 'a3', 'a4', null] as const;
  const targets = ['github GET /repos/x', 'jira/search', 'plane', 'slack POST /chat', '/leading-slash', '', null] as const;
  const outcomes = ['success', 'success', 'success', 'denied', 'error'] as const;
  const actions = ['proxy.http', 'proxy.http', 'mcp.tool_call', 'agent.auth', 'mcp.list_tools'] as const;
  vi.useFakeTimers({ toFake: ['Date'] });
  const times = Array.from({ length: count }, () => end - 1 - Math.floor(rand() * spanDays * DAY)).sort((a, b) => a - b);
  for (const ts of times) {
    vi.setSystemTime(ts);
    const agent = rand() < 0.85;
    const input: AuditInput = agent
      ? { actorType: 'agent', actorName: pick(agents), projectId: pick(projects), action: pick(actions), target: pick(targets), outcome: pick(outcomes) }
      : { actorType: pick(['user', 'system'] as const), actorName: 'admin', projectId: pick(projects), action: pick(['secret.rotate', 'token.create', 'system.unseal']), target: 'x', outcome: 'success' };
    log.record(input);
  }
  vi.useRealTimers();
}

/** The /stats aggregation as it was before the rollup tables, over raw audit rows. */
function referenceStats(store: Store, days: number, now: number) {
  const from = Math.floor((now - (days - 1) * DAY) / DAY) * DAY;
  const rows = store.all<{ ts: number; action: string; target: string | null; outcome: string; actor_name: string | null; project_id: string | null }>(
    `SELECT ts, action, target, outcome, actor_name, project_id FROM audit_log
     WHERE actor_type = 'agent' AND action IN ('proxy.http', 'mcp.tool_call', 'agent.auth') AND ts >= ?`,
    from,
  );
  const perDay = new Map<string, { success: number; denied: number; error: number }>();
  for (let t = from; t <= now; t += DAY) perDay.set(new Date(t).toISOString().slice(0, 10), { success: 0, denied: 0, error: 0 });
  const byConnection = new Map<string, { calls: number; denied: number; errors: number; lastTs: number }>();
  const byAgent = new Map<string, number>();
  const byProject = new Map<string, number>();
  const totals = { success: 0, denied: 0, error: 0 };
  const last24h = { success: 0, denied: 0, error: 0 };
  for (const row of rows) {
    const outcome = (row.outcome === 'success' || row.outcome === 'denied' ? row.outcome : 'error') as keyof typeof totals;
    totals[outcome]++;
    if (row.ts >= now - DAY) last24h[outcome]++;
    const day = perDay.get(new Date(row.ts).toISOString().slice(0, 10));
    if (day) day[outcome]++;
    if (row.action !== 'agent.auth' && row.target) {
      const slug = row.target.split(/[ /]/, 1)[0] ?? row.target;
      const key = `${row.project_id ?? ''}:${slug}`;
      const entry = byConnection.get(key) ?? { calls: 0, denied: 0, errors: 0, lastTs: 0 };
      entry.calls++;
      if (outcome === 'denied') entry.denied++;
      if (outcome === 'error') entry.errors++;
      entry.lastTs = Math.max(entry.lastTs, row.ts);
      byConnection.set(key, entry);
    }
    if (row.actor_name) byAgent.set(row.actor_name, (byAgent.get(row.actor_name) ?? 0) + 1);
    if (row.project_id) byProject.set(row.project_id, (byProject.get(row.project_id) ?? 0) + 1);
  }
  return {
    totals,
    last24h,
    perDay: [...perDay.entries()].map(([day, v]) => ({ day, ...v })),
    byConnection: [...byConnection.entries()]
      .map(([key, v]) => {
        const [projectId, slug] = key.split(':') as [string, string];
        return { projectId, slug, ...v };
      })
      // The old code also listed a nameless "connection" for targets starting with "/".
      .filter((c) => c.slug !== ''),
    byAgent: [...byAgent.entries()].map(([name, calls]) => ({ name, calls })),
    byProject: [...byProject.entries()].map(([id, calls]) => ({ id, calls })),
  };
}

const byKey = <T>(key: (v: T) => string) => (a: T, b: T) => key(a).localeCompare(key(b));

describe('audit stats rollups', () => {
  it('give the same dashboard figures as aggregating the raw log', () => {
    const store = new Store(':memory:');
    const log = new AuditLog(store);
    const now = Math.floor(Date.now() / HOUR) * HOUR;
    fill(log, 4000, now, 40);

    for (const days of [1, 7, 30]) {
      const got = log.stats({ days, now, scope: null });
      const want = referenceStats(store, days, now);
      expect(got.totals).toEqual(want.totals);
      // The old code counted "last 24h" only within the window, so with days=1 it stopped at
      // midnight. The rollup always covers 24 hours: compare with a window that holds them.
      expect(got.last24h).toEqual(referenceStats(store, 2, now).last24h);
      expect(got.perDay).toEqual(want.perDay);
      const conn = byKey<{ projectId: string; slug: string }>((c) => `${c.projectId}:${c.slug}`);
      expect([...got.byConnection].sort(conn)).toEqual([...want.byConnection].sort(conn));
      expect([...got.byAgent].sort(byKey((a) => a.name))).toEqual(want.byAgent.sort(byKey((a) => a.name)));
      expect([...got.byProject].sort(byKey((p) => p.id))).toEqual(want.byProject.sort(byKey((p) => p.id)));
    }
    store.close();
  });

  it('counts "today" from a local midnight, per hour, straight from the log', () => {
    const store = new Store(':memory:');
    const log = new AuditLog(store);
    const now = Date.now();
    fill(log, 3000, now, 3, 11);
    // A midnight in UTC+7: not a UTC day boundary, so the daily rollups cannot answer it.
    const since = Math.floor((now + 7 * HOUR) / DAY) * DAY - 7 * HOUR;
    const rows = store.all<{ ts: number; action: string; target: string | null; outcome: string; actor_name: string | null; project_id: string | null }>(
      `SELECT ts, action, target, outcome, actor_name, project_id FROM audit_log
       WHERE actor_type = 'agent' AND action IN ('proxy.http', 'proxy.git', 'mcp.tool_call', 'agent.auth') AND ts >= ?`,
      since,
    );
    const norm = (o: string) => (o === 'success' || o === 'denied' ? o : 'error');

    const got = log.statsSince({ since, now, scope: null });
    expect(got.range).toEqual({ from: since, to: now, days: 1 });
    expect(got.totals.success + got.totals.denied + got.totals.error).toBe(rows.length);
    expect(got.totals.denied).toBe(rows.filter((r) => norm(r.outcome) === 'denied').length);
    expect(got.perHour[0]!.hour).toBe(since);
    expect(got.perHour.every((h, i) => h.hour === since + i * HOUR)).toBe(true);
    expect(got.perHour.reduce((n, h) => n + h.success + h.denied + h.error, 0)).toBe(rows.length);
    for (const h of got.perHour) {
      expect(h.success + h.denied + h.error).toBe(rows.filter((r) => r.ts >= h.hour && r.ts < h.hour + HOUR).length);
    }
    const agents = new Map<string, number>();
    for (const r of rows) if (r.actor_name) agents.set(r.actor_name, (agents.get(r.actor_name) ?? 0) + 1);
    expect([...got.byAgent].sort(byKey((a) => a.name))).toEqual([...agents].map(([name, calls]) => ({ name, calls })).sort(byKey((a) => a.name)));
    const github = rows.filter((r) => r.project_id === 'p1' && r.action !== 'agent.auth' && r.target?.startsWith('github'));
    expect(got.byConnection.find((c) => c.projectId === 'p1' && c.slug === 'github')?.calls ?? 0).toBe(github.length);

    const p2 = log.statsSince({ since, now, scope: null, projectId: 'p2' });
    expect(p2.totals.success + p2.totals.denied + p2.totals.error).toBe(rows.filter((r) => r.project_id === 'p2').length);
    expect(log.statsSince({ since, now, scope: [] }).totals).toEqual({ success: 0, denied: 0, error: 0 });
    store.close();
  });

  it('limits figures to the projects in scope', () => {
    const store = new Store(':memory:');
    const log = new AuditLog(store);
    const now = Math.floor(Date.now() / HOUR) * HOUR;
    fill(log, 1500, now, 10, 7);
    const all = log.stats({ days: 30, now, scope: null });
    const p1 = log.stats({ days: 30, now, scope: ['p1'] });
    const p2 = log.stats({ days: 30, now, scope: null, projectId: 'p2' });
    const none = log.stats({ days: 30, now, scope: [] });

    expect(p1.byProject.map((p) => p.id)).toEqual(['p1']);
    expect(p1.byConnection.every((c) => c.projectId === 'p1')).toBe(true);
    expect(p1.totals.success + p1.totals.denied + p1.totals.error).toBe(all.byProject.find((p) => p.id === 'p1')!.calls);
    expect(p2.byProject.map((p) => p.id)).toEqual(['p2']);
    expect(none.totals).toEqual({ success: 0, denied: 0, error: 0 });
    expect(none.byAgent).toEqual([]);
    store.close();
  });

  it('can be rebuilt from the log with the same result as counting on write', () => {
    const store = new Store(':memory:');
    const log = new AuditLog(store);
    const now = Math.floor(Date.now() / HOUR) * HOUR;
    fill(log, 2500, now, 20, 3);
    const daily = () => store.all('SELECT * FROM audit_stats_daily ORDER BY day, project_id, slug, agent, outcome');
    // Rebuilding keeps fewer old hourly buckets than counting does between two prunes.
    const hourly = () => store.all('SELECT * FROM audit_stats_hourly WHERE hour >= ? ORDER BY hour, project_id, outcome', now - 24 * HOUR);
    const counted = { daily: daily(), hourly: hourly() };
    expect(counted.daily.length).toBeGreaterThan(0);
    expect(counted.hourly.length).toBeGreaterThan(0);

    rebuildAuditStats(store);
    expect(daily()).toEqual(counted.daily);
    expect(hourly()).toEqual(counted.hourly);
    store.close();
  });

  it('drops hourly buckets older than two days', () => {
    const store = new Store(':memory:');
    const log = new AuditLog(store);
    const now = Math.floor(Date.now() / HOUR) * HOUR;
    fill(log, 800, now, 10, 5);
    const oldest = store.get<{ h: number }>('SELECT min(hour) AS h FROM audit_stats_hourly')!.h;
    expect(oldest).toBeGreaterThanOrEqual(now - 49 * HOUR);
    store.close();
  });

  it('takes the connection slug up to the first space or slash', () => {
    expect(statsSlug('proxy.http', 'github GET /repos')).toBe('github');
    expect(statsSlug('mcp.tool_call', 'jira/search_issues')).toBe('jira');
    expect(statsSlug('proxy.http', 'plane')).toBe('plane');
    expect(statsSlug('proxy.http', '/x')).toBe('');
    expect(statsSlug('agent.auth', 'project-slug')).toBe('');
    expect(statsSlug('proxy.http', null)).toBe('');
  });
});

describe('audit list filters', () => {
  it('matches an action prefix across several actions, newest first', () => {
    const store = new Store(':memory:');
    const log = new AuditLog(store);
    const actions = ['secret.create', 'proxy.http', 'secret.rotate', 'proxy.httpx', 'secrets.other', 'secret.delete', 'proxy.http'];
    for (let i = 0; i < 70; i++) log.record({ actorType: i % 3 ? 'agent' : 'user', action: actions[i % actions.length]!, outcome: 'success' });

    const secrets = log.list({ action: 'secret.', limit: 500 });
    expect(secrets.length).toBe(30);
    expect(new Set(secrets.map((r) => r.action))).toEqual(new Set(['secret.create', 'secret.rotate', 'secret.delete']));
    expect(secrets.map((r) => r.id)).toEqual([...secrets.map((r) => r.id)].sort((a, b) => b - a));

    const page = log.list({ action: 'secret.', limit: 7 });
    expect(page.map((r) => r.id)).toEqual(secrets.slice(0, 7).map((r) => r.id));
    const next = log.list({ action: 'secret.', limit: 7, before: page[6]!.id });
    expect(next.map((r) => r.id)).toEqual(secrets.slice(7, 14).map((r) => r.id));

    expect(new Set(log.list({ action: 'proxy.http', limit: 500 }).map((r) => r.action))).toEqual(new Set(['proxy.http', 'proxy.httpx']));
    const agentSecrets = log.list({ action: 'secret.', actorType: 'agent', limit: 500 });
    expect(agentSecrets.every((r) => r.actor_type === 'agent' && r.action.startsWith('secret.'))).toBe(true);
    expect(log.list({ action: 'nothing.', limit: 500 })).toEqual([]);
    store.close();
  });
});

describe('audit retention', () => {
  /** One entry per hour for `days` days before `end`, oldest first. */
  function hourly(log: AuditLog, end: number, days: number) {
    vi.useFakeTimers({ toFake: ['Date'] });
    for (let ts = end - days * DAY; ts < end; ts += HOUR) {
      vi.setSystemTime(ts);
      log.record({ actorType: 'agent', actorName: 'a1', projectId: 'p1', action: 'proxy.http', target: 'github GET /', outcome: 'success' });
    }
    vi.useRealTimers();
  }
  const count = (store: Store) => store.get<{ n: number }>('SELECT count(*) AS n FROM audit_log')!.n;

  it('keeps everything until a retention period is set', async () => {
    const store = new Store(':memory:');
    const log = new AuditLog(store);
    hourly(log, Date.now(), 20);
    expect(log.retentionDays()).toBe(0);
    expect(await log.prune()).toEqual({ deleted: 0 });
    expect(count(store)).toBe(480);
    store.close();
  });

  it('deletes old entries in chunks and the rest of the chain still verifies', async () => {
    const store = new Store(':memory:');
    const log = new AuditLog(store);
    const now = Math.floor(Date.now() / HOUR) * HOUR;
    hourly(log, now, 400); // 9600 entries: several prune chunks
    const statsBefore = log.stats({ days: 365, now, scope: null });

    log.setRetentionDays(30);
    const { deleted } = await log.prune(now);
    expect(deleted).toBe(370 * 24);
    const oldest = store.get<{ ts: number }>('SELECT min(ts) AS ts FROM audit_log')!.ts;
    expect(oldest).toBe(now - 30 * DAY);

    const last = log.list({ limit: 1 })[0]!;
    expect(last.action).toBe('system.audit_prune');
    expect(JSON.parse(last.detail!)).toMatchObject({ deleted, throughId: deleted, retentionDays: 30 });

    const result = await log.verify();
    expect(result).toEqual({ ok: true, checked: 30 * 24 + 1, prunedThrough: deleted });

    // Dashboard figures come from the rollups, which pruning leaves alone.
    expect(log.stats({ days: 365, now, scope: null }).totals).toEqual(statsBefore.totals);

    // A restart picks the chain up again, and a second prune has nothing to do.
    const reopened = new AuditLog(store);
    reopened.record({ actorType: 'system', action: 'system.unseal', outcome: 'success' });
    expect(await reopened.prune(now)).toEqual({ deleted: 0 });
    expect((await reopened.verify()).ok).toBe(true);
    store.close();
  });

  it('still detects a changed entry or a forged anchor after pruning', async () => {
    const store = new Store(':memory:');
    const log = new AuditLog(store);
    const now = Math.floor(Date.now() / HOUR) * HOUR;
    hourly(log, now, 20);
    log.setRetentionDays(10);
    const { deleted } = await log.prune(now);
    const firstKept = deleted + 1;

    store.run('UPDATE audit_log SET target = ? WHERE id = ?', 'gitlab GET /', firstKept + 5);
    expect(await log.verify()).toMatchObject({ ok: false, brokenAt: firstKept + 5 });
    store.run('UPDATE audit_log SET target = ? WHERE id = ?', 'github GET /', firstKept + 5);
    expect((await log.verify()).ok).toBe(true);

    // Deleting more of the oldest entries by hand breaks the link to the anchor.
    store.run('DELETE FROM audit_log WHERE id = ?', firstKept);
    expect(await log.verify()).toMatchObject({ ok: false, brokenAt: firstKept + 1 });
    store.close();
  });

  it('removes everything when every entry is old, and new entries chain on', async () => {
    const store = new Store(':memory:');
    const log = new AuditLog(store);
    const now = Date.now();
    hourly(log, now - 60 * DAY, 5);
    log.setRetentionDays(30);
    expect((await log.prune(now)).deleted).toBe(120);
    expect(log.list({}).map((r) => r.action)).toEqual(['system.audit_prune']);
    expect(await log.verify()).toMatchObject({ ok: true, checked: 1 });
    store.close();
  });

  it('accepts 0 or 7-3650 days', () => {
    const log = new AuditLog(new Store(':memory:'));
    for (const bad of [-1, 3, 6, 3651, 1.5]) expect(() => log.setRetentionDays(bad)).toThrow();
    for (const ok of [0, 7, 3650]) {
      log.setRetentionDays(ok);
      expect(log.retentionDays()).toBe(ok);
    }
  });
});

describe('audit verify', () => {
  it('checks a long chain in chunks without blocking, and finds a tampered entry', async () => {
    const store = new Store(':memory:');
    const log = new AuditLog(store);
    for (let i = 0; i < 4500; i++) log.record({ actorType: 'system', action: 'system.tick', outcome: 'success', detail: { i } });

    // Without yielding, verify would finish before any queued I/O callback could run.
    let otherWorkRan = false;
    setImmediate(() => {
      otherWorkRan = true;
    });
    const first = log.verify();
    expect(log.verify()).toBe(first); // concurrent calls share one run
    expect(await first).toEqual({ ok: true, checked: 4500 });
    expect(otherWorkRan).toBe(true);

    store.run('UPDATE audit_log SET detail = ? WHERE id = 3001', '{"i":-1}');
    expect(await log.verify()).toEqual({ ok: false, checked: 3000, brokenAt: 3001 });
    store.close();
  });
});

describe('project creator migration', () => {
  it('fills created_by from the project.create audit entry', async () => {
    const fs = await import('node:fs');
    const os = await import('node:os');
    const path = await import('node:path');
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'keynest-mig-'));
    const file = path.join(dir, 'k.db');
    try {
      let store = new Store(file);
      const log = new AuditLog(store);
      const insert = (id: string) =>
        store.run(
          'INSERT INTO projects (id, slug, name, description, group_name, dek_wrapped, kek_version, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, 1, 0, 0)',
          id,
          id,
          id,
          '',
          '',
          new Uint8Array([1]),
        );
      insert('p-logged');
      insert('p-unknown');
      log.record({ actorType: 'user', actorId: 'u-1', actorName: 'alice', projectId: 'p-logged', action: 'project.create', outcome: 'success' });
      // Back to the schema before migration 6 (undoing the later ones too), then reopen to run it.
      store.db.exec('DROP TABLE blocked_requests; ALTER TABLE projects DROP COLUMN created_by; PRAGMA user_version = 5;');
      store.close();

      store = new Store(file);
      const rows = store.all<{ id: string; created_by: string | null }>('SELECT id, created_by FROM projects ORDER BY id');
      expect(rows).toEqual([
        { id: 'p-logged', created_by: 'u-1' },
        { id: 'p-unknown', created_by: null },
      ]);
      store.close();
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});
