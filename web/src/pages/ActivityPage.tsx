import { Ban, Bot, ScrollText, ShieldCheck, User } from 'lucide-react';
import { useEffect, useMemo, useState } from 'react';
import { Table } from '../components/table';
import { Topbar } from '../components/Shell';
import { Button, ConfirmDialog, Empty, Facts, Inspector, SearchInput, Section, Spinner, State, useToast, type StateKind } from '../components/ui';
import { useI18n } from '../i18n';
import { api, errorMessage } from '../lib/api';
import { useAccess } from '../lib/access';
import { useApp } from '../lib/app';
import type { AuditEntry, Project } from '../lib/types';

const OUTCOME_KIND: Record<AuditEntry['outcome'], StateKind> = { success: 'ok', denied: 'warn', error: 'bad' };
const ACTION_GROUPS = ['proxy.http', 'proxy.git', 'mcp.', 'agent.auth', 'secret.', 'connection.', 'token.', 'blocklist.', 'project.', 'auth.', 'user.', 'system.'];

/**
 * Whether an entry is an agent request the server can block (mirrors blockSpecFromAudit in
 * server/src/services/blocklist.ts; the server decides).
 */
function blockable(e: AuditEntry): boolean {
  if (!e.projectId || !e.target) return false;
  if (e.action === 'proxy.http') return /^[a-z0-9-]{1,32} [A-Z]+ \/\S*$/.test(e.target);
  if (e.action === 'mcp.tool_call') return /^[a-z0-9-]{1,32}\/./.test(e.target) && !e.target.startsWith('keynest/');
  return false;
}

export function ActivityPage({ project }: { project?: Project }) {
  const { t, fmt } = useI18n();
  const toast = useToast();
  const { projects, refreshProjects } = useApp();
  const [entries, setEntries] = useState<AuditEntry[] | null>(null);
  const [hasMore, setHasMore] = useState(false);
  const [loadingMore, setLoadingMore] = useState(false);
  const [query, setQuery] = useState('');
  const [action, setAction] = useState('');
  const [actorType, setActorType] = useState('');
  const [outcome, setOutcome] = useState('');
  const [selected, setSelected] = useState<AuditEntry | null>(null);
  const [verifying, setVerifying] = useState(false);
  const { canWrite } = useAccess();
  /** Entries ticked for blocking, and the ids the block dialog is open for. */
  const [picked, setPicked] = useState<Set<number>>(new Set());
  const [blocking, setBlocking] = useState<number[] | null>(null);
  const projectSlug = useMemo(() => new Map(projects.map((p) => [p.id, p.slug])), [projects]);

  const url = (before?: number) => {
    const params = new URLSearchParams({ limit: '200' });
    if (project) params.set('projectId', project.id);
    if (action) params.set('action', action);
    if (actorType) params.set('actorType', actorType);
    if (before) params.set('before', String(before));
    return `/audit?${params.toString()}`;
  };

  /** Loads the newest page again; keeps the current list on screen while it loads. */
  const reload = async () => {
    const r = await api.get<{ entries: AuditEntry[] }>(url());
    setEntries(r.entries);
    setHasMore(r.entries.length === 200);
    setSelected((s) => (s ? (r.entries.find((e) => e.id === s.id) ?? null) : null));
  };

  useEffect(() => {
    setEntries(null);
    setSelected(null);
    setPicked(new Set());
    void reload();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [project?.id, action, actorType]);

  const loadMore = async () => {
    if (!entries?.length) return;
    setLoadingMore(true);
    const r = await api.get<{ entries: AuditEntry[] }>(url(entries[entries.length - 1]!.id));
    setEntries([...entries, ...r.entries]);
    setHasMore(r.entries.length === 200);
    setLoadingMore(false);
  };

  const list = useMemo(() => {
    const q = query.toLowerCase();
    return (entries ?? []).filter(
      (e) => (!outcome || e.outcome === outcome) && (!q || `${e.actorName ?? ''} ${e.target ?? ''} ${e.action} ${e.ip ?? ''}`.toLowerCase().includes(q)),
    );
  }, [entries, query, outcome]);

  const blockableShown = useMemo(() => list.filter(blockable), [list]);
  const allPicked = blockableShown.length > 0 && blockableShown.every((e) => picked.has(e.id));
  const togglePick = (id: number) =>
    setPicked((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });

  /** Sends the chosen entries to each project's blocklist (the global log spans projects). */
  const block = async (ids: number[]) => {
    const chosen = (entries ?? []).filter((e) => ids.includes(e.id) && blockable(e));
    const byProject = new Map<string, number[]>();
    for (const e of chosen) byProject.set(e.projectId!, [...(byProject.get(e.projectId!) ?? []), e.id]);
    let added = 0;
    let already = 0;
    for (const [projectId, auditIds] of byProject) {
      const r = await api.post<{ added: unknown[]; alreadyBlocked: number }>(`/projects/${projectId}/blocked`, { auditIds });
      added += r.added.length;
      already += r.alreadyBlocked;
    }
    toast('ok', already ? `${t('block.addedToast', { n: added })} · ${t('block.alreadyN', { n: already })}` : t('block.addedToast', { n: added }));
    setPicked((prev) => new Set([...prev].filter((id) => !ids.includes(id))));
    await refreshProjects();
  };

  const verify = async () => {
    setVerifying(true);
    try {
      const r = await api.get<{ ok: boolean; checked: number; brokenAt?: number; prunedThrough?: number }>('/audit/verify');
      const result = r.ok ? t('audit.verifyOk', { n: r.checked }) : t('audit.verifyBroken', { id: r.brokenAt ?? '?' });
      toast(r.ok ? 'ok' : 'bad', r.prunedThrough ? `${result}. ${t('audit.verifyPruned', { id: r.prunedThrough })}` : result);
    } catch (err) {
      toast('bad', errorMessage(err));
    } finally {
      setVerifying(false);
    }
  };

  const actorIcon = (e: AuditEntry) => (e.actorType === 'agent' ? <Bot size={14} /> : e.actorType === 'user' ? <User size={14} /> : <ShieldCheck size={14} />);

  return (
    <>
      <Topbar
        title={project ? t('nav.projectActivity') : t('nav.activity')}
        sub={`${project ? `${project.slug} · ` : ''}${t('audit.entriesN', { n: entries?.length ?? 0 })}`}
        actions={
          <>
            {canWrite && picked.size > 0 && (
              <Button variant="danger" icon={<Ban />} onClick={() => setBlocking([...picked])}>{t('block.blockN', { n: picked.size })}</Button>
            )}
            <Button variant="primary" icon={<ShieldCheck />} busy={verifying} onClick={() => void verify()}>{t('audit.verify')}</Button>
          </>
        }
        onRefresh={() => Promise.all([reload(), refreshProjects()])}
      />
      <div className="content">
        <div className="page">
          <div className="toolbar">
            <SearchInput value={query} onChange={setQuery} placeholder={t('audit.search')} />
            <select className="select" style={{ width: 170 }} value={action} onChange={(e) => setAction(e.target.value)} aria-label={t('audit.action')}>
              <option value="">{t('audit.allActions')}</option>
              {ACTION_GROUPS.map((a) => (
                <option key={a} value={a}>{a.endsWith('.') ? `${a}*` : a}</option>
              ))}
            </select>
            <select className="select" style={{ width: 140 }} value={actorType} onChange={(e) => setActorType(e.target.value)} aria-label={t('audit.actor')}>
              <option value="">{t('audit.allActors')}</option>
              <option value="agent">{t('audit.agents')}</option>
              <option value="user">{t('audit.users')}</option>
              <option value="system">{t('audit.system')}</option>
            </select>
            <select className="select" style={{ width: 140 }} value={outcome} onChange={(e) => setOutcome(e.target.value)} aria-label={t('audit.outcome')}>
              <option value="">{t('audit.anyOutcome')}</option>
              <option value="success">{t('outcome.success')}</option>
              <option value="denied">{t('outcome.denied')}</option>
              <option value="error">{t('outcome.error')}</option>
            </select>
            <span className="count">{t('common.nOfM', { n: list.length, m: entries?.length ?? 0 })}</span>
          </div>
          <div className="scroll">
            {!entries ? (
              <div className="empty"><Spinner /></div>
            ) : entries.length === 0 ? (
              <Empty title={t('audit.emptyTitle')} text={t('audit.emptyText')} />
            ) : (
              <>
                <Table id="activity">
                  <thead>
                    <tr>
                      {canWrite && (
                        <th style={{ width: 36 }}>
                          <input
                            type="checkbox"
                            aria-label={t('block.selectAll')}
                            title={t('block.selectAll')}
                            disabled={blockableShown.length === 0}
                            checked={allPicked}
                            onChange={() =>
                              setPicked((prev) => {
                                const next = new Set(prev);
                                for (const e of blockableShown) {
                                  if (allPicked) next.delete(e.id);
                                  else next.add(e.id);
                                }
                                return next;
                              })
                            }
                          />
                        </th>
                      )}
                      <th>{t('audit.time')}</th>
                      <th>{t('audit.actor')}</th>
                      <th>{t('audit.action')}</th>
                      <th>{t('audit.target')}</th>
                      {!project && <th>{t('nav.project')}</th>}
                      <th>{t('audit.outcome')}</th>
                      <th>IP</th>
                    </tr>
                  </thead>
                  <tbody>
                    {list.map((e) => (
                      <tr key={e.id} aria-selected={selected?.id === e.id} onClick={() => setSelected(selected?.id === e.id ? null : e)}>
                        {canWrite && (
                          <td onClick={(ev) => ev.stopPropagation()}>
                            {blockable(e) && (
                              <input type="checkbox" aria-label={t('block.selectRow')} checked={picked.has(e.id)} onChange={() => togglePick(e.id)} />
                            )}
                          </td>
                        )}
                        <td className="mono" title={fmt.dateTime(e.ts)}>
                          {new Date(e.ts).toDateString() === new Date().toDateString() ? fmt.time(e.ts) : `${fmt.date(e.ts)} ${fmt.time(e.ts)}`}
                        </td>
                        <td>
                          <span className="row" style={{ gap: 6 }}>
                            <span className="muted" aria-label={e.actorType}>{actorIcon(e)}</span>
                            <span className="mono ellipsis" style={{ maxWidth: 180 }}>{e.actorName ?? '—'}</span>
                          </span>
                        </td>
                        <td className="mono">{e.action}</td>
                        <td className="mono ellipsis" style={{ maxWidth: 380 }}>{e.target ?? ''}</td>
                        {!project && <td className="mono small">{e.projectId ? projectSlug.get(e.projectId) ?? '—' : '—'}</td>}
                        <td><State kind={OUTCOME_KIND[e.outcome]}>{t(`outcome.${e.outcome}`)}</State></td>
                        <td className="mono small muted">{e.ip ?? ''}</td>
                      </tr>
                    ))}
                  </tbody>
                </Table>
                {hasMore && (
                  <div className="row" style={{ justifyContent: 'center', padding: 12 }}>
                    <Button busy={loadingMore} onClick={() => void loadMore()}>{t('common.loadMore')}</Button>
                  </div>
                )}
              </>
            )}
          </div>
        </div>
        {selected && (
          <Inspector icon={<ScrollText />} title={selected.action} tag={`#${selected.id}`} onClose={() => setSelected(null)}>
            <Section title={t('common.facts')}>
              <Facts
                items={[
                  [t('audit.time'), fmt.dateTime(selected.ts)],
                  [t('audit.actor'), <span className="mono">{selected.actorType} · {selected.actorName ?? '—'}</span>],
                  [t('audit.target'), <span className="mono">{selected.target ?? '—'}</span>],
                  [t('nav.project'), <span className="mono">{selected.projectId ? projectSlug.get(selected.projectId) ?? selected.projectId : '—'}</span>],
                  [t('audit.outcome'), <State kind={OUTCOME_KIND[selected.outcome]}>{t(`outcome.${selected.outcome}`)}</State>],
                  ['IP', <span className="mono">{selected.ip ?? '—'}</span>],
                ]}
              />
            </Section>
            {selected.detail && (
              <Section title={t('audit.detail')}>
                <pre className="code" style={{ margin: 0 }}>{JSON.stringify(selected.detail, null, 2)}</pre>
              </Section>
            )}
            {canWrite && blockable(selected) && (
              <Section>
                <Button variant="danger" icon={<Ban />} onClick={() => setBlocking([selected.id])}>{t('block.blockThis')}</Button>
              </Section>
            )}
            <Section>
              <div className="small muted">{t('audit.metadataOnly')}</div>
            </Section>
          </Inspector>
        )}
      </div>
      {blocking && (
        <ConfirmDialog
          title={t('block.confirmTitle', { n: new Set((entries ?? []).filter((e) => blocking.includes(e.id)).map((e) => `${e.projectId} ${e.target}`)).size })}
          confirmLabel={t('block.block')}
          message={
            <>
              <div>{t('block.confirmMessage')}</div>
              <ul className="mono small" style={{ margin: '10px 0 0', paddingLeft: 18, maxHeight: 200, overflow: 'auto' }}>
                {[...new Map((entries ?? []).filter((e) => blocking.includes(e.id)).map((e) => [`${e.projectId} ${e.target}`, e])).values()].map((e) => (
                  <li key={e.id}>
                    {!project && e.projectId ? `${projectSlug.get(e.projectId) ?? '—'} · ` : ''}
                    {e.target}
                  </li>
                ))}
              </ul>
            </>
          }
          onConfirm={() => block(blocking)}
          onClose={() => setBlocking(null)}
        />
      )}
    </>
  );
}
