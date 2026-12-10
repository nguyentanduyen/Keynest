import { Ban, ShieldOff } from 'lucide-react';
import { useMemo, useState } from 'react';
import { Table } from '../components/table';
import { Topbar } from '../components/Shell';
import { Button, ConfirmDialog, Empty, ReadOnlyTag, SearchInput, Spinner, State, useToast } from '../components/ui';
import { useI18n } from '../i18n';
import { useAccess } from '../lib/access';
import { api } from '../lib/api';
import { useApp, useLoad } from '../lib/app';
import type { BlockedRequest, Project } from '../lib/types';

/** Requests blocked from the activity log; removing an entry lets agents call it again. */
export function BlocklistPage({ project }: { project: Project }) {
  const { t, fmt } = useI18n();
  const toast = useToast();
  const { refreshProjects } = useApp();
  const { canWrite } = useAccess();
  const [query, setQuery] = useState('');
  const [picked, setPicked] = useState<Set<string>>(new Set());
  const [unblocking, setUnblocking] = useState<string[] | null>(null);
  const { data, reload } = useLoad(() => api.get<{ blocked: BlockedRequest[] }>(`/projects/${project.id}/blocked`).then((r) => r.blocked), [project.id]);

  const list = useMemo(() => {
    const q = query.toLowerCase();
    return (data ?? []).filter((b) => !q || `${b.connection} ${b.method} ${b.target}`.toLowerCase().includes(q));
  }, [data, query]);
  const shownPicked = list.filter((b) => picked.has(b.id));
  const allPicked = list.length > 0 && shownPicked.length === list.length;

  const toggle = (id: string) =>
    setPicked((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });

  const refresh = async () => {
    await reload();
    await refreshProjects();
  };

  const unblock = async (ids: string[]) => {
    const r = await api.del<{ removed: number }>(`/projects/${project.id}/blocked`, { ids });
    toast('ok', t('block.unblockedToast', { n: r.removed }));
    setPicked((prev) => new Set([...prev].filter((id) => !ids.includes(id))));
    await refresh();
  };

  const label = (b: BlockedRequest) => (b.kind === 'http' ? `${b.method} ${b.target}` : b.target);

  return (
    <>
      <Topbar
        title={t('nav.blocklist')}
        sub={`${project.slug} · ${t('block.countN', { n: data?.length ?? 0 })}`}
        actions={
          !canWrite ? (
            <ReadOnlyTag />
          ) : shownPicked.length > 0 ? (
            <Button variant="danger" icon={<ShieldOff />} onClick={() => setUnblocking(shownPicked.map((b) => b.id))}>
              {t('block.unblockN', { n: shownPicked.length })}
            </Button>
          ) : undefined
        }
        onRefresh={refresh}
      />
      <div className="content">
        <div className="page">
          <div className="toolbar">
            <SearchInput value={query} onChange={setQuery} placeholder={t('block.search')} />
            <span className="count">{t('common.nOfM', { n: list.length, m: data?.length ?? 0 })}</span>
          </div>
          <div className="scroll">
            {!data ? (
              <div className="empty"><Spinner /></div>
            ) : data.length === 0 ? (
              <Empty title={t('block.emptyTitle')} text={t('block.emptyText')} />
            ) : (
              <>
                <div className="small muted" style={{ padding: '10px 16px' }}>{t('block.explain')}</div>
                <Table id="blocklist">
                  <thead>
                    <tr>
                      {canWrite && (
                        <th style={{ width: 36 }}>
                          <input
                            type="checkbox"
                            aria-label={t('block.selectAll')}
                            checked={allPicked}
                            onChange={() => setPicked(allPicked ? new Set() : new Set(list.map((b) => b.id)))}
                          />
                        </th>
                      )}
                      <th>{t('block.connection')}</th>
                      <th>{t('block.request')}</th>
                      <th>{t('block.blockedBy')}</th>
                      <th>{t('block.blockedAt')}</th>
                      <th>{t('block.hits')}</th>
                      <th>{t('block.lastHit')}</th>
                      {canWrite && <th />}
                    </tr>
                  </thead>
                  <tbody>
                    {list.map((b) => (
                      <tr key={b.id} aria-selected={picked.has(b.id)} onClick={() => canWrite && toggle(b.id)}>
                        {canWrite && (
                          <td onClick={(e) => e.stopPropagation()}>
                            <input type="checkbox" aria-label={t('block.selectRow')} checked={picked.has(b.id)} onChange={() => toggle(b.id)} />
                          </td>
                        )}
                        <td className="mono">{b.connection}</td>
                        <td>
                          <span className="row" style={{ gap: 8 }}>
                            <State kind={b.kind === 'http' ? 'warn' : 'hollow'}>{b.kind === 'http' ? t('block.kindHttp') : t('block.kindMcp')}</State>
                            <span className="mono ellipsis" style={{ maxWidth: 420 }} title={label(b)}>{label(b)}</span>
                          </span>
                        </td>
                        <td className="mono small">{b.createdName ?? '—'}</td>
                        <td className="mono small" title={fmt.dateTime(b.createdAt)}>{fmt.date(b.createdAt)} {fmt.time(b.createdAt)}</td>
                        <td className="mono small">{b.hits}</td>
                        <td className="mono small muted">{b.lastHitAt ? `${fmt.date(b.lastHitAt)} ${fmt.time(b.lastHitAt)}` : '—'}</td>
                        {canWrite && (
                          <td onClick={(e) => e.stopPropagation()} style={{ textAlign: 'right' }}>
                            <Button variant="ghost" icon={<ShieldOff />} onClick={() => setUnblocking([b.id])}>{t('block.unblock')}</Button>
                          </td>
                        )}
                      </tr>
                    ))}
                  </tbody>
                </Table>
              </>
            )}
          </div>
        </div>
      </div>
      {unblocking && (
        <ConfirmDialog
          title={t('block.unblockTitle', { n: unblocking.length })}
          variant="primary"
          confirmLabel={t('block.unblock')}
          message={
            <>
              <div>{t('block.unblockMessage')}</div>
              <ul className="mono small" style={{ margin: '10px 0 0', paddingLeft: 18, maxHeight: 200, overflow: 'auto' }}>
                {(data ?? [])
                  .filter((b) => unblocking.includes(b.id))
                  .map((b) => (
                    <li key={b.id}>
                      <Ban size={11} style={{ verticalAlign: -1, marginRight: 4 }} />
                      {b.connection} · {label(b)}
                    </li>
                  ))}
              </ul>
            </>
          }
          onConfirm={() => unblock(unblocking)}
          onClose={() => setUnblocking(null)}
        />
      )}
    </>
  );
}
