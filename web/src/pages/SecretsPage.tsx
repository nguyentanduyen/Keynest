import { History, KeyRound, Plus, RotateCw, Trash2 } from 'lucide-react';
import { useMemo, useState } from 'react';
import { Table } from '../components/table';
import { Topbar } from '../components/Shell';
import { Button, ConfirmDialog, Dialog, Empty, Facts, Field, Inspector, SearchInput, Section, Spinner, State, useToast } from '../components/ui';
import { useI18n, type MessageKey } from '../i18n';
import { api, errorMessage } from '../lib/api';
import { useApp, useLoad } from '../lib/app';
import { SECRET_TYPES, type Connection, type Project, type Secret, type SecretType, type SecretVersion } from '../lib/types';
import { first, rules, useValidation } from '../lib/validate';
import { useAccess } from '../lib/access';
import { ReadOnlyTag } from '../components/ui';

/** Secret names referenced by a connection (mirrors the server's template scan). */
function usedNames(conn: Connection): Set<string> {
  const names = new Set<string>();
  const scan = (s?: string) => {
    for (const m of (s ?? '').matchAll(/\{\{\s*secret\.([A-Za-z][A-Za-z0-9_.-]{0,63})\s*\}\}/g)) names.add(m[1]!);
  };
  const a = conn.config.auth;
  if (a.type === 'bearer') names.add(a.secret);
  if (a.type === 'basic') [a.username, a.password].forEach(scan);
  if (a.type === 'custom') [...a.headers, ...a.query].forEach((x) => scan(x.value));
  if (a.type === 'oauth2_client_credentials') [a.clientId, a.clientSecret].forEach(scan);
  return names;
}

export function SecretsPage({ project }: { project: Project }) {
  const { t, fmt } = useI18n();
  const { refreshProjects } = useApp();
  const [query, setQuery] = useState('');
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [adding, setAdding] = useState(false);
  const { canWrite } = useAccess();
  const { data, reload } = useLoad(async () => {
    const [s, c] = await Promise.all([
      api.get<{ secrets: Secret[] }>(`/projects/${project.id}/secrets`),
      api.get<{ connections: Connection[] }>(`/projects/${project.id}/connections`),
    ]);
    const usage = new Map<string, string[]>();
    for (const conn of c.connections) for (const name of usedNames(conn)) usage.set(name, [...(usage.get(name) ?? []), conn.slug]);
    return { secrets: s.secrets, usage };
  }, [project.id]);

  const list = useMemo(() => {
    const q = query.toLowerCase();
    return (data?.secrets ?? []).filter((s) => !q || `${s.name} ${s.description} ${s.type}`.toLowerCase().includes(q));
  }, [data, query]);
  const selected = data?.secrets.find((s) => s.id === selectedId) ?? null;
  const refresh = async () => {
    await reload();
    await refreshProjects();
  };

  return (
    <>
      <Topbar
        title={t('nav.secrets')}
        sub={`${project.slug} · ${t('secret.countN', { n: data?.secrets.length ?? 0 })}`}
        actions={canWrite ? <Button variant="primary" icon={<Plus />} onClick={() => setAdding(true)}>{t('secret.add')}</Button> : <ReadOnlyTag />}
        onRefresh={refresh}
      />
      <div className="content">
        <div className="page">
          <div className="toolbar">
            <SearchInput value={query} onChange={setQuery} placeholder={t('secret.search')} />
            <span className="small muted">{t('secret.writeOnlyNote')}</span>
            <span className="count">{t('common.nOfM', { n: list.length, m: data?.secrets.length ?? 0 })}</span>
          </div>
          <div className="scroll">
            {!data ? (
              <div className="empty"><Spinner /></div>
            ) : data.secrets.length === 0 ? (
              <Empty title={t('secret.emptyTitle')} text={t('secret.emptyText')} action={canWrite ? <Button variant="primary" icon={<Plus />} onClick={() => setAdding(true)}>{t('secret.add')}</Button> : undefined} />
            ) : (
              <Table id="secrets">
                <thead>
                  <tr>
                    <th>{t('common.name')}</th>
                    <th>{t('common.type')}</th>
                    <th>{t('secret.value')}</th>
                    <th className="num">{t('secret.version')}</th>
                    <th>{t('secret.usedBy')}</th>
                    <th>{t('common.updated')}</th>
                  </tr>
                </thead>
                <tbody>
                  {list.map((s) => {
                    const used = data.usage.get(s.name) ?? [];
                    return (
                      <tr key={s.id} aria-selected={s.id === selectedId} onClick={() => setSelectedId(s.id === selectedId ? null : s.id)}>
                        <td>
                          <div className="mono-name">{s.name}</div>
                          {s.description && <div className="sub ellipsis" style={{ maxWidth: 360 }}>{s.description}</div>}
                        </td>
                        <td><span className="tag">{t(`secretType.${s.type}` as MessageKey)}</span></td>
                        <td className="mono muted">•••••••• {s.hint}</td>
                        <td className="num">v{s.version}</td>
                        <td>{used.length ? <span className="mono small">{used.join(', ')}</span> : <span className="small faint">{t('secret.unused')}</span>}</td>
                        <td className="small muted">{fmt.relative(s.updatedAt)}</td>
                      </tr>
                    );
                  })}
                </tbody>
              </Table>
            )}
          </div>
        </div>
        {selected && data && (
          <SecretInspector
            key={selected.id}
            project={project}
            secret={selected}
            usedBy={data.usage.get(selected.name) ?? []}
            onClose={() => setSelectedId(null)}
            onChanged={refresh}
            onDeleted={async () => {
              setSelectedId(null);
              await refresh();
            }}
          />
        )}
      </div>
      {adding && (
        <AddSecretDialog
          project={project}
          onClose={() => setAdding(false)}
          onSaved={async (s) => {
            setAdding(false);
            await refresh();
            setSelectedId(s.id);
          }}
        />
      )}
    </>
  );
}

function AddSecretDialog({ project, onClose, onSaved }: { project: Project; onClose: () => void; onSaved: (s: Secret) => void }) {
  const { t } = useI18n();
  const [form, setForm] = useState({ name: '', type: 'api_key' as SecretType, value: '', description: '' });
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const val = useValidation({
    name: rules.secretName(form.name),
    value: first(rules.required(form.value), rules.maxLength(form.value, 65536)),
    description: rules.maxLength(form.description, 500),
  });
  const save = async () => {
    if (!val.validate()) return;
    setBusy(true);
    setError(null);
    try {
      const res = await api.post<{ secret: Secret }>(`/projects/${project.id}/secrets`, form);
      onSaved(res.secret);
    } catch (err) {
      setError(errorMessage(err));
      setBusy(false);
    }
  };
  return (
    <Dialog
      kicker={t('secret.kicker')}
      title={t('secret.addTitle')}
      onClose={onClose}
      footer={
        <>
          <Button onClick={onClose}>{t('common.cancel')}</Button>
          <Button variant="primary" busy={busy} onClick={() => void save()}>{t('common.save')}</Button>
        </>
      }
    >
      <Field label={t('common.name')} htmlFor="s-name" help={t('secret.nameHelp')} error={val.error('name')}>
        <input id="s-name" className="input mono" value={form.name} autoFocus {...val.bind('name', 'live')} placeholder="GITHUB_TOKEN" onChange={(e) => setForm({ ...form, name: e.target.value.replace(/\s/g, '_') })} />
      </Field>
      <Field label={t('common.type')} htmlFor="s-type">
        <select id="s-type" className="select" style={{ width: 220 }} value={form.type} onChange={(e) => setForm({ ...form, type: e.target.value as SecretType })}>
          {SECRET_TYPES.map((x) => (
            <option key={x} value={x}>{t(`secretType.${x}` as MessageKey)}</option>
          ))}
        </select>
      </Field>
      <Field label={t('secret.value')} htmlFor="s-value" help={t('secret.valueHelp')} error={val.error('value')}>
        {form.type === 'certificate' ? (
          <textarea id="s-value" className="textarea" rows={6} {...val.bind('value')} value={form.value} onChange={(e) => setForm({ ...form, value: e.target.value })} spellCheck={false} />
        ) : (
          <input id="s-value" type="password" autoComplete="off" className="input mono" {...val.bind('value')} placeholder={t('secret.pasteValue')} value={form.value} onChange={(e) => setForm({ ...form, value: e.target.value })} />
        )}
      </Field>
      <Field label={t('common.description')} htmlFor="s-desc" error={val.error('description')}>
        <input id="s-desc" className="input" value={form.description} onChange={(e) => setForm({ ...form, description: e.target.value })} {...val.bind('description', 'live')} />
      </Field>
      {error && <div className="callout bad" style={{ marginTop: 12 }}>{error}</div>}
    </Dialog>
  );
}

function SecretInspector({ project, secret, usedBy, onClose, onChanged, onDeleted }: { project: Project; secret: Secret; usedBy: string[]; onClose: () => void; onChanged: () => Promise<void>; onDeleted: () => Promise<void> }) {
  const { t, fmt } = useI18n();
  const toast = useToast();
  const [value, setValue] = useState('');
  const [description, setDescription] = useState(secret.description);
  const [busy, setBusy] = useState<'rotate' | 'desc' | null>(null);
  const [confirmDelete, setConfirmDelete] = useState(false);
  const [restoring, setRestoring] = useState<SecretVersion | null>(null);
  const { canWrite } = useAccess();
  const versions = useLoad(
    () => api.get<{ versions: SecretVersion[] }>(`/projects/${project.id}/secrets/${secret.id}/versions`).then((r) => r.versions),
    [project.id, secret.id, secret.version],
  );

  const rotate = async () => {
    setBusy('rotate');
    try {
      await api.put(`/projects/${project.id}/secrets/${secret.id}/value`, { value });
      setValue('');
      toast('ok', t('secret.rotatedToast', { name: secret.name }));
      await onChanged();
    } catch (err) {
      toast('bad', errorMessage(err));
    } finally {
      setBusy(null);
    }
  };
  const saveDescription = async () => {
    setBusy('desc');
    try {
      await api.patch(`/projects/${project.id}/secrets/${secret.id}`, { description });
      toast('ok', t('common.savedToast'));
      await onChanged();
    } catch (err) {
      toast('bad', errorMessage(err));
    } finally {
      setBusy(null);
    }
  };

  return (
    <Inspector icon={<KeyRound />} title={secret.name} tag={t(`secretType.${secret.type}` as MessageKey)} onClose={onClose}>
      <Section title={t('common.facts')}>
        <Facts
          items={[
            [t('secret.value'), <span className="mono">•••••••• {secret.hint}</span>],
            [t('secret.version'), <span className="mono">v{secret.version}</span>],
            [t('secret.usedBy'), usedBy.length ? <span className="mono">{usedBy.join(', ')}</span> : <span className="faint">{t('secret.unused')}</span>],
            [t('common.created'), fmt.dateTime(secret.createdAt)],
            [t('common.updated'), fmt.dateTime(secret.updatedAt)],
          ]}
        />
      </Section>
      {canWrite && <Section title={t('secret.rotate')}>
        <div className="small muted" style={{ marginBottom: 8 }}>{t('secret.rotateHelp')}</div>
        {secret.type === 'certificate' ? (
          <textarea className="textarea" rows={4} value={value} onChange={(e) => setValue(e.target.value)} aria-label={t('secret.newValue')} />
        ) : (
          <input type="password" autoComplete="off" className="input mono" placeholder={t('secret.newValue')} value={value} onChange={(e) => setValue(e.target.value)} aria-label={t('secret.newValue')} />
        )}
        <div className="actions" style={{ marginTop: 8 }}>
          <Button variant="primary" icon={<RotateCw />} busy={busy === 'rotate'} disabled={!value} onClick={() => void rotate()}>{t('secret.saveVersion')}</Button>
        </div>
      </Section>}
      <Section title={t('secret.versions')} aside={<span className="small muted">{t('secret.keptN', { n: 5 })}</span>}>
        {!versions.data ? (
          <Spinner />
        ) : (
          <ul className="list-plain">
            {versions.data.map((v) => (
              <li key={v.version}>
                <span className="mono">v{v.version}</span>
                <span className="small muted grow ellipsis" title={fmt.dateTime(v.createdAt)}>
                  {fmt.relative(v.createdAt)}
                  {v.createdBy ? ` · ${v.createdBy}` : ''}
                </span>
                {v.current ? (
                  <State kind="on">{t('secret.current')}</State>
                ) : canWrite ? (
                  <Button variant="ghost" icon={<History />} onClick={() => setRestoring(v)}>{t('secret.restore')}</Button>
                ) : null}
              </li>
            ))}
          </ul>
        )}
      </Section>
      {canWrite && <Section title={t('common.description')}>
        <input className="input" value={description} onChange={(e) => setDescription(e.target.value)} aria-label={t('common.description')} />
        <div className="actions" style={{ marginTop: 8 }}>
          <Button busy={busy === 'desc'} disabled={description === secret.description} onClick={() => void saveDescription()}>{t('common.save')}</Button>
        </div>
      </Section>}
      {canWrite && <Section title={t('common.dangerZone')}>
        {usedBy.length > 0 && <div className="small muted" style={{ marginBottom: 8 }}>{t('secret.inUse', { list: usedBy.join(', ') })}</div>}
        <Button variant="danger" icon={<Trash2 />} disabled={usedBy.length > 0} onClick={() => setConfirmDelete(true)}>{t('common.delete')}</Button>
      </Section>}
      {restoring && (
        <ConfirmDialog
          title={t('secret.restoreTitle', { name: secret.name, version: restoring.version })}
          message={t('secret.restoreMessage', { version: restoring.version, next: secret.version + 1 })}
          confirmLabel={t('secret.restore')}
          onClose={() => setRestoring(null)}
          onConfirm={async () => {
            await api.post(`/projects/${project.id}/secrets/${secret.id}/rollback`, { version: restoring.version });
            toast('ok', t('secret.restoredToast', { name: secret.name, version: restoring.version }));
            await onChanged();
          }}
        />
      )}
      {confirmDelete && (
        <ConfirmDialog
          title={t('secret.deleteTitle', { name: secret.name })}
          message={t('secret.deleteMessage')}
          confirmLabel={t('common.delete')}
          requireText={secret.name}
          onClose={() => setConfirmDelete(false)}
          onConfirm={async () => {
            await api.del(`/projects/${project.id}/secrets/${secret.id}`);
            toast('ok', t('secret.deletedToast'));
            await onDeleted();
          }}
        />
      )}
    </Inspector>
  );
}
