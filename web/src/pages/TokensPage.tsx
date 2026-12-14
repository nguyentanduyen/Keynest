import { Ban, Pencil, Plus, ShieldCheck } from 'lucide-react';
import { useMemo, useState } from 'react';
import { Table } from '../components/table';
import { Topbar } from '../components/Shell';
import { Button, CodeBlock, ConfirmDialog, Dialog, Empty, Facts, Field, Inspector, SearchInput, Section, Segmented, Spinner, State, useToast, type StateKind } from '../components/ui';
import { useI18n } from '../i18n';
import { api, errorMessage } from '../lib/api';
import { useApp, useLoad } from '../lib/app';
import { claudeCodeRemoveSnippet, claudeCodeSnippet, curlSnippet, defaultServerName, gitSnippet, mcpJsonSnippet, sanitizeServerName } from '../lib/snippets';
import type { AgentToken, Connection, Project } from '../lib/types';
import { first, rules, useValidation } from '../lib/validate';
import { useAccess } from '../lib/access';
import { ReadOnlyTag } from '../components/ui';

const STATUS_KIND: Record<AgentToken['status'], StateKind> = { active: 'on', expired: 'warn', revoked: 'off' };

export function TokensPage({ project }: { project: Project }) {
  const { t, fmt } = useI18n();
  const { refreshProjects } = useApp();
  const [query, setQuery] = useState('');
  const [status, setStatus] = useState('');
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [issuing, setIssuing] = useState(false);
  const [editing, setEditing] = useState<AgentToken | null>(null);
  const { canWrite } = useAccess();
  const { data, reload } = useLoad(async () => {
    const [tk, c] = await Promise.all([
      api.get<{ tokens: AgentToken[] }>(`/projects/${project.id}/tokens`),
      api.get<{ connections: Connection[] }>(`/projects/${project.id}/connections`),
    ]);
    return { tokens: tk.tokens, connections: c.connections };
  }, [project.id]);

  const list = useMemo(() => {
    const q = query.toLowerCase();
    return (data?.tokens ?? []).filter((x) => (!status || x.status === status) && (!q || `${x.name} ${x.prefix}`.toLowerCase().includes(q)));
  }, [data, query, status]);
  const selected = data?.tokens.find((x) => x.id === selectedId) ?? null;
  const statusLabel = (s: AgentToken['status']) => t(`token.status.${s}`);
  const refresh = async () => {
    await reload();
    await refreshProjects();
  };

  return (
    <>
      <Topbar
        title={t('nav.tokens')}
        sub={`${project.slug} · ${t('token.activeN', { n: data?.tokens.filter((x) => x.status === 'active').length ?? 0 })}`}
        actions={canWrite ? <Button variant="primary" icon={<Plus />} onClick={() => setIssuing(true)}>{t('token.issue')}</Button> : <ReadOnlyTag />}
        onRefresh={refresh}
      />
      <div className="content">
        <div className="page">
          <div className="toolbar">
            <SearchInput value={query} onChange={setQuery} placeholder={t('token.search')} />
            <select className="select" style={{ width: 150 }} value={status} onChange={(e) => setStatus(e.target.value)} aria-label={t('common.state')}>
              <option value="">{t('common.anyState')}</option>
              <option value="active">{statusLabel('active')}</option>
              <option value="expired">{statusLabel('expired')}</option>
              <option value="revoked">{statusLabel('revoked')}</option>
            </select>
            <span className="count">{t('common.nOfM', { n: list.length, m: data?.tokens.length ?? 0 })}</span>
          </div>
          <div className="scroll">
            {!data ? (
              <div className="empty"><Spinner /></div>
            ) : data.tokens.length === 0 ? (
              <Empty title={t('token.emptyTitle')} text={t('token.emptyText')} action={canWrite ? <Button variant="primary" icon={<Plus />} onClick={() => setIssuing(true)}>{t('token.issue')}</Button> : undefined} />
            ) : (
              <Table id="tokens">
                <thead>
                  <tr>
                    <th>{t('common.name')}</th>
                    <th>{t('token.token')}</th>
                    <th>{t('token.scope')}</th>
                    <th>{t('token.expires')}</th>
                    <th>{t('token.lastUsed')}</th>
                    <th>{t('common.state')}</th>
                  </tr>
                </thead>
                <tbody>
                  {list.map((x) => (
                    <tr key={x.id} aria-selected={x.id === selectedId} onClick={() => setSelectedId(x.id === selectedId ? null : x.id)}>
                      <td className="mono-name">{x.name}</td>
                      <td className="mono">{x.prefix}…</td>
                      <td className="mono small">{x.connections.includes('*') ? t('token.allConnections') : x.connections.join(', ')}</td>
                      <td className="small">{x.expiresAt ? fmt.relative(x.expiresAt) : t('token.never')}</td>
                      <td className="small muted">{fmt.relative(x.lastUsedAt)}</td>
                      <td><State kind={STATUS_KIND[x.status]}>{statusLabel(x.status)}</State></td>
                    </tr>
                  ))}
                </tbody>
              </Table>
            )}
          </div>
        </div>
        {selected && (
          <TokenInspector
            key={selected.id}
            project={project}
            token={selected}
            onClose={() => setSelectedId(null)}
            onChanged={refresh}
            onEdit={() => setEditing(selected)}
          />
        )}
      </div>
      {(issuing || editing) && data && (
        <IssueTokenDialog
          key={editing?.id ?? 'new'}
          project={project}
          connections={data.connections}
          token={editing ?? undefined}
          onClose={() => {
            setIssuing(false);
            setEditing(null);
            void refresh();
          }}
        />
      )}
    </>
  );
}

function TokenInspector({
  project,
  token,
  onClose,
  onChanged,
  onEdit,
}: {
  project: Project;
  token: AgentToken;
  onClose: () => void;
  onChanged: () => Promise<void>;
  onEdit: () => void;
}) {
  const { t, fmt } = useI18n();
  const toast = useToast();
  const [confirm, setConfirm] = useState(false);
  const { canWrite } = useAccess();
  return (
    <Inspector icon={<ShieldCheck />} title={token.name} tag={<State kind={STATUS_KIND[token.status]}>{t(`token.status.${token.status}`)}</State>} onClose={onClose}>
      <Section title={t('common.facts')}>
        <Facts
          items={[
            [t('token.token'), <span className="mono">{token.prefix}…</span>],
            [t('token.scope'), <span className="mono">{token.connections.includes('*') ? t('token.allConnections') : token.connections.join(', ')}</span>],
            [t('token.ipAllowlist'), token.ipAllowlist.length ? <span className="mono">{token.ipAllowlist.join(', ')}</span> : <span className="faint">{t('token.anyIp')}</span>],
            [t('token.rateLimit'), <span className="mono">{t('token.perMinute', { n: token.rateLimitPerMinute })}</span>],
            [t('token.expires'), token.expiresAt ? fmt.dateTime(token.expiresAt) : t('token.never')],
            [t('token.lastUsed'), token.lastUsedAt ? `${fmt.relative(token.lastUsedAt)} · ${token.lastUsedIp ?? ''}` : '—'],
            [t('common.created'), fmt.dateTime(token.createdAt)],
            ...(token.revokedAt ? ([[t('token.revokedAt'), fmt.dateTime(token.revokedAt)]] as Array<[string, string]>) : []),
          ]}
        />
      </Section>
      <Section title={t('token.howToUse')}>
        <div className="small muted">{t('token.howToUseText')}</div>
      </Section>
      {canWrite && token.status !== 'revoked' && (
        <Section title={t('common.actions')}>
          <div className="small muted" style={{ marginBottom: 8 }}>{t('token.editHelp')}</div>
          <Button icon={<Pencil />} onClick={onEdit}>{t('common.edit')}</Button>
        </Section>
      )}
      {canWrite && token.status !== 'revoked' && (
        <Section title={t('common.dangerZone')}>
          <div className="small muted" style={{ marginBottom: 8 }}>{t('token.revokeHelp')}</div>
          <Button variant="danger" icon={<Ban />} onClick={() => setConfirm(true)}>{t('token.revoke')}</Button>
        </Section>
      )}
      {confirm && (
        <ConfirmDialog
          title={t('token.revokeTitle', { name: token.name })}
          message={t('token.revokeMessage')}
          confirmLabel={t('token.revoke')}
          onClose={() => setConfirm(false)}
          onConfirm={async () => {
            await api.del(`/projects/${project.id}/tokens/${token.id}`);
            toast('ok', t('token.revokedToast'));
            await onChanged();
          }}
        />
      )}
    </Inspector>
  );
}

function IssueTokenDialog({ project, connections, token, onClose }: { project: Project; connections: Connection[]; token?: AgentToken; onClose: () => void }) {
  const { t, fmt } = useI18n();
  const toast = useToast();
  const { proxyBase } = useApp();
  const editing = Boolean(token);
  const [name, setName] = useState(token?.name ?? '');
  const [all, setAll] = useState(token ? token.connections.includes('*') : true);
  const [picked, setPicked] = useState<Set<string>>(new Set(token?.connections.filter((c) => c !== '*') ?? []));
  const [expires, setExpires] = useState(token ? 'keep' : '90');
  const [ips, setIps] = useState(token?.ipAllowlist.join(', ') ?? '');
  const [rate, setRate] = useState(token?.rateLimitPerMinute ?? 600);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [issued, setIssued] = useState<string | null>(null);
  const [snippet, setSnippet] = useState<'claude' | 'json' | 'curl' | 'git'>('claude');
  const [serverName, setServerName] = useState('');
  const val = useValidation({
    name: first(rules.required(name), rules.maxLength(name, 100)),
    scope: all || picked.size > 0 ? null : { key: 'v.required' },
    ips: rules.ipList(ips),
    rate: rules.intRange(rate, 1, 100000),
  });

  const issue = async () => {
    if (!val.validate()) return;
    setBusy(true);
    setError(null);
    try {
      const body = {
        name,
        connections: all ? ['*'] : [...picked],
        ...(expires === 'keep' ? {} : { expiresInDays: expires === 'never' ? null : Number(expires) }),
        ipAllowlist: ips.split(/[\s,]+/).map((s) => s.trim()).filter(Boolean),
        rateLimitPerMinute: rate,
      };
      if (token) {
        await api.patch(`/projects/${project.id}/tokens/${token.id}`, body);
        toast('ok', t('token.updatedToast'));
        onClose();
        return;
      }
      const res = await api.post<{ token: string }>(`/projects/${project.id}/tokens`, body);
      setServerName(defaultServerName(project.slug, body.connections, name));
      setIssued(res.token);
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  };

  if (issued) {
    const firstHttp = connections.find((c) => c.kind === 'http' && (all || picked.has(c.slug)));
    const [firstGit, ...otherGit] = connections.filter((c) => c.kind === 'http' && c.config.git?.enabled && (all || picked.has(c.slug))).map((c) => c.slug);
    const server = sanitizeServerName(serverName) || defaultServerName(project.slug, all ? ['*'] : [...picked], name);
    const code =
      snippet === 'claude'
        ? claudeCodeSnippet(proxyBase, project.slug, issued, server)
        : snippet === 'json'
          ? mcpJsonSnippet(proxyBase, project.slug, issued, server)
          : snippet === 'git' && firstGit
            ? gitSnippet(proxyBase, project.slug, [firstGit, ...otherGit], issued)
            : curlSnippet(proxyBase, project.slug, firstHttp?.slug ?? '<connection>', issued);
    return (
      <Dialog kicker={t('token.kicker')} title={t('token.issuedTitle')} onClose={onClose} footer={<Button variant="primary" onClick={onClose}>{t('common.done')}</Button>}>
        <div className="callout">{t('token.onceWarning')}</div>
        <div style={{ marginTop: 12 }}>
          <CodeBlock value={issued} />
        </div>
        <div className="row" style={{ marginTop: 16, marginBottom: 8 }}>
          <span className="caps grow">{t('token.connectAgent')}</span>
          <Segmented
            label={t('token.connectAgent')}
            value={snippet}
            onChange={setSnippet}
            options={[
              { value: 'claude', label: 'Claude Code' },
              { value: 'json', label: '.mcp.json' },
              { value: 'curl', label: 'curl' },
              ...(firstGit ? [{ value: 'git' as const, label: 'git' }] : []),
            ]}
          />
        </div>
        {snippet === 'git' && <div className="small muted" style={{ marginBottom: 8 }}>{t('token.gitHelp')}</div>}
        {(snippet === 'claude' || snippet === 'json') && (
          <Field label={t('token.serverName')} htmlFor="t-server" help={t('token.serverNameHelp')}>
            <input id="t-server" className="input mono" value={serverName} onChange={(e) => setServerName(e.target.value)} onBlur={() => setServerName(server)} />
          </Field>
        )}
        <CodeBlock value={code} />
        {snippet === 'claude' && (
          <>
            <div className="caps" style={{ marginTop: 16, marginBottom: 8 }}>{t('token.removeServer')}</div>
            <div className="small muted" style={{ marginBottom: 8 }}>{t('token.removeServerHelp')}</div>
            <CodeBlock value={claudeCodeRemoveSnippet(server)} />
          </>
        )}
      </Dialog>
    );
  }

  return (
    <Dialog
      kicker={t('token.kicker')}
      title={token ? t('token.editTitle', { name: token.name }) : t('token.issueTitle')}
      onClose={onClose}
      footer={
        <>
          {editing && <span className="small muted grow">{t('token.editNote')}</span>}
          <Button onClick={onClose}>{t('common.cancel')}</Button>
          <Button variant="primary" busy={busy} onClick={() => void issue()}>{editing ? t('common.save') : t('token.create')}</Button>
        </>
      }
    >
      <Field label={t('common.name')} htmlFor="t-name" help={t('token.nameHelp')} error={val.error('name')}>
        <input id="t-name" className="input" value={name} autoFocus {...val.bind('name')} placeholder="claude-code-laptop" onChange={(e) => setName(e.target.value)} />
      </Field>
      <Field label={t('token.scope')} help={t('token.scopeHelp')} error={val.error('scope')}>
        <label className="check">
          <input type="checkbox" checked={all} onChange={(e) => setAll(e.target.checked)} /> {t('token.allConnectionsLong')}
        </label>
        {!all && (
          <div style={{ marginTop: 6, display: 'grid', gap: 4 }}>
            {connections.length === 0 && <span className="small muted">{t('token.noConnections')}</span>}
            {connections.map((c) => (
              <label key={c.id} className="check">
                <input
                  type="checkbox"
                  checked={picked.has(c.slug)}
                  onChange={(e) => {
                    const next = new Set(picked);
                    if (e.target.checked) next.add(c.slug);
                    else next.delete(c.slug);
                    setPicked(next);
                  }}
                />
                <span className="mono">{c.slug}</span> <span className="tag mono">{c.kind === 'http' ? 'HTTP' : 'MCP'}</span>
              </label>
            ))}
          </div>
        )}
      </Field>
      <Field label={t('token.expires')} htmlFor="t-exp">
        <select id="t-exp" className="select" style={{ width: 260 }} value={expires} onChange={(e) => setExpires(e.target.value)}>
          {token && (
            <option value="keep">{t('token.keepExpiry', { when: token.expiresAt ? fmt.dateTime(token.expiresAt) : t('token.never') })}</option>
          )}
          {['7', '30', '90', '365'].map((d) => (
            <option key={d} value={d}>{token ? t('token.daysFromNow', { n: Number(d) }) : t('token.days', { n: Number(d) })}</option>
          ))}
          <option value="never">{t('token.never')}</option>
        </select>
      </Field>
      <Field label={t('token.ipAllowlist')} htmlFor="t-ips" help={t('token.ipHelp')} error={val.error('ips')}>
        <textarea id="t-ips" className="textarea" rows={2} {...val.bind('ips')} value={ips} onChange={(e) => setIps(e.target.value)} placeholder="10.0.0.0/8, 192.168.1.20" />
      </Field>
      <Field label={t('token.rateLimit')} htmlFor="t-rate" error={val.error('rate')}>
        <div className="row">
          <input id="t-rate" type="number" min={1} className="input mono" style={{ width: 110 }} {...val.bind('rate', 'live')} value={rate} onChange={(e) => setRate(Number(e.target.value))} />
          <span className="small muted">{t('token.requestsPerMinute')}</span>
        </div>
      </Field>
      {error && <div className="callout bad" style={{ marginTop: 12 }}>{error}</div>}
    </Dialog>
  );
}
