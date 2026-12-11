import { Cable, KeyRound, LogIn, Pencil, PlugZap, Plus, Power, Trash2, Unplug } from 'lucide-react';
import { useEffect, useMemo, useState, type ReactNode } from 'react';
import { Table } from '../../components/table';
import { Topbar } from '../../components/Shell';
import { Button, CodeBlock, ConfirmDialog, Empty, Facts, Inspector, SearchInput, Section, Spinner, State, useToast } from '../../components/ui';
import { useI18n } from '../../i18n';
import { api, errorMessage } from '../../lib/api';
import { useApp, useLoad } from '../../lib/app';
import { gitUrl, httpUrl, mcpUrl } from '../../lib/snippets';
import { unencryptedOrigins } from '../../lib/transport';
import { HTTP_METHODS } from '../../lib/types';
import type { AgentToken, Connection, Project, Secret, Stats, ToolInfo } from '../../lib/types';
import { ConnectionDialog, toConnectionInput } from './ConnectionDialog';
import { useAccess } from '../../lib/access';
import { ReadOnlyTag } from '../../components/ui';

interface PageData {
  connections: Connection[];
  secrets: Secret[];
  tokens: AgentToken[];
  usage: Map<string, { calls: number; denied: number; lastTs: number }>;
}

export function ConnectionsPage({ project }: { project: Project }) {
  const { t, fmt } = useI18n();
  const { refreshProjects } = useApp();
  const { canWrite } = useAccess();
  const [query, setQuery] = useState('');
  const [kind, setKind] = useState('');
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [dialog, setDialog] = useState<{ mode: 'create' } | { mode: 'edit'; conn: Connection } | null>(null);
  /** Connection just created or edited: its inspector runs the connectivity check once. */
  const [autoTestId, setAutoTestId] = useState<string | null>(null);
  const toast = useToast();

  // Back from an OAuth sign-in: #/p/<slug>/connections?select=<id>&oauth=connected|error&reason=…
  useEffect(() => {
    const [path, query] = window.location.hash.split('?');
    if (!query) return;
    const params = new URLSearchParams(query);
    const select = params.get('select');
    if (select) setSelectedId(select);
    const outcome = params.get('oauth');
    if (outcome === 'connected') toast('ok', t('oauth.connectedToast'));
    else if (outcome === 'error') toast('bad', t('oauth.failedToast', { reason: params.get('reason') ?? 'unknown' }));
    window.history.replaceState(null, '', `${window.location.pathname}${path}`);
  }, []);

  const { data, reload } = useLoad<PageData>(async () => {
    const [c, s, tk, stats] = await Promise.all([
      api.get<{ connections: Connection[] }>(`/projects/${project.id}/connections`),
      api.get<{ secrets: Secret[] }>(`/projects/${project.id}/secrets`),
      api.get<{ tokens: AgentToken[] }>(`/projects/${project.id}/tokens`),
      api.get<Stats>(`/stats?days=30&projectId=${project.id}`),
    ]);
    return {
      connections: c.connections,
      secrets: s.secrets,
      tokens: tk.tokens,
      usage: new Map(stats.byConnection.map((u) => [u.slug, u])),
    };
  }, [project.id]);

  const list = useMemo(() => {
    const q = query.toLowerCase();
    return (data?.connections ?? []).filter(
      (c) => (!kind || c.kind === kind) && (!q || `${c.name} ${c.slug} ${c.url} ${c.description}`.toLowerCase().includes(q)),
    );
  }, [data, query, kind]);
  const selected = data?.connections.find((c) => c.id === selectedId) ?? null;

  const authLabel = (c: Connection) => {
    const a = c.config.auth;
    switch (a.type) {
      case 'bearer':
        return `Bearer · ${a.secret}`;
      case 'basic':
        return 'Basic';
      case 'custom':
        return `${t('auth.custom')} · ${a.headers.map((h) => h.name).join(', ') || a.query.map((q) => `?${q.name}`).join(', ')}`;
      case 'oauth2_client_credentials':
        return 'OAuth2 client credentials';
      case 'oauth2_authorization_code':
        return t('auth.oauthCodeShort');
      default:
        return t('auth.none');
    }
  };
  const accessLabel = (c: Connection) =>
    c.kind === 'http'
      ? t('conn.rulesN', { n: c.config.policy.rules.length })
      : c.config.policy.allowAllTools
        ? t('conn.allTools')
        : t('conn.toolsN', { n: c.config.policy.tools.length });

  return (
    <>
      <Topbar
        title={t('nav.connections')}
        sub={`${project.slug} · ${t('conn.countN', { n: data?.connections.length ?? 0 })}`}
        actions={canWrite ? <Button variant="primary" icon={<Plus />} onClick={() => setDialog({ mode: 'create' })}>{t('conn.add')}</Button> : <ReadOnlyTag />}
        onRefresh={() => Promise.all([reload(), refreshProjects()])}
      />
      <div className="content">
        <div className="page">
          <div className="toolbar">
            <SearchInput value={query} onChange={setQuery} placeholder={t('conn.search')} />
            <select className="select" style={{ width: 160 }} value={kind} onChange={(e) => setKind(e.target.value)} aria-label={t('conn.kind')}>
              <option value="">{t('conn.allKinds')}</option>
              <option value="http">HTTP API</option>
              <option value="mcp">MCP server</option>
            </select>
            <span className="count">{t('common.nOfM', { n: list.length, m: data?.connections.length ?? 0 })}</span>
          </div>
          <div className="scroll">
            {!data ? (
              <div className="empty"><Spinner /></div>
            ) : data.connections.length === 0 ? (
              <Empty
                title={t('conn.emptyTitle')}
                text={t('conn.emptyText')}
                action={canWrite ? <Button variant="primary" icon={<Plus />} onClick={() => setDialog({ mode: 'create' })}>{t('conn.add')}</Button> : undefined}
              />
            ) : (
              <Table id="connections">
                <thead>
                  <tr>
                    <th>{t('common.name')}</th>
                    <th>{t('conn.kind')}</th>
                    <th>{t('conn.auth')}</th>
                    <th>{t('conn.access')}</th>
                    <th className="num">{t('conn.calls30d')}</th>
                    <th>{t('conn.lastCall')}</th>
                    <th>{t('common.state')}</th>
                  </tr>
                </thead>
                <tbody>
                  {list.map((c) => {
                    const usage = data.usage.get(c.slug);
                    return (
                      <tr key={c.id} aria-selected={c.id === selectedId} onClick={() => setSelectedId(c.id === selectedId ? null : c.id)}>
                        <td>
                          <div className="mono-name">{c.slug}</div>
                          <div className="sub ellipsis" style={{ maxWidth: 360 }}>{c.url}</div>
                        </td>
                        <td><span className="tag mono">{c.kind === 'http' ? 'HTTP' : 'MCP'}</span></td>
                        <td className="mono small ellipsis" style={{ maxWidth: 240 }}>{authLabel(c)}</td>
                        <td>{accessLabel(c)}</td>
                        <td className="num">{fmt.number(usage?.calls ?? 0)}</td>
                        <td className="small muted">{fmt.relative(usage?.lastTs)}</td>
                        <td style={{ whiteSpace: 'nowrap' }}>
                          {!c.enabled ? (
                            <State kind="off">{t('common.disabled')}</State>
                          ) : c.oauth && c.oauth.state !== 'connected' ? (
                            <State kind="warn">{t('oauth.signInNeeded')}</State>
                          ) : (
                            <State kind="on">{t('common.enabled')}</State>
                          )}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </Table>
            )}
          </div>
        </div>
        {selected && data && (
          <ConnectionInspector
            key={selected.id}
            project={project}
            conn={selected}
            tokens={data.tokens}
            authLabel={authLabel(selected)}
            autoTest={autoTestId === selected.id}
            onAutoTested={() => setAutoTestId(null)}
            onClose={() => setSelectedId(null)}
            onEdit={() => setDialog({ mode: 'edit', conn: selected })}
            onChanged={async () => {
              await reload();
              await refreshProjects();
            }}
            onDeleted={async () => {
              setSelectedId(null);
              await reload();
              await refreshProjects();
            }}
          />
        )}
      </div>
      {dialog && data && (
        <ConnectionDialog
          project={project}
          secrets={data.secrets}
          connection={dialog.mode === 'edit' ? dialog.conn : undefined}
          onClose={() => {
            setDialog(null);
            // A Save that created secrets but then failed to create the connection leaves them behind.
            void reload();
          }}
          onSaved={async (conn) => {
            setDialog(null);
            await reload();
            await refreshProjects();
            setAutoTestId(conn.id);
            setSelectedId(conn.id);
          }}
        />
      )}
    </>
  );
}

function ConnectionInspector({
  project,
  conn,
  tokens,
  authLabel,
  autoTest,
  onAutoTested,
  onClose,
  onEdit,
  onChanged,
  onDeleted,
}: {
  project: Project;
  conn: Connection;
  tokens: AgentToken[];
  authLabel: string;
  autoTest?: boolean;
  onAutoTested?: () => void;
  onClose: () => void;
  onEdit: () => void;
  onChanged: () => Promise<void>;
  onDeleted: () => Promise<void>;
}) {
  const { t } = useI18n();
  const toast = useToast();
  const { proxyBase } = useApp();
  const [testing, setTesting] = useState(false);
  const [test, setTest] = useState<{
    ok: boolean;
    status?: number;
    path?: string;
    location?: string | null;
    preview?: string;
    error?: string;
    durationMs: number;
    tools?: ToolInfo[];
  } | null>(null);
  const [toolSel, setToolSel] = useState<Set<string>>(() => new Set(conn.kind === 'mcp' ? conn.config.policy.tools : []));
  const [confirmDelete, setConfirmDelete] = useState(false);
  const [saving, setSaving] = useState(false);
  const { canWrite } = useAccess();
  const agents = tokens.filter((tk) => tk.status === 'active' && (tk.connections.includes('*') || tk.connections.includes(conn.slug)));

  const runTest = async () => {
    setTesting(true);
    try {
      // HTTP: the server uses the connection's test path (set by its template).
      const res = await api.post<typeof test & object>(`/projects/${project.id}/connections/${conn.id}/test`, {});
      setTest(res);
    } catch (err) {
      setTest({ ok: false, error: errorMessage(err), durationMs: 0 });
    } finally {
      setTesting(false);
    }
  };

  // Right after create/edit: check the connection once, unless it still waits for an OAuth sign-in.
  useEffect(() => {
    if (!autoTest) return;
    onAutoTested?.();
    if (!canWrite || !conn.enabled) return;
    if (conn.config.auth.type === 'oauth2_authorization_code' && conn.oauth?.state !== 'connected') return;
    void runTest();
  }, [autoTest]);

  const update = async (patch: Parameters<typeof toConnectionInput>[1], message: string) => {
    setSaving(true);
    try {
      await api.put(`/projects/${project.id}/connections/${conn.id}`, toConnectionInput(conn, patch));
      toast('ok', message);
      await onChanged();
    } catch (err) {
      toast('bad', errorMessage(err));
    } finally {
      setSaving(false);
    }
  };

  const settings = conn.config.settings;
  const auth = conn.config.auth;
  const insecure = unencryptedOrigins([
    conn.url,
    auth.type === 'oauth2_client_credentials' || auth.type === 'oauth2_authorization_code' ? auth.tokenUrl : null,
    auth.type === 'oauth2_authorization_code' ? auth.authorizationUrl : null,
    conn.kind === 'http' && conn.config.git?.enabled ? conn.config.git.url : null,
  ]);
  return (
    <Inspector icon={<Cable />} title={conn.slug} tag={`${conn.kind === 'http' ? 'HTTP API' : 'MCP server'} · ${conn.name}`} onClose={onClose}>
      {conn.description && (
        <Section>
          <div className="text-2">{conn.description}</div>
        </Section>
      )}
      <Section title={t('conn.agentEndpoint')}>
        {conn.kind === 'http' ? (
          <>
            <CodeBlock value={`${httpUrl(proxyBase, project.slug, conn.slug)}/…`} />
            <div className="small muted" style={{ marginTop: 6 }}>{t('conn.httpEndpointHelp')}</div>
            {conn.config.git?.enabled && (
              <>
                <div style={{ marginTop: 10 }}>
                  <CodeBlock value={gitUrl(proxyBase, project.slug, conn.slug)} />
                </div>
                <div className="small muted" style={{ marginTop: 6 }}>
                  {t(conn.config.git.push ? 'conn.gitEndpointHelpPush' : 'conn.gitEndpointHelp')}
                </div>
              </>
            )}
          </>
        ) : (
          <>
            <CodeBlock value={mcpUrl(proxyBase, project.slug)} />
            <div className="small muted" style={{ marginTop: 6 }}>{t('conn.mcpEndpointHelp', { prefix: `${conn.slug}__` })}</div>
          </>
        )}
      </Section>
      <Section title={t('common.facts')}>
        <Facts
          items={[
            [t('common.state'), conn.enabled ? <State kind="on">{t('common.enabled')}</State> : <State kind="off">{t('common.disabled')}</State>],
            [t('conn.upstream'), <span className="mono">{conn.url}</span>],
            [t('conn.auth'), <span className="mono">{authLabel}</span>],
            ...(conn.kind === 'mcp' ? ([[t('conn.transport'), <span className="mono">{conn.config.transport}</span>]] as Array<[string, React.ReactNode]>) : []),
            [t('conn.encryption'), insecure.length ? <State kind="warn">{`${t('conn.unencrypted')} · ${insecure.join(', ')}`}</State> : <State kind="ok">{t('conn.encrypted')}</State>],
            [t('conn.privateNetwork'), settings.allowPrivateNetwork ? <State kind="warn">{t('conn.allowed')}</State> : <State kind="ok">{t('conn.blocked')}</State>],
            [t('conn.timeout'), <span className="mono">{settings.timeoutMs / 1000}s</span>],
          ]}
        />
      </Section>

      {conn.oauth && <OAuthSection project={project} conn={conn} canWrite={canWrite} onChanged={onChanged} />}

      {conn.kind === 'http' ? (
        <Section title={t('conn.allowRules')} aside={<span className="small muted">{t('conn.defaultDeny')}</span>}>
          {conn.config.policy.rules.length === 0 ? (
            <div className="callout">{t('conn.noRules')}</div>
          ) : (
            <ul className="list-plain mono">
              {conn.config.policy.rules.map((r, i) => (
                <li key={i}>
                  {r.deny && <span className="tag" style={{ color: 'var(--red)', marginRight: 4 }}>{t('conn.denyTag')}</span>}
                  <span className="tag mono">{r.methods.length === HTTP_METHODS.length ? '*' : r.methods.join(',')}</span> {r.path}
                </li>
              ))}
            </ul>
          )}
        </Section>
      ) : (
        <Section
          title={t('conn.tools')}
          aside={
            conn.config.policy.allowAllTools ? (
              <State kind="warn">{t('conn.allTools')}</State>
            ) : (
              <span className="small muted">{t('conn.toolsN', { n: conn.config.policy.tools.length })}</span>
            )
          }
        >
          {!test?.tools ? (
            <>
              {conn.config.policy.tools.length > 0 && !conn.config.policy.allowAllTools && (
                <ul className="list-plain mono" style={{ marginBottom: 8 }}>
                  {conn.config.policy.tools.map((tool) => (
                    <li key={tool}>{tool}</li>
                  ))}
                </ul>
              )}
              {canWrite && <Button icon={<PlugZap />} busy={testing} onClick={() => void runTest()}>{t('conn.discoverTools')}</Button>}
            </>
          ) : (
            <>
              <div className="row" style={{ marginBottom: 6 }}>
                <span className="small muted grow">{t('conn.discovered', { n: test.tools.length })}</span>
                <Button variant="ghost" onClick={() => setToolSel(new Set(test.tools!.filter((x) => x.readOnly).map((x) => x.name)))}>{t('conn.selectReadOnly')}</Button>
                <Button variant="ghost" onClick={() => setToolSel(new Set())}>{t('conn.selectNone')}</Button>
              </div>
              <ul className="list-plain" style={{ maxHeight: 280, overflowY: 'auto' }}>
                {test.tools.map((tool) => (
                  <li key={tool.name}>
                    <label className="check grow" title={tool.description}>
                      <input
                        type="checkbox"
                        checked={toolSel.has(tool.name)}
                        onChange={(e) => {
                          const next = new Set(toolSel);
                          if (e.target.checked) next.add(tool.name);
                          else next.delete(tool.name);
                          setToolSel(next);
                        }}
                      />
                      <span className="mono ellipsis">{tool.name}</span>
                    </label>
                    {tool.destructive && <State kind="bad">{t('conn.destructive')}</State>}
                    {tool.readOnly && <State kind="hollow">{t('conn.readOnly')}</State>}
                  </li>
                ))}
              </ul>
              <div className="actions" style={{ marginTop: 8 }}>
                <Button variant="primary" busy={saving} onClick={() => void update({ tools: [...toolSel], allowAllTools: false }, t('conn.toolsSaved'))}>
                  {t('conn.saveTools', { n: toolSel.size })}
                </Button>
              </div>
            </>
          )}
        </Section>
      )}

      <Section title={t('conn.agentsWithAccess')}>
        {agents.length === 0 ? (
          <div className="small muted">{t('conn.noAgents')}</div>
        ) : (
          <ul className="list-plain">
            {agents.map((a) => (
              <li key={a.id}>
                <span className="mono">{a.name}</span>
                <span className="small muted">{a.connections.includes('*') ? t('token.allConnections') : ''}</span>
              </li>
            ))}
          </ul>
        )}
        <a className="small" href={`#/p/${project.slug}/tokens`}>{t('conn.manageTokens')}</a>
      </Section>

      {test && conn.kind === 'http' && (
        <Section title={t('conn.testResult')}>
          {test.error ? (
            <div className="callout bad">{test.error}</div>
          ) : (
            <>
              <Facts
                items={[
                  ...(test.path ? [[t('conn.testedPath'), <span className="mono">GET {test.path}</span>] as [ReactNode, ReactNode]] : []),
                  [t('conn.status'), test.ok ? <State kind="ok">HTTP {test.status}</State> : <State kind="bad">HTTP {test.status}</State>],
                  [t('conn.duration'), <span className="mono">{test.durationMs} ms</span>],
                ]}
              />
              {test.status !== undefined && test.status >= 300 && test.status < 400 && (
                <div className="callout warn" style={{ marginTop: 8 }}>{t('conn.testRedirect', { location: test.location ?? '?' })}</div>
              )}
              {(test.status === 401 || test.status === 403) && <div className="callout bad" style={{ marginTop: 8 }}>{t('conn.testAuthFailed')}</div>}
              {test.preview && <pre className="code" style={{ marginTop: 8, maxHeight: 160, overflow: 'auto' }}>{test.preview}</pre>}
            </>
          )}
        </Section>
      )}
      {test && conn.kind === 'mcp' && test.error && (
        <Section title={t('conn.testResult')}>
          <div className="callout bad">{test.error}</div>
        </Section>
      )}

      {canWrite && <Section title={t('common.actions')}>
        <div className="actions">
          {conn.kind === 'http' && <Button icon={<PlugZap />} busy={testing} onClick={() => void runTest()}>{t('conn.test')}</Button>}
          <Button icon={<Pencil />} onClick={onEdit}>{t('common.edit')}</Button>
          <Button icon={<Power />} busy={saving} onClick={() => void update({ enabled: !conn.enabled }, conn.enabled ? t('conn.disabledToast') : t('conn.enabledToast'))}>
            {conn.enabled ? t('common.disable') : t('common.enable')}
          </Button>
          <Button variant="danger" icon={<Trash2 />} onClick={() => setConfirmDelete(true)}>{t('common.delete')}</Button>
        </div>
      </Section>}

      {confirmDelete && (
        <ConfirmDialog
          title={t('conn.deleteTitle', { name: conn.slug })}
          message={t('conn.deleteMessage')}
          confirmLabel={t('common.delete')}
          onClose={() => setConfirmDelete(false)}
          onConfirm={async () => {
            await api.del(`/projects/${project.id}/connections/${conn.id}`);
            toast('ok', t('conn.deletedToast'));
            await onDeleted();
          }}
        />
      )}
    </Inspector>
  );
}

/** OAuth sign-in state of a connection, with Connect / Reconnect / Disconnect. */
function OAuthSection({ project, conn, canWrite, onChanged }: { project: Project; conn: Connection; canWrite: boolean; onChanged: () => Promise<void> }) {
  const { t, fmt } = useI18n();
  const toast = useToast();
  const [busy, setBusy] = useState(false);
  const [redirect, setRedirect] = useState<{ url: string; host: string } | null>(null);
  const [confirmDisconnect, setConfirmDisconnect] = useState(false);
  const oauth = conn.oauth!;

  const start = async () => {
    setBusy(true);
    try {
      const res = await api.post<{ authorizeUrl: string; authorizationHost: string }>(`/projects/${project.id}/connections/${conn.id}/oauth/start`, {});
      setRedirect({ url: res.authorizeUrl, host: res.authorizationHost });
    } catch (err) {
      toast('bad', errorMessage(err));
    } finally {
      setBusy(false);
    }
  };

  const state =
    oauth.state === 'connected' ? (
      <State kind="ok">{t('oauth.connected')}</State>
    ) : oauth.state === 'reauth_required' ? (
      <State kind="bad">{t('oauth.reauthRequired')}</State>
    ) : (
      <State kind="warn">{t('oauth.notConnected')}</State>
    );
  const items: Array<[string, React.ReactNode]> = [[t('common.state'), state]];
  if (oauth.state !== 'not_connected') {
    if (oauth.issuer) items.push([t('oauth.provider'), <span className="mono">{oauth.issuer.replace(/^https?:\/\//, '')}</span>]);
    items.push([t('oauth.signedInBy'), <span>{oauth.connectedBy ?? '—'} · {fmt.relative(oauth.connectedAt)}</span>]);
    items.push([t('oauth.tokenExpires'), <span>{oauth.expiresAt ? fmt.relative(oauth.expiresAt) : t('oauth.noExpiry')}</span>]);
    items.push([t('oauth.autoRefresh'), oauth.refreshable ? <State kind="ok">{t('common.enabled')}</State> : <State kind="warn">{t('oauth.noRefresh')}</State>]);
    if (oauth.scope) items.push([t('auth.scope'), <span className="mono small">{oauth.scope}</span>]);
  }

  return (
    <Section title={t('oauth.section')}>
      <Facts items={items} />
      {oauth.state === 'not_connected' && <div className="small muted" style={{ marginTop: 8 }}>{t('oauth.notConnectedHelp')}</div>}
      {oauth.state === 'reauth_required' && oauth.error && <div className="callout bad" style={{ marginTop: 8 }}>{oauth.error}</div>}
      {canWrite && (
        <div className="actions" style={{ marginTop: 10 }}>
          <Button variant={oauth.state === 'connected' ? undefined : 'primary'} icon={<LogIn />} busy={busy} onClick={() => void start()}>
            {oauth.state === 'connected' ? t('oauth.reconnect') : t('oauth.connect')}
          </Button>
          {oauth.state !== 'not_connected' && (
            <Button variant="ghost" icon={<Unplug />} onClick={() => setConfirmDisconnect(true)}>{t('oauth.disconnect')}</Button>
          )}
        </div>
      )}
      {redirect && (
        <ConfirmDialog
          title={t('oauth.redirectTitle')}
          message={
            <>
              <p>{t('oauth.redirectMessage', { host: redirect.host })}</p>
              <p className="small muted" style={{ marginTop: 8 }}>
                <KeyRound size={12} /> {t('oauth.redirectNote')}
              </p>
            </>
          }
          confirmLabel={t('oauth.continue')}
          variant="primary"
          onClose={() => setRedirect(null)}
          onConfirm={async () => {
            window.location.assign(redirect.url);
          }}
        />
      )}
      {confirmDisconnect && (
        <ConfirmDialog
          title={t('oauth.disconnectTitle')}
          message={t('oauth.disconnectMessage')}
          confirmLabel={t('oauth.disconnect')}
          onClose={() => setConfirmDisconnect(false)}
          onConfirm={async () => {
            await api.del(`/projects/${project.id}/connections/${conn.id}/oauth`);
            toast('ok', t('oauth.disconnectedToast'));
            await onChanged();
          }}
        />
      )}
    </Section>
  );
}
