import { Lock, Pencil, Plus, Trash2, UserRound } from 'lucide-react';
import { useState } from 'react';
import { Table } from '../components/table';
import { Topbar } from '../components/Shell';
import { Button, CodeBlock, ConfirmDialog, Dialog, Empty, Field, PasswordHelp, Segmented, Spinner, State, useToast } from '../components/ui';
import { LOCALES, useI18n, type Locale } from '../i18n';
import { api, errorMessage } from '../lib/api';
import { useApp, useLoad } from '../lib/app';
import type { ThemePref } from '../lib/theme';
import { ROLES, type Role, type User } from '../lib/types';
import { useAccess } from '../lib/access';
import { diverged, first, rules, useValidation } from '../lib/validate';
import { isUnencryptedUrl } from '../lib/transport';

// ------------------------------------------------------------------ users

export function UsersPage() {
  const { t, fmt } = useI18n();
  const toast = useToast();
  const { session, projects, refreshProjects } = useApp();
  const { data, reload } = useLoad(() => api.get<{ users: User[] }>('/users'), []);
  const [dialog, setDialog] = useState<{ user?: User } | null>(null);
  const [deleting, setDeleting] = useState<User | null>(null);
  const projectSlug = new Map(projects.map((p) => [p.id, p.slug]));
  const scopeLabel = (u: User) => (u.projects === null ? t('users.allProjects') : u.projects.map((id) => projectSlug.get(id) ?? '?').join(', ') || t('users.noProjects'));
  return (
    <>
      <Topbar
        title={t('nav.users')}
        sub={t('users.countN', { n: data?.users.length ?? 0 })}
        actions={<Button variant="primary" icon={<Plus />} onClick={() => setDialog({})}>{t('users.add')}</Button>}
        onRefresh={() => Promise.all([reload(), refreshProjects()])}
      />
      <div className="scroll">
        {!data ? (
          <div className="empty"><Spinner /></div>
        ) : data.users.length === 0 ? (
          <Empty title={t('users.empty')} />
        ) : (
          <Table id="users">
            <thead>
              <tr>
                <th>{t('auth.username')}</th>
                <th>{t('users.role')}</th>
                <th>{t('users.projects')}</th>
                <th>{t('users.twoFactor')}</th>
                <th>{t('users.lastLogin')}</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {data.users.map((u) => (
                <tr key={u.id} style={{ cursor: 'default' }}>
                  <td>
                    <span className="row"><UserRound size={14} className="muted" /> <span className="mono-name">{u.username}</span> {u.id === session?.user.id && <span className="tag">{t('users.you')}</span>}</span>
                  </td>
                  <td><span className="tag">{t(`role.${u.role}`)}</span></td>
                  <td className="mono small ellipsis" style={{ maxWidth: 280 }}>{u.role === 'owner' ? t('users.allProjects') : scopeLabel(u)}</td>
                  <td>{u.totpEnabled ? <State kind="ok">{t('common.enabled')}</State> : <State kind="warn">{t('users.notEnabled')}</State>}</td>
                  <td className="small muted">{fmt.relative(u.lastLoginAt)}</td>
                  <td style={{ textAlign: 'right', whiteSpace: 'nowrap' }}>
                    {u.id !== session?.user.id && (
                      <>
                        <Button variant="ghost" icon={<Pencil />} aria-label={t('users.editAccess')} title={t('users.editAccess')} onClick={() => setDialog({ user: u })} />
                        <Button variant="ghost" icon={<Trash2 />} aria-label={t('common.delete')} title={t('common.delete')} onClick={() => setDeleting(u)} />
                      </>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </Table>
        )}
      </div>
      {dialog && (
        <UserDialog
          user={dialog.user}
          onClose={() => setDialog(null)}
          onSaved={() => {
            setDialog(null);
            void reload();
          }}
        />
      )}
      {deleting && (
        <ConfirmDialog
          title={t('users.deleteTitle', { name: deleting.username })}
          message={t('users.deleteMessage')}
          confirmLabel={t('common.delete')}
          onClose={() => setDeleting(null)}
          onConfirm={async () => {
            await api.del(`/users/${deleting.id}`);
            toast('ok', t('users.deletedToast'));
            await reload();
          }}
        />
      )}
    </>
  );
}

/** Create a user, or change an existing user's role and project access. */
function UserDialog({ user, onClose, onSaved }: { user?: User; onClose: () => void; onSaved: () => void }) {
  const { t } = useI18n();
  const toast = useToast();
  const { projects } = useApp();
  const [username, setUsername] = useState(user?.username ?? '');
  const [password, setPassword] = useState('');
  const [role, setRole] = useState<Role>(user?.role ?? 'viewer');
  const [allProjects, setAllProjects] = useState(user ? user.projects === null : false);
  const [picked, setPicked] = useState<Set<string>>(new Set(user?.projects ?? []));
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const val = useValidation({
    username: user ? null : rules.username(username),
    password: user ? null : rules.password(password),
    projects: role === 'owner' || allProjects || picked.size > 0 ? null : { key: 'users.pickProject' },
  });
  const save = async () => {
    if (!val.validate()) return;
    setBusy(true);
    setError(null);
    const access = { role, projects: role === 'owner' || allProjects ? null : [...picked] };
    try {
      if (user) {
        await api.patch(`/users/${user.id}`, access);
        toast('ok', t('users.updatedToast'));
      } else {
        await api.post('/users', { username, password, ...access });
      }
      onSaved();
    } catch (err) {
      setError(errorMessage(err));
      setBusy(false);
    }
  };
  return (
    <Dialog
      kicker={t('users.kicker')}
      title={user ? t('users.editTitle', { name: user.username }) : t('users.addTitle')}
      onClose={onClose}
      footer={
        <>
          <Button onClick={onClose}>{t('common.cancel')}</Button>
          <Button variant="primary" busy={busy} onClick={() => void save()}>{user ? t('common.save') : t('users.create')}</Button>
        </>
      }
    >
      {!user && (
        <>
          <Field label={t('auth.username')} htmlFor="u-name" error={val.error('username')}>
            <input id="u-name" className="input" autoFocus value={username} onChange={(e) => setUsername(e.target.value)} {...val.bind('username', 'live')} autoComplete="off" />
          </Field>
          <Field label={t('auth.password')} htmlFor="u-pass" help={<PasswordHelp value={password} rule={t('users.passwordHelp')} />} error={val.error('password')}>
            <input id="u-pass" type="password" className="input" value={password} onChange={(e) => setPassword(e.target.value)} {...val.bind('password', 'live')} autoComplete="new-password" />
          </Field>
        </>
      )}
      <Field label={t('users.role')} help={t(`role.${role}Help`)}>
        <Segmented
          label={t('users.role')}
          value={role}
          onChange={setRole}
          options={ROLES.map((r) => ({ value: r, label: t(`role.${r}`) }))}
        />
      </Field>
      {role !== 'owner' && (
        <Field label={t('users.projects')} error={val.error('projects')}>
          <label className="check">
            <input type="checkbox" checked={allProjects} onChange={(e) => setAllProjects(e.target.checked)} /> {t('users.allProjectsLong')}
          </label>
          {!allProjects && (
            <div style={{ marginTop: 6, display: 'grid', gap: 4 }}>
              {projects.length === 0 && <span className="small muted">{t('users.noProjectsYet')}</span>}
              {projects.map((p) => (
                <label key={p.id} className="check">
                  <input
                    type="checkbox"
                    checked={picked.has(p.id)}
                    onChange={(e) => {
                      const next = new Set(picked);
                      if (e.target.checked) next.add(p.id);
                      else next.delete(p.id);
                      setPicked(next);
                      val.touch('projects');
                    }}
                  />
                  <span className="mono">{p.slug}</span> <span className="muted small">{p.name}</span>
                </label>
              ))}
            </div>
          )}
        </Field>
      )}
      {error && <div className="callout bad" style={{ marginTop: 12 }}>{error}</div>}
    </Dialog>
  );
}

// ---------------------------------------------------------------- account

export function AccountPage() {
  const { t } = useI18n();
  const toast = useToast();
  const { session, setSession } = useApp();
  const [current, setCurrent] = useState('');
  const [next, setNext] = useState('');
  const [confirm, setConfirm] = useState('');
  const [busy, setBusy] = useState<string | null>(null);
  const [enroll, setEnroll] = useState<{ secret: string; qr: string } | null>(null);
  const [code, setCode] = useState('');
  const [disablePw, setDisablePw] = useState('');
  const user = session?.user;
  const pw = useValidation({
    current: rules.required(current),
    next: rules.password(next),
    confirm: rules.same(confirm, next, 'auth.passwordMismatch'),
  });
  const confirmError = pw.error('confirm') ?? (diverged(next, confirm) ? t('auth.passwordMismatch') : undefined);
  const codeVal = useValidation({ code: rules.totp(code) });
  const disVal = useValidation({ password: rules.required(disablePw) });

  const run = async (key: string, fn: () => Promise<void>) => {
    setBusy(key);
    try {
      await fn();
    } catch (err) {
      toast('bad', errorMessage(err));
    } finally {
      setBusy(null);
    }
  };
  const refreshUser = async () => {
    const s = await api.get<{ user: User; csrfToken: string }>('/auth/session');
    setSession(s);
  };

  return (
    <>
      <Topbar title={t('nav.account')} sub={user?.username} onRefresh={refreshUser} />
      <div className="scroll">
        <div className="page-pad">
          <div className="settings-block">
            <div className="panel-head"><span className="caps">{t('account.password')}</span></div>
            <div className="body">
              <Field label={t('account.current')} htmlFor="a-cur" error={pw.error('current')}>
                <input id="a-cur" type="password" className="input" value={current} onChange={(e) => setCurrent(e.target.value)} {...pw.bind('current')} autoComplete="current-password" />
              </Field>
              <Field label={t('account.new')} htmlFor="a-new" help={<PasswordHelp value={next} />} error={pw.error('next')}>
                <input id="a-new" type="password" className="input" value={next} onChange={(e) => setNext(e.target.value)} {...pw.bind('next', 'live')} autoComplete="new-password" />
              </Field>
              <Field label={t('auth.confirmPassword')} htmlFor="a-conf" error={confirmError}>
                <input id="a-conf" type="password" className="input" value={confirm} onChange={(e) => setConfirm(e.target.value)} {...pw.bind('confirm')} aria-invalid={confirmError ? true : undefined} autoComplete="new-password" />
              </Field>
              <div className="row" style={{ justifyContent: 'flex-end' }}>
                <Button
                  variant="primary"
                  busy={busy === 'pw'}
                  onClick={() => {
                    if (!pw.validate()) return;
                    void run('pw', async () => {
                      await api.post('/account/password', { current, next });
                      setCurrent('');
                      setNext('');
                      setConfirm('');
                      pw.reset();
                      toast('ok', t('account.passwordChanged'));
                    });
                  }}
                >
                  {t('account.changePassword')}
                </Button>
              </div>
            </div>
          </div>

          <div className="settings-block">
            <div className="panel-head">
              <span className="caps grow">{t('account.twoFactor')}</span>
              {user?.totpEnabled ? <State kind="ok">{t('common.enabled')}</State> : <State kind="warn">{t('users.notEnabled')}</State>}
            </div>
            <div className="body">
              {user?.totpEnabled ? (
                <>
                  <p className="small muted">{t('account.totpOnText')}</p>
                  <Field label={t('auth.password')} htmlFor="a-dis" error={disVal.error('password')}>
                    <input id="a-dis" type="password" className="input" value={disablePw} onChange={(e) => setDisablePw(e.target.value)} {...disVal.bind('password')} autoComplete="current-password" />
                  </Field>
                  <div className="row" style={{ justifyContent: 'flex-end' }}>
                    <Button
                      variant="danger"
                      busy={busy === 'dis'}
                      onClick={() =>
                        disVal.validate() &&
                        void run('dis', async () => {
                          await api.post('/account/totp/disable', { password: disablePw });
                          setDisablePw('');
                          await refreshUser();
                          toast('ok', t('account.totpDisabled'));
                        })
                      }
                    >
                      {t('account.disableTotp')}
                    </Button>
                  </div>
                </>
              ) : !enroll ? (
                <>
                  <p className="small muted">{t('account.totpOffText')}</p>
                  <Button
                    variant="primary"
                    icon={<Lock />}
                    busy={busy === 'begin'}
                    onClick={() => void run('begin', async () => setEnroll(await api.post<{ secret: string; qr: string }>('/account/totp/begin')))}
                  >
                    {t('account.enableTotp')}
                  </Button>
                </>
              ) : (
                <>
                  <p className="small muted">{t('account.scanText')}</p>
                  <div className="row" style={{ alignItems: 'flex-start', gap: 16 }}>
                    <img src={enroll.qr} width={180} height={180} alt={t('account.qrAlt')} style={{ background: '#fff', padding: 6, borderRadius: 4 }} />
                    <div className="grow">
                      <div className="caps" style={{ marginBottom: 4 }}>{t('account.manualKey')}</div>
                      <div className="code" style={{ paddingRight: 10 }}>{enroll.secret}</div>
                      <Field label={t('auth.totpCode')} htmlFor="a-code" error={codeVal.error('code')}>
                        <input id="a-code" className="input mono" inputMode="numeric" maxLength={6} value={code} onChange={(e) => setCode(e.target.value.replace(/[^0-9]/g, ''))} {...codeVal.bind('code')} autoComplete="one-time-code" />
                      </Field>
                      <div className="row" style={{ justifyContent: 'flex-end' }}>
                        <Button onClick={() => setEnroll(null)}>{t('common.cancel')}</Button>
                        <Button
                          variant="primary"
                          busy={busy === 'enable'}
                          onClick={() =>
                            codeVal.validate() &&
                            void run('enable', async () => {
                              await api.post('/account/totp/enable', { code });
                              setEnroll(null);
                              setCode('');
                              await refreshUser();
                              toast('ok', t('account.totpEnabled'));
                            })
                          }
                        >
                          {t('auth.verify')}
                        </Button>
                      </div>
                    </div>
                  </div>
                </>
              )}
            </div>
          </div>
        </div>
      </div>
    </>
  );
}

// --------------------------------------------------------------- settings

const RETENTION_OPTIONS = [0, 30, 90, 180, 365, 730];

/** Owner setting: delete audit entries older than N days (0 = keep everything). */
function AuditRetention() {
  const { t } = useI18n();
  const toast = useToast();
  const { data, reload } = useLoad(() => api.get<{ settings: { auditRetentionDays: number } }>('/settings'), []);
  const current = data?.settings.auditRetentionDays ?? null;
  const [picked, setPicked] = useState<number | null>(null);
  const [busy, setBusy] = useState(false);
  const [confirm, setConfirm] = useState(false);
  const value = picked ?? current ?? 0;
  const options = current !== null && !RETENTION_OPTIONS.includes(current) ? [...RETENTION_OPTIONS, current].sort((a, b) => a - b) : RETENTION_OPTIONS;
  // Shortening (or starting) retention deletes entries: ask first.
  const deletes = value !== 0 && (current === 0 || (current !== null && value < current));

  const save = async () => {
    const r = await api.put<{ pruned: number }>('/settings', { auditRetentionDays: value });
    setPicked(null);
    await reload();
    toast('ok', r.pruned ? t('settings.retentionPruned', { n: r.pruned }) : t('common.savedToast'));
  };
  const onSave = async () => {
    if (deletes) return setConfirm(true);
    setBusy(true);
    try {
      await save();
    } catch (err) {
      toast('bad', errorMessage(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="settings-block">
      <div className="panel-head"><span className="caps">{t('settings.auditLog')}</span></div>
      <div className="body">
        <Field label={t('settings.retention')} htmlFor="st-retention" help={t('settings.retentionHelp')}>
          <select id="st-retention" className="select" style={{ width: 240 }} value={value} disabled={current === null} onChange={(e) => setPicked(Number(e.target.value))}>
            {options.map((d) => (
              <option key={d} value={d}>{d === 0 ? t('settings.retentionForever') : t('dash.days', { n: d })}</option>
            ))}
          </select>
        </Field>
        <div className="row" style={{ justifyContent: 'flex-end' }}>
          <Button variant="primary" busy={busy} disabled={current === null || value === current} onClick={() => void onSave()}>{t('common.save')}</Button>
        </div>
      </div>
      {confirm && (
        <ConfirmDialog
          title={t('settings.retentionConfirmTitle')}
          message={t('settings.retentionConfirm', { n: value })}
          confirmLabel={t('settings.retentionDelete')}
          onClose={() => setConfirm(false)}
          onConfirm={save}
        />
      )}
    </div>
  );
}

function ChangePassphrase() {
  const { t } = useI18n();
  const toast = useToast();
  const [current, setCurrent] = useState('');
  const [next, setNext] = useState('');
  const [confirm, setConfirm] = useState('');
  const [busy, setBusy] = useState(false);
  const val = useValidation({
    current: rules.required(current),
    next: first(rules.password(next), next && next === current ? { key: 'settings.passphraseSame' } : null),
    confirm: rules.same(confirm, next, 'setup.passphraseMismatch'),
  });
  const confirmError = val.error('confirm') ?? (diverged(next, confirm) ? t('setup.passphraseMismatch') : undefined);
  const save = async () => {
    if (!val.validate()) return;
    setBusy(true);
    try {
      await api.post('/vault/passphrase', { current, next });
      setCurrent('');
      setNext('');
      setConfirm('');
      val.reset();
      toast('ok', t('settings.passphraseChanged'));
    } catch (err) {
      toast('bad', errorMessage(err));
    } finally {
      setBusy(false);
    }
  };
  return (
    <div className="settings-block">
      <div className="panel-head"><span className="caps">{t('settings.changePassphrase')}</span></div>
      <div className="body">
        <p className="small muted" style={{ marginTop: 0 }}>{t('settings.changePassphraseText')}</p>
        <Field label={t('settings.currentPassphrase')} htmlFor="pp-cur" error={val.error('current')}>
          <input id="pp-cur" type="password" className="input" value={current} onChange={(e) => setCurrent(e.target.value)} {...val.bind('current')} autoComplete="off" />
        </Field>
        <Field label={t('settings.newPassphrase')} htmlFor="pp-new" help={<PasswordHelp value={next} rule={t('setup.passphraseHelp')} />} error={val.error('next')}>
          <input id="pp-new" type="password" className="input" value={next} onChange={(e) => setNext(e.target.value)} {...val.bind('next', 'live')} autoComplete="off" />
        </Field>
        <Field label={t('setup.passphraseConfirm')} htmlFor="pp-conf" error={confirmError}>
          <input id="pp-conf" type="password" className="input" value={confirm} onChange={(e) => setConfirm(e.target.value)} {...val.bind('confirm')} aria-invalid={confirmError ? true : undefined} autoComplete="off" />
        </Field>
        <div className="row" style={{ justifyContent: 'flex-end' }}>
          <Button variant="primary" busy={busy} onClick={() => void save()}>{t('settings.changePassphrase')}</Button>
        </div>
      </div>
    </div>
  );
}

export function SettingsPage({ theme, setTheme }: { theme: ThemePref; setTheme: (t: ThemePref) => void }) {
  const { t, locale, setLocale } = useI18n();
  const { status, refreshStatus, setSession, proxyBase } = useApp();
  const [confirmSeal, setConfirmSeal] = useState(false);
  const { isOwner } = useAccess();
  return (
    <>
      <Topbar title={t('nav.settings')} sub={`Keynest ${status?.version ?? ''}`} onRefresh={refreshStatus} />
      <div className="scroll">
        <div className="page-pad">
          <div className="settings-block">
            <div className="panel-head"><span className="caps">{t('settings.appearance')}</span></div>
            <div className="body">
              <Field label={t('settings.theme')}>
                <Segmented
                  label={t('settings.theme')}
                  value={theme}
                  onChange={setTheme}
                  options={[
                    { value: 'light', label: t('settings.light') },
                    { value: 'dark', label: t('settings.dark') },
                    { value: 'system', label: t('settings.system') },
                  ]}
                />
              </Field>
              <Field label={t('settings.language')} htmlFor="st-lang" help={t('settings.languageHelp')}>
                <select id="st-lang" className="select" style={{ width: 200 }} value={locale} onChange={(e) => setLocale(e.target.value as Locale)}>
                  {Object.entries(LOCALES).map(([code, l]) => (
                    <option key={code} value={code}>{l.label}</option>
                  ))}
                </select>
              </Field>
            </div>
          </div>
          <div className="settings-block">
            <div className="panel-head"><span className="caps">{t('settings.vault')}</span></div>
            <div className="body">
              <Field label={t('settings.vaultState')}>
                {status?.sealed ? <State kind="bad">{t('vault.sealed')}</State> : <State kind="ok">{t('vault.unsealed')}</State>}
              </Field>
              <Field label={t('settings.unsealMode')} help={status?.unsealMode === 'file' ? t('settings.fileModeHelp') : t('settings.passphraseModeHelp')}>
                <span className="mono">{status?.unsealMode === 'file' ? t('settings.fileMode') : t('settings.passphraseMode')}</span>
              </Field>
              <Field label={t('settings.agentGateway')} help={t('settings.agentGatewayHelp')}>
                <span className="mono">{proxyBase}</span>
                {isUnencryptedUrl(proxyBase) && <div className="callout warn" style={{ marginTop: 6 }}>{t('settings.agentGatewayInsecure')}</div>}
              </Field>
              {isOwner && status?.unsealMode === 'passphrase' && (
                <div className="row" style={{ justifyContent: 'flex-end' }}>
                  <Button variant="danger" icon={<Lock />} onClick={() => setConfirmSeal(true)}>{t('settings.seal')}</Button>
                </div>
              )}
            </div>
          </div>
          {isOwner && status?.unsealMode === 'passphrase' && <ChangePassphrase />}
          {isOwner && <AuditRetention />}
          {isOwner && <div className="settings-block">
            <div className="panel-head"><span className="caps">{t('settings.backup')}</span></div>
            <div className="body">
              <p className="small muted" style={{ marginTop: 0 }}>{t('settings.backupText')}</p>
              <CodeBlock value="docker compose exec keynest node /app/server/dist/index.js backup /data/backups/keynest.db" />
              <p className="small muted">{t('settings.rekeyText')}</p>
            </div>
          </div>}
        </div>
      </div>
      {confirmSeal && (
        <ConfirmDialog
          title={t('settings.sealTitle')}
          message={t('settings.sealMessage')}
          confirmLabel={t('settings.seal')}
          onClose={() => setConfirmSeal(false)}
          onConfirm={async () => {
            await api.post('/seal');
            setSession(null);
            await refreshStatus();
          }}
        />
      )}
    </>
  );
}
