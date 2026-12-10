import { KeyRound } from 'lucide-react';
import { useState, type FormEvent, type ReactNode } from 'react';
import { Button, Field, PasswordHelp } from '../components/ui';
import { LOCALES, useI18n, type Locale } from '../i18n';
import { api, errorMessage } from '../lib/api';
import { useApp } from '../lib/app';
import type { Session } from '../lib/types';
import { diverged, rules, useValidation } from '../lib/validate';

function AuthCard({ kicker, title, children, onSubmit, footer }: { kicker: string; title: string; children: ReactNode; onSubmit: (e: FormEvent) => void; footer: ReactNode }) {
  const { locale, setLocale } = useI18n();
  return (
    <div className="auth">
      <form className="auth-card" onSubmit={onSubmit} noValidate>
        <div className="dialog-head">
          <div className="brand-mark" aria-hidden style={{ marginRight: 12, marginTop: 4 }}>
            <KeyRound />
          </div>
          <div className="grow">
            <div className="caps">{kicker}</div>
            <h2>{title}</h2>
          </div>
          <select className="select" style={{ width: 'auto' }} value={locale} onChange={(e) => setLocale(e.target.value as Locale)} aria-label="Language">
            {Object.entries(LOCALES).map(([code, l]) => (
              <option key={code} value={code}>{l.label}</option>
            ))}
          </select>
        </div>
        <div className="dialog-body">{children}</div>
        <div className="dialog-foot">{footer}</div>
      </form>
    </div>
  );
}

export function SetupPage() {
  const { t } = useI18n();
  const { status, refreshStatus, setSession } = useApp();
  const needsPassphrase = status?.unsealMode === 'passphrase' && !status.initialized;
  const [form, setForm] = useState({ setupToken: '', username: 'admin', password: '', confirm: '', passphrase: '', passphraseConfirm: '' });
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const set = (k: keyof typeof form) => (e: { target: { value: string } }) => setForm({ ...form, [k]: e.target.value });
  const val = useValidation({
    setupToken: rules.required(form.setupToken),
    username: rules.username(form.username),
    password: rules.password(form.password),
    confirm: rules.same(form.confirm, form.password, 'auth.passwordMismatch'),
    passphrase: needsPassphrase ? rules.password(form.passphrase) : null,
    passphraseConfirm: needsPassphrase ? rules.same(form.passphraseConfirm, form.passphrase, 'setup.passphraseMismatch') : null,
  });
  const confirmError = val.error('confirm') ?? (diverged(form.password, form.confirm) ? t('auth.passwordMismatch') : undefined);
  const ppConfirmError = val.error('passphraseConfirm') ?? (diverged(form.passphrase, form.passphraseConfirm) ? t('setup.passphraseMismatch') : undefined);

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    if (!val.validate()) return;
    setBusy(true);
    try {
      const session = await api.post<Session>('/setup', {
        setupToken: form.setupToken.trim(),
        username: form.username,
        password: form.password,
        passphrase: needsPassphrase ? form.passphrase : undefined,
      });
      setSession(session);
      await refreshStatus();
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <AuthCard
      kicker={t('setup.kicker')}
      title={t('setup.title')}
      onSubmit={submit}
      footer={<Button variant="primary" type="submit" busy={busy}>{t('setup.submit')}</Button>}
    >
      <p className="muted small" style={{ marginTop: 0 }}>{t('setup.intro')}</p>
      <Field label={t('setup.token')} htmlFor="setup-token" help={t('setup.tokenHelp')} error={val.error('setupToken')}>
        <input id="setup-token" className="input mono" value={form.setupToken} onChange={set('setupToken')} {...val.bind('setupToken')} autoFocus autoComplete="off" />
      </Field>
      <Field label={t('auth.username')} htmlFor="setup-user" error={val.error('username')}>
        <input id="setup-user" className="input" value={form.username} onChange={set('username')} {...val.bind('username', 'live')} autoComplete="username" />
      </Field>
      <Field label={t('auth.password')} htmlFor="setup-pass" help={<PasswordHelp value={form.password} />} error={val.error('password')}>
        <input id="setup-pass" type="password" className="input" value={form.password} onChange={set('password')} {...val.bind('password', 'live')} autoComplete="new-password" />
      </Field>
      <Field label={t('auth.confirmPassword')} htmlFor="setup-pass2" error={confirmError}>
        <input id="setup-pass2" type="password" className="input" value={form.confirm} onChange={set('confirm')} {...val.bind('confirm')} aria-invalid={confirmError ? true : undefined} autoComplete="new-password" />
      </Field>
      {needsPassphrase && (
        <>
          <div className="callout" style={{ margin: '12px 0' }}>{t('setup.passphraseWarning')}</div>
          <Field label={t('setup.passphrase')} htmlFor="setup-pp" help={<PasswordHelp value={form.passphrase} rule={t('setup.passphraseHelp')} />} error={val.error('passphrase')}>
            <input id="setup-pp" type="password" className="input" value={form.passphrase} onChange={set('passphrase')} {...val.bind('passphrase', 'live')} autoComplete="off" />
          </Field>
          <Field label={t('setup.passphraseConfirm')} htmlFor="setup-pp2" error={ppConfirmError}>
            <input id="setup-pp2" type="password" className="input" value={form.passphraseConfirm} onChange={set('passphraseConfirm')} {...val.bind('passphraseConfirm')} aria-invalid={ppConfirmError ? true : undefined} autoComplete="off" />
          </Field>
        </>
      )}
      {status?.unsealMode === 'file' && <div className="callout info" style={{ marginTop: 12 }}>{t('setup.fileModeNote')}</div>}
      {error && <div className="callout bad" style={{ marginTop: 12 }}>{error}</div>}
    </AuthCard>
  );
}

export function UnsealPage() {
  const { t } = useI18n();
  const { refreshStatus, setSession } = useApp();
  const [passphrase, setPassphrase] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const val = useValidation({ passphrase: rules.required(passphrase) });
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (!val.validate()) return;
    setBusy(true);
    setError(null);
    try {
      await api.post('/unseal', { passphrase });
      const s = await refreshStatus();
      if (!s.needsSetup) setSession(await api.get<Session>('/auth/session').catch(() => null));
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  };
  return (
    <AuthCard kicker={t('vault.sealed')} title={t('unseal.title')} onSubmit={submit} footer={<Button variant="primary" type="submit" busy={busy}>{t('unseal.submit')}</Button>}>
      <p className="muted small" style={{ marginTop: 0 }}>{t('unseal.intro')}</p>
      <Field label={t('setup.passphrase')} htmlFor="unseal-pp" error={val.error('passphrase')}>
        <input id="unseal-pp" type="password" className="input" value={passphrase} onChange={(e) => setPassphrase(e.target.value)} {...val.bind('passphrase')} autoFocus autoComplete="off" />
      </Field>
      {error && <div className="callout bad" style={{ marginTop: 12 }}>{error}</div>}
    </AuthCard>
  );
}

export function LoginPage() {
  const { t } = useI18n();
  const { setSession } = useApp();
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [totp, setTotp] = useState('');
  const [mfa, setMfa] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const val = useValidation({
    username: mfa ? null : rules.required(username),
    password: mfa ? null : rules.required(password),
    totp: mfa ? rules.totp(totp) : null,
  });
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (!val.validate()) return;
    setBusy(true);
    setError(null);
    try {
      const res = await api.post<Session | { mfaRequired: true }>('/auth/login', { username, password, totp: mfa ? totp : undefined });
      if ('mfaRequired' in res) setMfa(true);
      else setSession(res);
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  };
  return (
    <AuthCard kicker="Keynest" title={t('auth.signIn')} onSubmit={submit} footer={<Button variant="primary" type="submit" busy={busy}>{mfa ? t('auth.verify') : t('auth.signIn')}</Button>}>
      {!mfa ? (
        <>
          <Field label={t('auth.username')} htmlFor="login-user" error={val.error('username')}>
            <input id="login-user" className="input" value={username} onChange={(e) => setUsername(e.target.value)} {...val.bind('username')} autoFocus autoComplete="username" />
          </Field>
          <Field label={t('auth.password')} htmlFor="login-pass" error={val.error('password')}>
            <input id="login-pass" type="password" className="input" value={password} onChange={(e) => setPassword(e.target.value)} {...val.bind('password')} autoComplete="current-password" />
          </Field>
        </>
      ) : (
        <Field label={t('auth.totpCode')} htmlFor="login-totp" help={t('auth.totpHelp')} error={val.error('totp')}>
          <input id="login-totp" className="input mono" inputMode="numeric" maxLength={6} value={totp} onChange={(e) => setTotp(e.target.value.replace(/\D/g, ''))} {...val.bind('totp')} autoFocus autoComplete="one-time-code" />
        </Field>
      )}
      {error && <div className="callout bad" style={{ marginTop: 12 }}>{error}</div>}
    </AuthCard>
  );
}
