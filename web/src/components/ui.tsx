import clsx from 'clsx';
import { Check, Copy, Search as SearchIcon, X } from 'lucide-react';
import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useId,
  useRef,
  useState,
  type ButtonHTMLAttributes,
  type ReactNode,
} from 'react';
import { useI18n } from '../i18n';

// ---------------------------------------------------------------- buttons

type BtnVariant = 'primary' | 'secondary' | 'ghost' | 'danger' | 'danger-solid';
export function Button({
  variant = 'secondary',
  icon,
  busy,
  className,
  children,
  ...rest
}: ButtonHTMLAttributes<HTMLButtonElement> & { variant?: BtnVariant; icon?: ReactNode; busy?: boolean }) {
  return (
    <button
      type="button"
      className={clsx(
        'btn',
        variant === 'primary' && 'primary',
        variant === 'ghost' && 'ghost',
        variant === 'danger' && 'danger',
        variant === 'danger-solid' && 'danger solid',
        !children && 'icon',
        className,
      )}
      {...rest}
      disabled={busy || rest.disabled}
    >
      {busy ? <span className="spinner" aria-hidden /> : icon}
      {children}
    </button>
  );
}

export function CopyButton({ value, label }: { value: string; label?: string }) {
  const { t } = useI18n();
  const [done, setDone] = useState(false);
  return (
    <Button
      variant={label ? 'secondary' : 'ghost'}
      className="copy"
      aria-label={t('common.copy')}
      title={t('common.copy')}
      icon={done ? <Check /> : <Copy />}
      onClick={() => {
        void navigator.clipboard.writeText(value).then(() => {
          setDone(true);
          setTimeout(() => setDone(false), 1500);
        });
      }}
    >
      {label}
    </Button>
  );
}

export function CodeBlock({ value }: { value: string }) {
  return (
    <div className="code">
      {value}
      <CopyButton value={value} />
    </div>
  );
}

// ---------------------------------------------------------------- inputs

export function SearchInput({ value, onChange, placeholder }: { value: string; onChange: (v: string) => void; placeholder: string }) {
  const ref = useRef<HTMLInputElement>(null);
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      const el = document.activeElement as HTMLElement | null;
      if (e.key === '/' && !(el && ['INPUT', 'TEXTAREA', 'SELECT'].includes(el.tagName))) {
        e.preventDefault();
        ref.current?.focus();
      }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, []);
  return (
    <div className="search" style={{ width: 300 }}>
      <SearchIcon aria-hidden />
      <input ref={ref} className="input" value={value} placeholder={placeholder} onChange={(e) => onChange(e.target.value)} aria-label={placeholder} />
      <kbd>/</kbd>
    </div>
  );
}

export function Segmented<T extends string>({ options, value, onChange, label }: { options: Array<{ value: T; label: string; color?: string }>; value: T; onChange: (v: T) => void; label: string }) {
  return (
    <div className="segmented" role="group" aria-label={label}>
      {options.map((o) => (
        <button key={o.value} type="button" aria-pressed={o.value === value} onClick={() => onChange(o.value)}>
          {o.color && <span className="pip" style={{ background: o.color }} aria-hidden />}
          {o.label}
        </button>
      ))}
    </div>
  );
}

/** Label-left form row (dialog layout from the design reference). */
export function Field({ label, help, error, children, htmlFor }: { label: ReactNode; help?: ReactNode; error?: string; children: ReactNode; htmlFor?: string }) {
  return (
    <div className="field">
      {htmlFor ? <label htmlFor={htmlFor}>{label}</label> : <div className="label">{label}</div>}
      <div>
        {children}
        {error ? <div className="error">{error}</div> : help ? <div className="help">{help}</div> : null}
      </div>
    </div>
  );
}

// ---------------------------------------------------------------- state

export type StateKind = 'ok' | 'on' | 'warn' | 'bad' | 'off' | 'hollow';
/** A colored pip that always comes with a word (never color alone). */
export function State({ kind, children }: { kind: StateKind; children: ReactNode }) {
  return <span className={`state ${kind}`}>{children}</span>;
}

export function Spinner() {
  return <span className="spinner" role="status" aria-label="Loading" />;
}

export function Empty({ title, text, action }: { title: string; text?: string; action?: ReactNode }) {
  return (
    <div className="empty">
      <h3>{title}</h3>
      {text && <p>{text}</p>}
      {action}
    </div>
  );
}

// ---------------------------------------------------------------- dialog

export function Dialog({
  kicker,
  title,
  children,
  footer,
  onClose,
  size,
}: {
  kicker?: string;
  title: string;
  children: ReactNode;
  footer?: ReactNode;
  onClose: () => void;
  size?: 'wide' | 'narrow';
}) {
  const { t } = useI18n();
  const titleId = useId();
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => e.key === 'Escape' && onClose();
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [onClose]);
  return (
    <div className="overlay" onMouseDown={(e) => e.target === e.currentTarget && onClose()}>
      <div className={clsx('dialog', size)} role="dialog" aria-modal="true" aria-labelledby={titleId}>
        <div className="dialog-head">
          <div className="grow">
            {kicker && <div className="caps">{kicker}</div>}
            <h2 id={titleId}>{title}</h2>
          </div>
          <Button variant="ghost" icon={<X />} aria-label={t('common.close')} onClick={onClose} />
        </div>
        <div className="dialog-body">{children}</div>
        {footer && <div className="dialog-foot">{footer}</div>}
      </div>
    </div>
  );
}

/** Confirmation for destructive actions; optionally requires typing a word. */
export function ConfirmDialog({
  title,
  message,
  confirmLabel,
  requireText,
  variant = 'danger',
  onConfirm,
  onClose,
}: {
  title: string;
  message: ReactNode;
  confirmLabel: string;
  requireText?: string;
  /** `primary` for confirmations that are not destructive. */
  variant?: 'danger' | 'primary';
  onConfirm: () => Promise<void>;
  onClose: () => void;
}) {
  const { t } = useI18n();
  const [typed, setTyped] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  return (
    <Dialog
      kicker={t('common.confirm')}
      title={title}
      size="narrow"
      onClose={onClose}
      footer={
        <>
          <Button onClick={onClose}>{t('common.cancel')}</Button>
          <Button
            variant={variant === 'primary' ? 'primary' : 'danger-solid'}
            busy={busy}
            disabled={requireText !== undefined && typed !== requireText}
            onClick={async () => {
              setBusy(true);
              setError(null);
              try {
                await onConfirm();
                onClose();
              } catch (err) {
                setError(err instanceof Error ? err.message : String(err));
                setBusy(false);
              }
            }}
          >
            {confirmLabel}
          </Button>
        </>
      }
    >
      <div>{message}</div>
      {requireText !== undefined && (
        <div style={{ marginTop: 12 }}>
          <div className="small muted" style={{ marginBottom: 4 }}>{t('common.typeToConfirm', { text: requireText })}</div>
          <input className="input mono" value={typed} onChange={(e) => setTyped(e.target.value)} autoFocus />
        </div>
      )}
      {error && <div className="callout bad" style={{ marginTop: 12 }}>{error}</div>}
    </Dialog>
  );
}

// ---------------------------------------------------------------- inspector

export function Inspector({ icon, title, tag, onClose, children }: { icon: ReactNode; title: string; tag?: ReactNode; onClose: () => void; children: ReactNode }) {
  const { t } = useI18n();
  return (
    <aside className="inspector" aria-label={title}>
      <div className="insp-head">
        {icon}
        <div className="grow">
          <div className="insp-title">{title}</div>
          {tag && <div className="small muted">{tag}</div>}
        </div>
        <Button variant="ghost" icon={<X />} aria-label={t('common.close')} onClick={onClose} />
      </div>
      {children}
    </aside>
  );
}

export function Section({ title, children, aside }: { title?: string; children: ReactNode; aside?: ReactNode }) {
  return (
    <section className="insp-section">
      {title && (
        <div className="row" style={{ marginBottom: 8 }}>
          <span className="caps">{title}</span>
          {aside && <span style={{ marginLeft: 'auto' }}>{aside}</span>}
        </div>
      )}
      {children}
    </section>
  );
}

export function Facts({ items }: { items: Array<[ReactNode, ReactNode]> }) {
  return (
    <dl className="facts">
      {items.map(([k, v], i) => (
        <div key={i} style={{ display: 'contents' }}>
          <dt>{k}</dt>
          <dd>{v}</dd>
        </div>
      ))}
    </dl>
  );
}

// ---------------------------------------------------------------- toasts

interface Toast {
  id: number;
  kind: 'ok' | 'bad' | 'info';
  text: string;
}
const ToastCtx = createContext<(kind: Toast['kind'], text: string) => void>(() => undefined);

export function ToastProvider({ children }: { children: ReactNode }) {
  const [toasts, setToasts] = useState<Toast[]>([]);
  const push = useCallback((kind: Toast['kind'], text: string) => {
    const id = Date.now() + Math.random();
    setToasts((list) => [...list.slice(-3), { id, kind, text }]);
    setTimeout(() => setToasts((list) => list.filter((x) => x.id !== id)), kind === 'bad' ? 7000 : 3500);
  }, []);
  return (
    <ToastCtx.Provider value={push}>
      {children}
      <div className="toasts" role="status" aria-live="polite">
        {toasts.map((toast) => (
          <div key={toast.id} className={clsx('toast', toast.kind)}>{toast.text}</div>
        ))}
      </div>
    </ToastCtx.Provider>
  );
}

export function useToast() {
  return useContext(ToastCtx);
}

/** Help line under a password field: the rule, or a confirmation once long enough. */
export function PasswordHelp({ value, rule }: { value: string; rule?: string }) {
  const { t } = useI18n();
  if (value.length >= 12) {
    return (
      <span className="pw-ok">
        <Check aria-hidden /> {t('v.passwordOk')} · {value.length}
      </span>
    );
  }
  return <>{rule ?? t('auth.passwordRule')}</>;
}

/** Shown in place of primary actions for read-only roles. */
export function ReadOnlyTag() {
  const { t } = useI18n();
  return <State kind="hollow">{t('role.readOnly')}</State>;
}
