import { useCallback, useState } from 'react';
import { useI18n, type MessageKey } from '../i18n';

/**
 * Client-side validation. Rules mirror the server (services/vault.ts, users.ts,
 * connections.ts, crypto/password.ts) so users see problems while typing; the
 * server still validates everything.
 */

export interface Problem {
  key: MessageKey;
  vars?: Record<string, string | number>;
}
export type Check = Problem | null;

export const PASSWORD_MIN = 12;
const PASSWORD_MAX = 256;
const SLUG_RE = /^[a-z0-9](?:[a-z0-9-]{0,30}[a-z0-9])?$/;
const SECRET_NAME_RE = /^[A-Za-z][A-Za-z0-9_.-]{0,63}$/;
const USERNAME_RE = /^[A-Za-z0-9][A-Za-z0-9_.@-]{2,63}$/;
const HEADER_RE = /^[!#$%&'*+.^_`|~0-9A-Za-z-]{1,100}$/;
const RESERVED_HEADERS = new Set(['host', 'content-length', 'transfer-encoding', 'connection', 'keep-alive', 'upgrade', 'te', 'trailer', 'proxy-connection', 'accept-encoding']);
const IPV4 = /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/;

export const rules = {
  required(value: string): Check {
    return value.trim() ? null : { key: 'v.required' };
  },
  maxLength(value: string, max: number): Check {
    return value.length > max ? { key: 'v.tooLong', vars: { max } } : null;
  },
  /** Password or passphrase: at least 12 characters (server: validatePasswordStrength). */
  password(value: string): Check {
    if (!value) return { key: 'v.required' };
    if (value.length < PASSWORD_MIN) return { key: 'v.passwordShort', vars: { n: PASSWORD_MIN - value.length, min: PASSWORD_MIN } };
    if (value.length > PASSWORD_MAX) return { key: 'v.tooLong', vars: { max: PASSWORD_MAX } };
    return null;
  },
  /** Strict equality, used on submit and once the user leaves the field. */
  same(value: string, other: string, key: MessageKey): Check {
    if (!value) return { key: 'v.required' };
    return value === other ? null : { key };
  },
  username(value: string): Check {
    if (!value.trim()) return { key: 'v.required' };
    return USERNAME_RE.test(value) ? null : { key: 'v.username' };
  },
  slug(value: string): Check {
    if (!value) return { key: 'v.required' };
    return SLUG_RE.test(value) ? null : { key: 'v.slug' };
  },
  connectionSlug(value: string): Check {
    return rules.slug(value) ?? (value === 'keynest' ? { key: 'v.slugReserved' } : null);
  },
  secretName(value: string): Check {
    if (!value) return { key: 'v.required' };
    return SECRET_NAME_RE.test(value) ? null : { key: 'v.secretName' };
  },
  httpUrl(value: string): Check {
    if (!value.trim()) return { key: 'v.required' };
    let url: URL;
    try {
      url = new URL(value);
    } catch {
      return { key: 'v.url' };
    }
    if (url.protocol !== 'https:' && url.protocol !== 'http:') return { key: 'v.url' };
    if (url.username || url.password) return { key: 'v.urlCredentials' };
    if (url.hash) return { key: 'v.urlFragment' };
    return null;
  },
  headerName(value: string): Check {
    if (!value) return { key: 'v.required' };
    if (!HEADER_RE.test(value)) return { key: 'v.headerName' };
    return RESERVED_HEADERS.has(value.toLowerCase()) ? { key: 'v.headerReserved', vars: { name: value } } : null;
  },
  /** Header/query value template: only {{secret.NAME}} placeholders, single line. */
  template(value: string): Check {
    const rest = value.replace(/\{\{\s*secret\.[A-Za-z][A-Za-z0-9_.-]{0,63}\s*\}\}/g, '');
    if (rest.includes('{{') || rest.includes('}}')) return { key: 'v.template' };
    return /[\r\n\0]/.test(rest) ? { key: 'v.template' } : null;
  },
  totp(value: string): Check {
    return /^\d{6}$/.test(value) ? null : { key: 'v.totp' };
  },
  intRange(value: number, min: number, max: number): Check {
    return Number.isInteger(value) && value >= min && value <= max ? null : { key: 'v.range', vars: { min, max } };
  },
  /** IPs or CIDR ranges separated by commas / whitespace (empty = allowed). */
  ipList(value: string): Check {
    for (const item of value.split(/[\s,]+/).filter(Boolean)) {
      const [addr, bits, extra] = item.split('/');
      const v4 = IPV4.test(addr ?? '');
      const v6 = !v4 && /^[0-9a-fA-F:.]+$/.test(addr ?? '') && (addr ?? '').includes(':');
      const maxBits = v4 ? 32 : 128;
      const bitsOk = bits === undefined || (/^\d{1,3}$/.test(bits) && Number(bits) <= maxBits);
      if ((!v4 && !v6) || !bitsOk || extra !== undefined) return { key: 'v.ip', vars: { value: item } };
    }
    return null;
  },
};

/** First problem of several checks. */
export function first(...checks: Check[]): Check {
  return checks.find(Boolean) ?? null;
}

/**
 * True while the confirmation is still a prefix of the original, so a
 * mismatch is reported the moment the two diverge (not after every keystroke).
 */
export function diverged(original: string, confirm: string): boolean {
  return confirm.length > 0 && (!original.startsWith(confirm) || confirm.length > original.length);
}

/**
 * Tracks which fields to show errors for: "live" fields from the first keystroke,
 * the rest after blur, and every field after a submit attempt.
 */
export function useValidation<K extends string>(checks: Record<K, Check>) {
  const { t } = useI18n();
  const [touched, setTouched] = useState<ReadonlySet<string>>(new Set());
  const [submitted, setSubmitted] = useState(false);

  const touch = useCallback((key: K) => setTouched((prev) => (prev.has(key) ? prev : new Set(prev).add(key))), []);
  const visible = (key: K) => submitted || touched.has(key);
  const problem = (key: K) => (visible(key) ? checks[key] : null);

  return {
    /** Localised error for a field, or undefined when hidden / valid. */
    error(key: K): string | undefined {
      const p = problem(key);
      return p ? t(p.key, p.vars) : undefined;
    },
    invalid: (key: K) => Boolean(problem(key)),
    touch,
    /** Props for an input: marks it touched (live = while typing) and sets aria-invalid. */
    bind(key: K, mode: 'live' | 'blur' = 'blur') {
      return {
        onBlur: () => touch(key),
        ...(mode === 'live' ? { onInput: () => touch(key) } : {}),
        'aria-invalid': problem(key) ? true : undefined,
      };
    },
    /** Call on submit: reveals every error, focuses the first invalid field, returns validity. */
    validate(): boolean {
      setSubmitted(true);
      const ok = (Object.values(checks) as Check[]).every((c) => !c);
      if (!ok) requestAnimationFrame(() => document.querySelector<HTMLElement>('[aria-invalid="true"]')?.focus());
      return ok;
    },
    reset() {
      setSubmitted(false);
      setTouched(new Set());
    },
    get valid() {
      return (Object.values(checks) as Check[]).every((c) => !c);
    },
  };
}
