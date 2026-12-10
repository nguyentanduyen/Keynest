import { createContext, useCallback, useContext, useEffect, useMemo, useState, type ReactNode } from 'react';
import { en, type MessageKey } from './locales/en';
import { vi } from './locales/vi';

/**
 * Localisation. To add a language: create `locales/<code>.ts` exporting a
 * `Record<MessageKey, string>` (TypeScript then lists every missing key) and register it below.
 *
 * Messages support `{name}` placeholders and a simple plural form "one|other"
 * chosen by the `n` variable.
 */
export const LOCALES = {
  en: { label: 'English', messages: en, intl: 'en-US' },
  vi: { label: 'Tiếng Việt', messages: vi, intl: 'vi-VN' },
} as const satisfies Record<string, { label: string; messages: Record<MessageKey, string>; intl: string }>;

export type Locale = keyof typeof LOCALES;
const KEY = 'keynest.locale';

function initialLocale(): Locale {
  const stored = localStorage.getItem(KEY);
  if (stored && stored in LOCALES) return stored as Locale;
  const browser = navigator.language.slice(0, 2);
  return browser in LOCALES ? (browser as Locale) : 'en';
}

type Vars = Record<string, string | number>;

interface I18n {
  locale: Locale;
  setLocale: (locale: Locale) => void;
  t: (key: MessageKey, vars?: Vars) => string;
  fmt: {
    number: (n: number) => string;
    compact: (n: number) => string;
    dateTime: (ts: number) => string;
    date: (ts: number | string) => string;
    time: (ts: number) => string;
    relative: (ts: number | null | undefined) => string;
  };
}

const Ctx = createContext<I18n | null>(null);

export function I18nProvider({ children }: { children: ReactNode }) {
  const [locale, setLocaleState] = useState<Locale>(initialLocale);

  useEffect(() => {
    document.documentElement.lang = locale;
    localStorage.setItem(KEY, locale);
  }, [locale]);

  const t = useCallback(
    (key: MessageKey, vars?: Vars) => {
      let message: string = LOCALES[locale].messages[key] ?? en[key] ?? key;
      if (message.includes('|') && vars && typeof vars.n === 'number') {
        const [one, other] = message.split('|') as [string, string];
        message = vars.n === 1 ? one : other;
      }
      return vars ? message.replace(/\{(\w+)\}/g, (_, name: string) => String(vars[name] ?? `{${name}}`)) : message;
    },
    [locale],
  );

  const fmt = useMemo(() => {
    const intl = LOCALES[locale].intl;
    const num = new Intl.NumberFormat(intl);
    const compact = new Intl.NumberFormat(intl, { notation: 'compact', maximumFractionDigits: 1 });
    const dt = new Intl.DateTimeFormat(intl, { dateStyle: 'medium', timeStyle: 'short' });
    const d = new Intl.DateTimeFormat(intl, { day: 'numeric', month: 'short' });
    const tm = new Intl.DateTimeFormat(intl, { hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false });
    const rel = new Intl.RelativeTimeFormat(intl, { numeric: 'auto' });
    return {
      number: (n: number) => num.format(n),
      compact: (n: number) => (n < 10_000 ? num.format(n) : compact.format(n)),
      dateTime: (ts: number) => dt.format(ts),
      date: (ts: number | string) => d.format(typeof ts === 'string' ? new Date(`${ts}T00:00:00Z`) : ts),
      time: (ts: number) => tm.format(ts),
      relative: (ts: number | null | undefined) => {
        if (!ts) return '—';
        const diff = (ts - Date.now()) / 1000;
        const abs = Math.abs(diff);
        if (abs < 45) return rel.format(Math.round(diff), 'second');
        if (abs < 2700) return rel.format(Math.round(diff / 60), 'minute');
        if (abs < 64800) return rel.format(Math.round(diff / 3600), 'hour');
        if (abs < 86400 * 26) return rel.format(Math.round(diff / 86400), 'day');
        if (abs < 86400 * 320) return rel.format(Math.round(diff / (86400 * 30)), 'month');
        return rel.format(Math.round(diff / (86400 * 365)), 'year');
      },
    };
  }, [locale]);

  const value = useMemo<I18n>(() => ({ locale, setLocale: setLocaleState, t, fmt }), [locale, t, fmt]);
  return <Ctx.Provider value={value}>{children}</Ctx.Provider>;
}

export function useI18n(): I18n {
  const ctx = useContext(Ctx);
  if (!ctx) throw new Error('useI18n must be used inside I18nProvider');
  return ctx;
}

export type { MessageKey };
