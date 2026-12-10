import { CloudDownload, Plus, ScanSearch, Trash2 } from 'lucide-react';
import { useEffect, useMemo, useState } from 'react';
import { Button, Dialog, Field, Segmented } from '../../components/ui';
import { useI18n, type MessageKey } from '../../i18n';
import { api, errorMessage } from '../../lib/api';
import { first, rules, useValidation, type Check } from '../../lib/validate';
import { HTTP_METHODS, SECRET_TYPES, type AuthConfig, type Connection, type DetectResult, type HttpMethod, type HttpRule, type Project, type Secret, type SecretType, type Template } from '../../lib/types';

// ------------------------------------------------------------------ model

/** A credential slot: an existing secret, a new one created on save, or literal text (non-secret). */
interface SecretRef {
  mode: 'existing' | 'new' | 'literal';
  name: string;
  value: string;
  type: SecretType;
}
type AuthType = AuthConfig['type'];

interface Form {
  kind: 'http' | 'mcp';
  name: string;
  slug: string;
  slugTouched: boolean;
  url: string;
  description: string;
  enabled: boolean;
  authType: AuthType;
  bearer: SecretRef;
  basicUser: SecretRef;
  basicPass: SecretRef;
  headers: Array<{ name: string; value: string }>;
  query: Array<{ name: string; value: string }>;
  oauthTokenUrl: string;
  oauthClientId: SecretRef;
  oauthClientSecret: SecretRef;
  oauthScope: string;
  oauthAudience: string;
  oauthClientAuth: 'basic' | 'body';
  /** Authorization-code sign-in: endpoints entered by hand instead of discovered. */
  oauthManual: boolean;
  oauthAuthUrl: string;
  /** Use the admin's own OAuth app instead of automatic client registration. */
  oauthOwnClient: boolean;
  oauthPublicClient: boolean;
  oauthResource: string;
  rulesText: string;
  transport: 'streamable-http' | 'sse';
  allowAllTools: boolean;
  tools: string[];
  allowPrivateNetwork: boolean;
  timeoutSec: number;
  maxResponseMb: number;
  testPath: string;
  forwardHeadersText: string;
  gitEnabled: boolean;
  gitPush: boolean;
  gitReposText: string;
  gitUrl: string;
  gitUsername: string;
}

const GIT_REPO_RE = /^(?:\*\*|\*|[A-Za-z0-9_][A-Za-z0-9_.+-]*)(?:\/(?:\*\*|\*|[A-Za-z0-9_][A-Za-z0-9_.+-]*))*$/;

/** Repository patterns, one per line or separated by commas. */
export function parseRepoPatterns(text: string): { repos: string[]; invalid: boolean } {
  const repos = text.split(/[\s,]+/).map((s) => s.trim()).filter(Boolean);
  return { repos, invalid: repos.some((r) => !GIT_REPO_RE.test(r)) };
}

/**
 * The git part of an HTTP connection. Fields are only validated while git is on, so when it is
 * off whatever would not pass the server's checks is dropped instead of blocking the save.
 */
function buildGit(form: Form) {
  const repos = parseRepoPatterns(form.gitReposText).repos;
  const url = form.gitUrl.trim();
  const keep = form.gitEnabled;
  return {
    enabled: form.gitEnabled,
    push: form.gitPush,
    repos: keep ? repos : repos.filter((r) => GIT_REPO_RE.test(r)),
    username: keep || /^[^:\s]{1,100}$/.test(form.gitUsername) ? form.gitUsername : 'oauth2',
    ...(url && (keep || /^https?:\/\/[^\s#]+$/i.test(url)) ? { url } : {}),
  };
}

/** Where git requests go when no git URL is set (mirrors gitBaseUrl in server/src/proxy/git.ts). */
export function derivedGitUrl(apiUrl: string): string {
  try {
    const url = new URL(apiUrl);
    if (url.hostname === 'api.github.com') url.hostname = 'github.com';
    else if (/^api\.[^.]+\.ghe\.com$/i.test(url.hostname)) url.hostname = url.hostname.slice(4);
    url.pathname = url.pathname.replace(/\/+$/, '').replace(/\/api\/v[34]$/i, '');
    url.search = '';
    url.hash = '';
    return url.toString().replace(/\/+$/, '');
  } catch {
    return '';
  }
}

const TEMPLATE_RE = /^\{\{\s*secret\.([A-Za-z][A-Za-z0-9_.-]{0,63})\s*\}\}$/;
const ANY_TEMPLATE_RE = /\{\{\s*secret\.([A-Za-z][A-Za-z0-9_.-]{0,63})\s*\}\}/g;

const emptyRef = (type: SecretType = 'token'): SecretRef => ({ mode: 'new', name: '', value: '', type });

function refFromSecretName(name: string, existing: Set<string>, type: SecretType = 'token'): SecretRef {
  return existing.has(name) ? { mode: 'existing', name, value: '', type } : { mode: 'new', name, value: '', type };
}

function refFromTemplate(tpl: string | undefined, existing: Set<string>, type: SecretType, allowLiteral: boolean): SecretRef {
  const m = tpl ? TEMPLATE_RE.exec(tpl.trim()) : null;
  if (m) return refFromSecretName(m[1]!, existing, type);
  if (allowLiteral && tpl) return { mode: 'literal', name: '', value: tpl, type };
  return emptyRef(type);
}

const refToTemplate = (ref: SecretRef) => (ref.mode === 'literal' ? ref.value : `{{secret.${ref.name}}}`);

export function slugify(text: string): string {
  return text
    .normalize('NFKD')
    .replace(/[̀-ͯ]/g, '')
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 32)
    .replace(/-+$/, '');
}

/** Every method on every path. Shown for a new connection; deny rules ("!…") narrow it. */
export const FULL_ACCESS_TEXT = '* /**';

function methodsToText(methods: HttpMethod[]): string {
  return HTTP_METHODS.every((m) => methods.includes(m)) ? '*' : methods.join(',');
}

/** One rule per line: "METHODS /path"; a leading "!" marks a deny rule; "*" means every method. */
export function rulesToText(rules: HttpRule[]): string {
  return rules.map((r) => `${r.deny ? '!' : ''}${methodsToText(r.methods)} ${r.path}`).join('\n');
}

export function parseRules(text: string): { rules: HttpRule[]; errors: number[] } {
  const rules: HttpRule[] = [];
  const errors: number[] = [];
  text.split('\n').forEach((raw, i) => {
    const line = raw.trim();
    if (!line || line.startsWith('#')) return;
    const m = /^(!)?\s*([A-Za-z,|*]+)\s+(\/\S*)$/.exec(line);
    const words = m ? m[2]!.toUpperCase().split(/[,|]/).filter(Boolean) : [];
    const methods = words.includes('*') ? [...HTTP_METHODS] : words;
    if (!m || !methods.length || !methods.every((x) => (HTTP_METHODS as readonly string[]).includes(x))) {
      errors.push(i + 1);
      return;
    }
    rules.push({ methods: [...new Set(methods)] as HttpMethod[], path: m[3]!, ...(m[1] ? { deny: true } : {}) });
  });
  return { rules, errors };
}

/**
 * Adds a template's rules to the ones already there (nothing is removed).
 * Allow rules: a known path gains the missing methods, a new path is appended. A rule on
 * "/**" matches every path, so the narrower allow rules it fully covers are dropped as
 * redundant. Deny rules are kept apart and never dropped: they are what keeps a broad
 * allow safe. `added` counts the method + path pairs that changed.
 */
export function mergeRules(current: HttpRule[], extra: HttpRule[]): { rules: HttpRule[]; added: number } {
  const allows = current.filter((r) => !r.deny).map((r) => ({ methods: [...r.methods], path: r.path }));
  const denies = current.filter((r) => r.deny).map((r) => ({ methods: [...r.methods], path: r.path, deny: true as const }));
  const covered = (list: HttpRule[], method: HttpMethod, path: string, catchAll: boolean) =>
    list.some((r) => r.methods.includes(method) && (r.path === path || (catchAll && r.path === '/**')));
  let added = 0;
  for (const rule of extra) {
    const list: HttpRule[] = rule.deny ? denies : allows;
    const missing = rule.methods.filter((m) => !covered(list, m, rule.path, !rule.deny));
    if (!missing.length) continue;
    added += missing.length;
    const same = list.find((r) => r.path === rule.path);
    if (same) same.methods = HTTP_METHODS.filter((m) => same.methods.includes(m) || missing.includes(m));
    else list.push({ methods: [...missing], path: rule.path, ...(rule.deny ? { deny: true } : {}) });
  }
  const catchAll = allows.find((r) => r.path === '/**');
  const kept = catchAll ? allows.filter((r) => r === catchAll || !r.methods.every((m) => catchAll.methods.includes(m))) : allows;
  return { rules: [...kept, ...denies], added };
}

/** Header names separated by commas or whitespace. */
export function parseHeaderNames(text: string): { names: string[]; invalid: boolean } {
  const names = text.split(/[\s,]+/).filter(Boolean);
  return { names: [...new Set(names.map((n) => n.toLowerCase()))], invalid: names.some((n) => !/^[!#$%&'*+.^_`|~0-9A-Za-z-]{1,100}$/.test(n)) };
}

function blankForm(kind: 'http' | 'mcp'): Form {
  return {
    kind,
    name: '',
    slug: '',
    slugTouched: false,
    url: '',
    description: '',
    enabled: true,
    authType: 'bearer',
    bearer: emptyRef(),
    basicUser: { mode: 'literal', name: '', value: '', type: 'other' },
    basicPass: emptyRef('password'),
    headers: [{ name: 'X-API-Key', value: '' }],
    query: [],
    oauthTokenUrl: '',
    oauthClientId: emptyRef('client_id'),
    oauthClientSecret: emptyRef('client_secret'),
    oauthScope: '',
    oauthAudience: '',
    oauthClientAuth: 'basic',
    oauthManual: false,
    oauthAuthUrl: '',
    oauthOwnClient: false,
    oauthPublicClient: false,
    oauthResource: '',
    rulesText: kind === 'http' ? FULL_ACCESS_TEXT : '',
    transport: 'streamable-http',
    allowAllTools: false,
    tools: [],
    allowPrivateNetwork: false,
    timeoutSec: 30,
    maxResponseMb: 20,
    testPath: '',
    forwardHeadersText: '',
    gitEnabled: false,
    gitPush: false,
    gitReposText: '**',
    gitUrl: '',
    gitUsername: 'oauth2',
  };
}

function applyAuth(form: Form, auth: AuthConfig, existing: Set<string>, secretTypes: Map<string, SecretType>): Form {
  const typeOf = (tpl: string | undefined, fallback: SecretType) => {
    const m = tpl ? TEMPLATE_RE.exec(tpl.trim()) : null;
    return (m && secretTypes.get(m[1]!)) || fallback;
  };
  const next = { ...form, authType: auth.type };
  switch (auth.type) {
    case 'bearer':
      next.bearer = refFromSecretName(auth.secret, existing, secretTypes.get(auth.secret) ?? 'token');
      break;
    case 'basic':
      next.basicUser = refFromTemplate(auth.username, existing, typeOf(auth.username, 'other'), true);
      next.basicPass = refFromTemplate(auth.password, existing, typeOf(auth.password, 'password'), false);
      break;
    case 'custom':
      next.headers = auth.headers.length ? auth.headers : [];
      next.query = auth.query;
      break;
    case 'oauth2_client_credentials':
      next.oauthTokenUrl = auth.tokenUrl;
      next.oauthClientId = refFromTemplate(auth.clientId, existing, typeOf(auth.clientId, 'client_id'), true);
      next.oauthClientSecret = refFromTemplate(auth.clientSecret, existing, typeOf(auth.clientSecret, 'client_secret'), false);
      next.oauthScope = auth.scope ?? '';
      next.oauthAudience = auth.audience ?? '';
      next.oauthClientAuth = auth.clientAuth;
      break;
    case 'oauth2_authorization_code':
      next.oauthManual = Boolean(auth.authorizationUrl);
      next.oauthAuthUrl = auth.authorizationUrl ?? '';
      next.oauthTokenUrl = auth.tokenUrl ?? '';
      next.oauthOwnClient = Boolean(auth.clientId);
      next.oauthPublicClient = Boolean(auth.clientId) && !auth.clientSecret;
      if (auth.clientId) next.oauthClientId = refFromTemplate(auth.clientId, existing, typeOf(auth.clientId, 'client_id'), true);
      if (auth.clientSecret) next.oauthClientSecret = refFromTemplate(auth.clientSecret, existing, typeOf(auth.clientSecret, 'client_secret'), false);
      next.oauthScope = auth.scope ?? '';
      next.oauthResource = auth.resource ?? '';
      next.oauthClientAuth = auth.clientAuth;
      break;
    case 'none':
      break;
  }
  return next;
}

function formFromConnection(conn: Connection, existing: Set<string>, types: Map<string, SecretType>): Form {
  const base = blankForm(conn.kind);
  const form: Form = {
    ...base,
    name: conn.name,
    slug: conn.slug,
    slugTouched: true,
    url: conn.url,
    description: conn.description,
    enabled: conn.enabled,
    allowPrivateNetwork: conn.config.settings.allowPrivateNetwork,
    timeoutSec: Math.round(conn.config.settings.timeoutMs / 1000),
    maxResponseMb: Math.round(conn.config.settings.maxResponseBytes / 1048576),
    testPath: conn.config.settings.testPath ?? '',
    forwardHeadersText: (conn.config.settings.forwardHeaders ?? []).join(', '),
  };
  if (conn.kind === 'http') {
    form.rulesText = rulesToText(conn.config.policy.rules);
    const git = conn.config.git;
    if (git) {
      form.gitEnabled = git.enabled;
      form.gitPush = git.push;
      form.gitReposText = git.repos.join('\n');
      form.gitUrl = git.url ?? '';
      form.gitUsername = git.username;
    }
  } else {
    form.transport = conn.config.transport;
    form.allowAllTools = conn.config.policy.allowAllTools;
    form.tools = conn.config.policy.tools;
    form.rulesText = '';
  }
  return applyAuth(form, conn.config.auth, existing, types);
}

/** Refs used by the selected auth type (the ones that may need creating). */
function activeRefs(form: Form): SecretRef[] {
  switch (form.authType) {
    case 'bearer':
      return [form.bearer];
    case 'basic':
      return [form.basicUser, form.basicPass];
    case 'oauth2_client_credentials':
      return [form.oauthClientId, form.oauthClientSecret];
    case 'oauth2_authorization_code':
      if (!form.oauthOwnClient) return [];
      return form.oauthPublicClient ? [form.oauthClientId] : [form.oauthClientId, form.oauthClientSecret];
    default:
      return [];
  }
}

function buildAuth(form: Form): AuthConfig {
  switch (form.authType) {
    case 'none':
      return { type: 'none' };
    case 'bearer':
      return { type: 'bearer', secret: form.bearer.name };
    case 'basic':
      return { type: 'basic', username: refToTemplate(form.basicUser), password: refToTemplate(form.basicPass) };
    case 'custom':
      return { type: 'custom', headers: form.headers.filter((h) => h.name.trim()), query: form.query.filter((q) => q.name.trim()) };
    case 'oauth2_client_credentials':
      return {
        type: 'oauth2_client_credentials',
        tokenUrl: form.oauthTokenUrl,
        clientId: refToTemplate(form.oauthClientId),
        clientSecret: refToTemplate(form.oauthClientSecret),
        scope: form.oauthScope || undefined,
        audience: form.oauthAudience || undefined,
        clientAuth: form.oauthClientAuth,
      };
    case 'oauth2_authorization_code':
      return {
        type: 'oauth2_authorization_code',
        authorizationUrl: form.oauthManual ? form.oauthAuthUrl : undefined,
        tokenUrl: form.oauthManual ? form.oauthTokenUrl : undefined,
        clientId: form.oauthOwnClient ? refToTemplate(form.oauthClientId) : undefined,
        clientSecret: form.oauthOwnClient && !form.oauthPublicClient ? refToTemplate(form.oauthClientSecret) : undefined,
        scope: form.oauthScope.trim() || undefined,
        resource: form.oauthResource.trim() || undefined,
        clientAuth: form.oauthClientAuth,
      };
  }
}

export function toConnectionInput(conn: Connection, patch: Partial<{ enabled: boolean; tools: string[]; allowAllTools: boolean }> = {}) {
  const config =
    conn.kind === 'mcp'
      ? {
          ...conn.config,
          policy: {
            allowAllTools: patch.allowAllTools ?? conn.config.policy.allowAllTools,
            tools: patch.tools ?? conn.config.policy.tools,
          },
        }
      : conn.config;
  return { kind: conn.kind, name: conn.name, slug: conn.slug, description: conn.description, url: conn.url, enabled: patch.enabled ?? conn.enabled, config };
}

// --------------------------------------------------------------- dialog

export function ConnectionDialog({
  project,
  secrets,
  connection,
  onClose,
  onSaved,
}: {
  project: Project;
  secrets: Secret[];
  connection?: Connection;
  onClose: () => void;
  onSaved: (conn: Connection) => void;
}) {
  const { t } = useI18n();
  const existing = useMemo(() => new Set(secrets.map((s) => s.name)), [secrets]);
  const types = useMemo(() => new Map(secrets.map((s) => [s.name, s.type] as const)), [secrets]);
  const [templates, setTemplates] = useState<Template[]>([]);
  const [templateId, setTemplateId] = useState('');
  const [form, setForm] = useState<Form>(() => (connection ? formFromConnection(connection, existing, types) : blankForm('http')));
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const editing = Boolean(connection);

  useEffect(() => {
    // Also when editing: "Get rules" looks up the template of the detected service.
    void api.get<{ templates: Template[] }>('/templates').then((r) => setTemplates(r.templates));
  }, []);

  const set = <K extends keyof Form>(key: K, value: Form[K]) => setForm((f) => ({ ...f, [key]: value }));

  /**
   * Fills the form from a template. `keep` carries over what the admin already typed
   * when detection switches templates (the URL, the network opt-in, a custom name).
   */
  const applyTemplate = (id: string, keep?: Partial<Pick<Form, 'url' | 'allowPrivateNetwork' | 'name' | 'slug'>>) => {
    setTemplateId(id);
    if (!keep) setDetect(null);
    const tpl = templates.find((x) => x.id === id);
    if (!tpl) {
      setForm(blankForm(form.kind));
      return;
    }
    const tplTypes = new Map([...types, ...tpl.secrets.map((s) => [s.name, s.type] as const)]);
    const config = tpl.config as {
      auth: AuthConfig;
      policy?: { rules?: HttpRule[] };
      transport?: 'streamable-http' | 'sse';
      settings?: { testPath?: string };
    };
    let next: Form = {
      ...blankForm(tpl.kind),
      name: tpl.name,
      slug: tpl.slug,
      slugTouched: true,
      url: tpl.url,
      description: tpl.description,
      transport: config.transport ?? 'streamable-http',
      rulesText: tpl.kind === 'http' ? rulesToText(config.policy?.rules ?? []) : '',
      testPath: config.settings?.testPath ?? '',
      ...keep,
    };
    next = applyAuth(next, config.auth, existing, tplTypes);
    setForm(next);
  };

  // ------------------------------------------------------ service detection
  // New HTTP connections: probe the URL (unauthenticated, server-side, SSRF-guarded)
  // and switch to the matching template, so auth, rules and test path are right
  // without hand editing. Runs when the URL field loses focus, from the button,
  // and once more before Create if the URL changed since.
  const [detect, setDetect] = useState<{ key: string; busy: boolean; result?: DetectResult; switchedTo?: string; urlChanged?: string } | null>(null);
  const detectKey = `${form.url.trim()}|${form.allowPrivateNetwork}`;
  const currentTpl = templates.find((x) => x.id === templateId);
  const canDetect = !editing && form.kind === 'http' && !rules.httpUrl(form.url.trim()) && form.url.trim() !== currentTpl?.url;

  /** Returns true when a different template was applied (the admin should review before saving). */
  const runDetect = async (): Promise<boolean> => {
    if (!canDetect) return false;
    const key = detectKey;
    setDetect({ key, busy: true });
    let result: DetectResult;
    try {
      result = await api.post<DetectResult>(`/projects/${project.id}/connections/detect`, { url: form.url.trim(), allowPrivateNetwork: form.allowPrivateNetwork });
    } catch (err) {
      result = { ok: false, reason: 'unreachable', error: errorMessage(err) };
    }
    const target = result.ok ? templates.find((x) => x.id === result.templateId) : undefined;
    // The detector may name the base URL the template expects (e.g. GitLab's /api/v4).
    const url = result.ok && target && result.url ? result.url : form.url.trim();
    const urlChanged = url !== form.url.trim() ? url : undefined;
    const doneKey = `${url}|${form.allowPrivateNetwork}`;
    if (result.ok && target && target.id !== templateId) {
      // Keep a name/slug the admin typed; replace the ones that came from the old template.
      const customIdentity = currentTpl ? form.name !== currentTpl.name || form.slug !== currentTpl.slug : Boolean(form.name.trim());
      applyTemplate(target.id, {
        url,
        allowPrivateNetwork: form.allowPrivateNetwork,
        ...(customIdentity ? { name: form.name, slug: form.slug } : {}),
      });
      setDetect({ key: doneKey, busy: false, result, switchedTo: target.name, urlChanged });
      return true;
    }
    if (urlChanged) set('url', url);
    setDetect({ key: doneKey, busy: false, result, urlChanged });
    return Boolean(urlChanged);
  };

  // A "private network" answer is fixed by the checkbox: try again as soon as it is ticked.
  useEffect(() => {
    if (detect?.result && !detect.result.ok && detect.result.reason === 'private_network' && form.allowPrivateNetwork) void runDetect();
  }, [form.allowPrivateNetwork]);

  const detectNotice = (() => {
    if (!detect || detect.key !== detectKey) return null;
    if (detect.busy) return { tone: '', text: t('conn.detecting') };
    const r = detect.result!;
    if (r.ok) {
      const vars = { product: r.product, edition: r.edition, version: r.version ? ` ${r.version}` : '' };
      const urlNote = detect.urlChanged ? ` ${t('conn.detectedUrl', { url: detect.urlChanged })}` : '';
      return detect.switchedTo
        ? { tone: 'ok', text: `${t('conn.detected', { ...vars, template: detect.switchedTo })}${urlNote} ${t('conn.detectedCheck')}` }
        : { tone: 'ok', text: `${t('conn.detectedSame', vars)}${urlNote}` };
    }
    return failNotice(r);
  })();

  /** What a failed detection means for the admin. */
  function failNotice(r: Extract<DetectResult, { ok: false }>): { tone: string; text: string } {
    switch (r.reason) {
      case 'unrecognized':
        return { tone: '', text: t('conn.detectNone') };
      case 'private_network':
        return { tone: 'warn', text: t('conn.detectPrivate', { host: r.host }) };
      case 'blocked':
        return { tone: 'bad', text: t('conn.detectBlocked', { host: r.host }) };
      case 'redirect':
        return { tone: 'warn', text: t('conn.detectRedirect', { status: r.status, location: r.location ? ` → ${r.location}` : '' }) };
      case 'unreachable':
        return { tone: 'warn', text: t('conn.detectFailed', { error: r.error }) };
    }
  }

  const parsedRules = form.kind === 'http' ? parseRules(form.rulesText) : { rules: [], errors: [] };

  // ------------------------------------------------------ get rules
  // Detects the service behind the URL (also for an existing connection) and adds the
  // allow rules of its template to the current ones, plus the test path when it is empty.
  // Nothing is saved: the admin reviews the rules, then clicks Save / Create.
  const [ruleFetch, setRuleFetch] = useState<{ busy: boolean; tone?: string; text?: string } | null>(null);
  const canFetchRules = form.kind === 'http' && !rules.httpUrl(form.url.trim()) && parsedRules.errors.length === 0;

  const fetchRules = async () => {
    setRuleFetch({ busy: true });
    let found: Template | undefined;
    let foundUrl: string | undefined;
    let failure: { tone: string; text: string } | null = null;
    try {
      const result = await api.post<DetectResult>(`/projects/${project.id}/connections/detect`, { url: form.url.trim(), allowPrivateNetwork: form.allowPrivateNetwork });
      if (result.ok) {
        found = templates.find((x) => x.id === result.templateId);
        foundUrl = found && result.url !== form.url.trim() ? result.url : undefined;
      } else failure = failNotice(result);
    } catch (err) {
      failure = { tone: 'warn', text: t('conn.detectFailed', { error: errorMessage(err) }) };
    }
    // Not recognised: fall back to the template picked in the dialog (new connections).
    found ??= currentTpl;
    if (!found || found.kind !== 'http') {
      setRuleFetch({ busy: false, ...(failure ?? { tone: '', text: t('conn.detectNone') }) });
      return;
    }
    const config = found.config as { policy?: { rules?: HttpRule[] }; settings?: { testPath?: string } };
    const merged = mergeRules(parseRules(form.rulesText).rules, config.policy?.rules ?? []);
    const tplTestPath = config.settings?.testPath ?? '';
    // The template's rules are relative to its base URL (e.g. GitLab's /api/v4): use that URL too.
    setForm((f) => ({ ...f, ...(foundUrl ? { url: foundUrl } : {}), rulesText: rulesToText(merged.rules), testPath: f.testPath.trim() ? f.testPath : tplTestPath }));
    const text = merged.added ? t('conn.rulesFetched', { n: merged.added, template: found.name }) : t('conn.rulesUpToDate', { template: found.name });
    setRuleFetch({ busy: false, tone: 'ok', text: foundUrl ? `${text} ${t('conn.detectedUrl', { url: foundUrl })}` : text });
  };

  // Secrets referenced by custom header/query templates that do not exist yet.
  const [customNew, setCustomNew] = useState<Record<string, string>>({});
  const customMissing = useMemo(() => {
    if (form.authType !== 'custom') return [] as string[];
    const names = new Set<string>();
    for (const item of [...form.headers, ...form.query]) for (const m of item.value.matchAll(ANY_TEMPLATE_RE)) names.add(m[1]!);
    return [...names].filter((n) => !existing.has(n));
  }, [form.authType, form.headers, form.query, existing]);

  const refCheck = (ref: SecretRef): Check => {
    if (ref.mode === 'existing') return ref.name ? null : { key: 'v.required' };
    if (ref.mode === 'literal') return rules.required(ref.value);
    return first(
      rules.secretName(ref.name),
      existing.has(ref.name) ? { key: 'conn.secretExists', vars: { name: ref.name } } : null,
      rules.required(ref.value),
    );
  };
  const auth = form.authType;
  const codeFlow = auth === 'oauth2_authorization_code';
  const gitOn = form.kind === 'http' && form.gitEnabled;
  const val = useValidation({
    name: first(rules.required(form.name), rules.maxLength(form.name, 100)),
    slug: rules.connectionSlug(form.slug),
    url: rules.httpUrl(form.url),
    description: rules.maxLength(form.description, 1000),
    bearer: auth === 'bearer' ? refCheck(form.bearer) : null,
    basicUser: auth === 'basic' ? refCheck(form.basicUser) : null,
    basicPass: auth === 'basic' ? refCheck(form.basicPass) : null,
    headers: auth === 'custom' ? first(...form.headers.map((h) => first(rules.headerName(h.name), rules.template(h.value)))) : null,
    query: auth === 'custom' ? first(...form.query.map((q) => first(rules.required(q.name), rules.template(q.value)))) : null,
    customNew: auth === 'custom' ? first(...customMissing.map((n): Check => (customNew[n] ? null : { key: 'conn.secretMissingValue', vars: { name: n } }))) : null,
    tokenUrl: auth === 'oauth2_client_credentials' || (codeFlow && form.oauthManual) ? rules.httpUrl(form.oauthTokenUrl) : null,
    authUrl: codeFlow && form.oauthManual ? rules.httpUrl(form.oauthAuthUrl) : null,
    clientId: auth === 'oauth2_client_credentials' || (codeFlow && form.oauthOwnClient) ? refCheck(form.oauthClientId) : null,
    clientSecret: auth === 'oauth2_client_credentials' || (codeFlow && form.oauthOwnClient && !form.oauthPublicClient) ? refCheck(form.oauthClientSecret) : null,
    resource: codeFlow && form.oauthResource.trim() ? rules.httpUrl(form.oauthResource.trim()) : null,
    rules: form.kind === 'http' && parsedRules.errors.length ? { key: 'conn.rulesInvalid', vars: { lines: parsedRules.errors.join(', ') } } : null,
    testPath: form.kind === 'http' && form.testPath.trim() && !/^\/[^\s#\\]*$/.test(form.testPath.trim()) ? { key: 'conn.testPathInvalid' } : null,
    forwardHeaders: form.kind === 'http' && parseHeaderNames(form.forwardHeadersText).invalid ? { key: 'conn.forwardHeadersInvalid' } : null,
    gitRepos: gitOn && parseRepoPatterns(form.gitReposText).invalid ? { key: 'conn.gitReposInvalid' } : null,
    gitUrl: gitOn && form.gitUrl.trim() ? rules.httpUrl(form.gitUrl.trim()) : null,
    gitUsername: gitOn && !/^[^:\s]{1,100}$/.test(form.gitUsername) ? { key: 'conn.gitUsernameInvalid' } : null,
    timeout: rules.intRange(form.timeoutSec, 1, 300),
    maxResponse: rules.intRange(form.maxResponseMb, 1, 100),
  });
  const picker = (key: 'bearer' | 'basicUser' | 'basicPass' | 'clientId' | 'clientSecret') => ({
    invalid: val.invalid(key),
    onBlur: () => val.touch(key),
  });

  const save = async () => {
    setError(null);
    // Detect before creating if the URL was never checked: a switched template must be reviewed first.
    if (canDetect && detect?.key !== detectKey && (await runDetect())) return;
    if (!val.validate()) {
      setError(t('v.fixErrors'));
      return;
    }
    const toCreate: Array<{ name: string; value: string; type: SecretType }> = [];
    for (const ref of activeRefs(form)) {
      if (ref.mode === 'new') toCreate.push({ name: ref.name, value: ref.value, type: ref.type });
    }
    for (const name of customMissing) toCreate.push({ name, value: customNew[name]!, type: 'api_key' });

    setBusy(true);
    try {
      for (const s of toCreate) {
        await api.post(`/projects/${project.id}/secrets`, s);
      }
      const settings = {
        allowPrivateNetwork: form.allowPrivateNetwork,
        timeoutMs: form.timeoutSec * 1000,
        maxResponseBytes: form.maxResponseMb * 1048576,
        ...(form.kind === 'http' && form.testPath.trim() ? { testPath: form.testPath.trim() } : {}),
        ...(form.kind === 'http' ? { forwardHeaders: parseHeaderNames(form.forwardHeadersText).names } : {}),
      };
      const config =
        form.kind === 'http'
          ? // Default deny: no rules written means agents can call nothing (the server agrees).
            {
              auth: buildAuth(form),
              policy: { rules: parsedRules.rules },
              settings,
              git: buildGit(form),
            }
          : { auth: buildAuth(form), transport: form.transport, policy: { allowAllTools: form.allowAllTools, tools: form.tools }, settings };
      const body = { kind: form.kind, name: form.name, slug: form.slug, description: form.description, url: form.url, enabled: form.enabled, config };
      const res = editing
        ? await api.put<{ connection: Connection }>(`/projects/${project.id}/connections/${connection!.id}`, body)
        : await api.post<{ connection: Connection }>(`/projects/${project.id}/connections`, body);
      onSaved(res.connection);
    } catch (err) {
      setError(errorMessage(err));
      setBusy(false);
    }
  };

  const secretPicker = (ref: SecretRef, onChange: (r: SecretRef) => void, opts: { allowLiteral?: boolean; id: string; invalid: boolean; onBlur: () => void }) => (
    <SecretPicker refValue={ref} onChange={onChange} secrets={secrets} allowLiteral={opts.allowLiteral} id={opts.id} invalid={opts.invalid} onBlur={opts.onBlur} />
  );

  return (
    <Dialog
      kicker={t('conn.kicker')}
      title={editing ? t('conn.editTitle', { name: connection!.name }) : t('conn.addTitle')}
      size="wide"
      onClose={onClose}
      footer={
        <>
          <span className="small muted grow">{t('conn.saveNote')}</span>
          <Button onClick={onClose}>{t('common.cancel')}</Button>
          <Button variant="primary" busy={busy} onClick={() => void save()}>
            {editing ? t('common.save') : t('conn.create')}
          </Button>
        </>
      }
    >
      {!editing && (
        <Field label={t('conn.template')} htmlFor="c-tpl" help={t('conn.templateHelp')}>
          <select id="c-tpl" className="select" value={templateId} onChange={(e) => applyTemplate(e.target.value)}>
            <option value="">{t('conn.templateNone')}</option>
            {['HTTP API', 'MCP server'].map((cat) => (
              <optgroup key={cat} label={cat}>
                {templates.filter((x) => x.category === cat).map((x) => (
                  <option key={x.id} value={x.id}>{x.name}</option>
                ))}
              </optgroup>
            ))}
          </select>
        </Field>
      )}
      <Field label={t('conn.kind')}>
        {editing ? (
          <span className="tag mono">{form.kind === 'http' ? 'HTTP API' : 'MCP server'}</span>
        ) : (
          <Segmented
            label={t('conn.kind')}
            value={form.kind}
            onChange={(k) => setForm((f) => ({ ...f, kind: k, rulesText: k === 'http' && !f.rulesText ? FULL_ACCESS_TEXT : f.rulesText }))}
            options={[
              { value: 'http', label: 'HTTP API' },
              { value: 'mcp', label: 'MCP server' },
            ]}
          />
        )}
      </Field>
      <Field label={t('common.name')} htmlFor="c-name" error={val.error('name')}>
        <input
          id="c-name"
          className="input"
          {...val.bind('name')}
          value={form.name}
          onChange={(e) => setForm((f) => ({ ...f, name: e.target.value, slug: f.slugTouched ? f.slug : slugify(e.target.value) }))}
          autoFocus={editing}
        />
      </Field>
      <Field label={t('common.slug')} htmlFor="c-slug" help={t('conn.slugHelp')} error={val.error('slug')}>
        <input id="c-slug" className="input mono" {...val.bind('slug', 'live')} value={form.slug} onChange={(e) => setForm((f) => ({ ...f, slug: e.target.value, slugTouched: true }))} />
      </Field>
      <Field label={form.kind === 'http' ? t('conn.baseUrl') : t('conn.mcpUrl')} htmlFor="c-url" help={form.kind === 'http' ? t('conn.baseUrlHelp') : t('conn.mcpUrlHelp')} error={val.error('url')}>
        <div className="row">
          <input
            id="c-url"
            className="input mono grow"
            {...val.bind('url')}
            onBlur={() => {
              val.touch('url');
              if (canDetect && detect?.key !== detectKey) void runDetect();
            }}
            value={form.url}
            placeholder={form.kind === 'http' ? 'https://api.example.com' : 'https://mcp.example.com/mcp'}
            onChange={(e) => set('url', e.target.value)}
          />
          {!editing && form.kind === 'http' && (
            <Button icon={<ScanSearch />} busy={detect?.busy} disabled={!canDetect} onClick={() => void runDetect()}>
              {t('conn.detect')}
            </Button>
          )}
        </div>
        {detectNotice && (
          <div className={`callout ${detectNotice.tone}`} role="status" style={{ marginTop: 6 }}>
            {detectNotice.text}
          </div>
        )}
      </Field>
      {form.kind === 'mcp' && (
        <Field label={t('conn.transport')} htmlFor="c-transport">
          <select id="c-transport" className="select" style={{ width: 220 }} value={form.transport} onChange={(e) => set('transport', e.target.value as Form['transport'])}>
            <option value="streamable-http">Streamable HTTP</option>
            <option value="sse">SSE (legacy)</option>
          </select>
        </Field>
      )}
      <Field label={t('common.description')} htmlFor="c-desc" help={t('conn.descriptionHelp')} error={val.error('description')}>
        <input id="c-desc" className="input" {...val.bind('description', 'live')} value={form.description} onChange={(e) => set('description', e.target.value)} />
      </Field>

      <div className="fieldset-title caps">{t('conn.authSection')}</div>
      <Field label={t('conn.authType')} htmlFor="c-auth">
        <select id="c-auth" className="select" style={{ width: 260 }} value={form.authType} onChange={(e) => set('authType', e.target.value as AuthType)}>
          <option value="bearer">{t('auth.bearer')}</option>
          <option value="basic">{t('auth.basic')}</option>
          <option value="custom">{t('auth.custom')}</option>
          <option value="oauth2_authorization_code">{t('auth.oauthCode')}</option>
          <option value="oauth2_client_credentials">{t('auth.oauth2')}</option>
          <option value="none">{t('auth.none')}</option>
        </select>
      </Field>
      {form.authType === 'bearer' && <Field label={t('auth.token')} error={val.error('bearer')}>{secretPicker(form.bearer, (r) => set('bearer', r), { id: 'c-bearer', ...picker('bearer') })}</Field>}
      {form.authType === 'basic' && (
        <>
          <Field label={t('auth.username')} help={t('auth.literalHelp')} error={val.error('basicUser')}>{secretPicker(form.basicUser, (r) => set('basicUser', r), { id: 'c-buser', allowLiteral: true, ...picker('basicUser') })}</Field>
          <Field label={t('auth.password')} error={val.error('basicPass')}>{secretPicker(form.basicPass, (r) => set('basicPass', r), { id: 'c-bpass', ...picker('basicPass') })}</Field>
        </>
      )}
      {form.authType === 'custom' && (
        <>
          <Field label={t('auth.headers')} help={t('auth.templateHelp')} error={val.error('headers')}>
            <TemplateRows onBlur={() => val.touch('headers')} rows={form.headers} onChange={(rows) => set('headers', rows)} secrets={secrets} namePlaceholder="Authorization" />
          </Field>
          <Field label={t('auth.queryParams')} error={val.error('query')}>
            <TemplateRows onBlur={() => val.touch('query')} rows={form.query} onChange={(rows) => set('query', rows)} secrets={secrets} namePlaceholder="api_key" />
          </Field>
          {customMissing.map((name) => (
            <Field key={name} label={<span className="mono">{name}</span>} help={t('conn.newSecretHelp')} error={val.invalid('customNew') && !customNew[name] ? t('v.required') : undefined}>
              <input type="password" className="input mono" autoComplete="off" onBlur={() => val.touch('customNew')} aria-invalid={val.invalid('customNew') && !customNew[name] ? true : undefined} placeholder={t('secret.pasteValue')} value={customNew[name] ?? ''} onChange={(e) => setCustomNew({ ...customNew, [name]: e.target.value })} />
            </Field>
          ))}
        </>
      )}
      {form.authType === 'oauth2_client_credentials' && (
        <>
          <Field label={t('auth.tokenUrl')} htmlFor="c-turl" error={val.error('tokenUrl')}>
            <input id="c-turl" className="input mono" {...val.bind('tokenUrl')} value={form.oauthTokenUrl} onChange={(e) => set('oauthTokenUrl', e.target.value)} placeholder="https://auth.example.com/oauth/token" />
          </Field>
          <Field label={t('auth.clientId')} error={val.error('clientId')}>{secretPicker(form.oauthClientId, (r) => set('oauthClientId', r), { id: 'c-cid', allowLiteral: true, ...picker('clientId') })}</Field>
          <Field label={t('auth.clientSecret')} error={val.error('clientSecret')}>{secretPicker(form.oauthClientSecret, (r) => set('oauthClientSecret', r), { id: 'c-csec', ...picker('clientSecret') })}</Field>
          <Field label={t('auth.scope')} htmlFor="c-scope">
            <input id="c-scope" className="input mono" value={form.oauthScope} onChange={(e) => set('oauthScope', e.target.value)} />
          </Field>
          <Field label={t('auth.audience')} htmlFor="c-aud">
            <input id="c-aud" className="input mono" value={form.oauthAudience} onChange={(e) => set('oauthAudience', e.target.value)} />
          </Field>
          <Field label={t('auth.clientAuth')} htmlFor="c-cauth">
            <select id="c-cauth" className="select" style={{ width: 260 }} value={form.oauthClientAuth} onChange={(e) => set('oauthClientAuth', e.target.value as 'basic' | 'body')}>
              <option value="basic">HTTP Basic</option>
              <option value="body">{t('auth.clientAuthBody')}</option>
            </select>
          </Field>
        </>
      )}

      {form.authType === 'oauth2_authorization_code' && (
        <>
          <div className="callout" style={{ marginBottom: 12 }}>{t('auth.oauthCodeHelp')}</div>
          <Field label={t('auth.endpoints')}>
            <label className="check">
              <input type="checkbox" checked={form.oauthManual} onChange={(e) => set('oauthManual', e.target.checked)} /> {t('auth.manualEndpoints')}
            </label>
          </Field>
          {form.oauthManual && (
            <>
              <Field label={t('auth.authorizationUrl')} htmlFor="c-aurl" error={val.error('authUrl')}>
                <input id="c-aurl" className="input mono" {...val.bind('authUrl')} value={form.oauthAuthUrl} onChange={(e) => set('oauthAuthUrl', e.target.value)} placeholder="https://auth.example.com/authorize" />
              </Field>
              <Field label={t('auth.tokenUrl')} htmlFor="c-turl" error={val.error('tokenUrl')}>
                <input id="c-turl" className="input mono" {...val.bind('tokenUrl')} value={form.oauthTokenUrl} onChange={(e) => set('oauthTokenUrl', e.target.value)} placeholder="https://auth.example.com/token" />
              </Field>
            </>
          )}
          <Field label={t('auth.client')} help={form.oauthOwnClient ? t('auth.ownClientHelp') : t('auth.autoClientHelp')}>
            <label className="check">
              <input type="checkbox" checked={form.oauthOwnClient} onChange={(e) => set('oauthOwnClient', e.target.checked)} /> {t('auth.ownClient')}
            </label>
          </Field>
          {form.oauthOwnClient && (
            <>
              <Field label={t('auth.clientId')} error={val.error('clientId')}>{secretPicker(form.oauthClientId, (r) => set('oauthClientId', r), { id: 'c-cid', allowLiteral: true, ...picker('clientId') })}</Field>
              <Field label={t('auth.clientSecret')} error={val.error('clientSecret')}>
                <label className="check" style={{ marginBottom: 6 }}>
                  <input type="checkbox" checked={form.oauthPublicClient} onChange={(e) => set('oauthPublicClient', e.target.checked)} /> {t('auth.publicClient')}
                </label>
                {!form.oauthPublicClient && secretPicker(form.oauthClientSecret, (r) => set('oauthClientSecret', r), { id: 'c-csec', ...picker('clientSecret') })}
              </Field>
              {!form.oauthPublicClient && (
                <Field label={t('auth.clientAuth')} htmlFor="c-cauth">
                  <select id="c-cauth" className="select" style={{ width: 260 }} value={form.oauthClientAuth} onChange={(e) => set('oauthClientAuth', e.target.value as 'basic' | 'body')}>
                    <option value="basic">HTTP Basic</option>
                    <option value="body">{t('auth.clientAuthBody')}</option>
                  </select>
                </Field>
              )}
            </>
          )}
          <Field label={t('auth.scope')} htmlFor="c-scope" help={t('auth.scopeHelp')}>
            <input id="c-scope" className="input mono" value={form.oauthScope} onChange={(e) => set('oauthScope', e.target.value)} />
          </Field>
          <Field label={t('auth.resource')} htmlFor="c-res" help={t('auth.resourceHelp')} error={val.error('resource')}>
            <input id="c-res" className="input mono" {...val.bind('resource')} value={form.oauthResource} onChange={(e) => set('oauthResource', e.target.value)} />
          </Field>
        </>
      )}

      <div className="fieldset-title caps">{t('conn.accessSection')}</div>
      {form.kind === 'http' ? (
        <>
          <div className="row" style={{ alignItems: 'center', gap: 8, marginBottom: 6 }}>
            <Button icon={<CloudDownload />} busy={ruleFetch?.busy} disabled={!canFetchRules} onClick={() => void fetchRules()}>
              {t('conn.rulesFetch')}
            </Button>
            <span className="small muted">{t('conn.rulesFetchHelp')}</span>
          </div>
          {ruleFetch && !ruleFetch.busy && ruleFetch.text && (
            <div className={`callout ${ruleFetch.tone ?? ''}`} role="status" style={{ marginBottom: 6 }}>
              {ruleFetch.text}
            </div>
          )}
          <Field label={t('conn.allowRules')} htmlFor="c-rules" help={t('conn.rulesHelp')} error={parsedRules.errors.length ? t('conn.rulesInvalid', { lines: parsedRules.errors.join(', ') }) : undefined}>
            <textarea id="c-rules" className="textarea" rows={5} value={form.rulesText} placeholder={FULL_ACCESS_TEXT} onChange={(e) => set('rulesText', e.target.value)} aria-invalid={parsedRules.errors.length > 0} spellCheck={false} />
          </Field>
          <Field label={t('conn.testPath')} htmlFor="c-testpath" help={t('conn.testPathHelp')} error={val.error('testPath')}>
            <input id="c-testpath" className="input mono" {...val.bind('testPath', 'live')} value={form.testPath} placeholder="/" onChange={(e) => set('testPath', e.target.value)} />
          </Field>
          <Field label={t('conn.forwardHeaders')} htmlFor="c-fwdheaders" help={t('conn.forwardHeadersHelp')} error={val.error('forwardHeaders')}>
            <input id="c-fwdheaders" className="input mono" {...val.bind('forwardHeaders', 'live')} value={form.forwardHeadersText} placeholder="X-Api-Version, X-Tenant" onChange={(e) => set('forwardHeadersText', e.target.value)} />
          </Field>
        </>
      ) : (
        <Field label={t('conn.tools')} help={form.allowAllTools ? t('conn.allowAllWarn') : t('conn.toolsHelp')}>
          <label className="check">
            <input type="checkbox" checked={form.allowAllTools} onChange={(e) => set('allowAllTools', e.target.checked)} /> {t('conn.allowAllTools')}
          </label>
          {!form.allowAllTools && editing && <div className="small muted" style={{ marginTop: 4 }}>{t('conn.toolsSelected', { n: form.tools.length })}</div>}
        </Field>
      )}

      {form.kind === 'http' && (
        <>
          <div className="fieldset-title caps">{t('conn.gitSection')}</div>
          <Field label={t('conn.git')} help={t('conn.gitHelp')}>
            <div style={{ display: 'grid', gap: 4 }}>
              <label className="check">
                <input type="checkbox" checked={form.gitEnabled} onChange={(e) => set('gitEnabled', e.target.checked)} /> {t('conn.gitEnabled')}
              </label>
              {form.gitEnabled && (
                <label className="check">
                  <input type="checkbox" checked={form.gitPush} onChange={(e) => set('gitPush', e.target.checked)} /> {t('conn.gitPush')}
                </label>
              )}
            </div>
          </Field>
          {form.gitEnabled && (
            <>
              <Field label={t('conn.gitRepos')} htmlFor="c-gitrepos" help={t('conn.gitReposHelp')} error={val.error('gitRepos')}>
                <textarea id="c-gitrepos" className="textarea mono" rows={3} {...val.bind('gitRepos', 'live')} value={form.gitReposText} placeholder="group/**" onChange={(e) => set('gitReposText', e.target.value)} spellCheck={false} />
              </Field>
              <Field label={t('conn.gitUrl')} htmlFor="c-giturl" help={t('conn.gitUrlHelp')} error={val.error('gitUrl')}>
                <input id="c-giturl" className="input mono" {...val.bind('gitUrl', 'live')} value={form.gitUrl} placeholder={derivedGitUrl(form.url.trim()) || 'https://gitlab.example.com'} onChange={(e) => set('gitUrl', e.target.value)} />
              </Field>
              <Field label={t('conn.gitUsername')} htmlFor="c-gituser" help={t('conn.gitUsernameHelp')} error={val.error('gitUsername')}>
                <input id="c-gituser" className="input mono" style={{ width: 220 }} {...val.bind('gitUsername', 'live')} value={form.gitUsername} onChange={(e) => set('gitUsername', e.target.value)} />
              </Field>
            </>
          )}
        </>
      )}

      <div className="fieldset-title caps">{t('conn.networkSection')}</div>
      <Field label={t('conn.privateNetwork')} help={t('conn.privateNetworkHelp')}>
        <label className="check">
          <input type="checkbox" checked={form.allowPrivateNetwork} onChange={(e) => set('allowPrivateNetwork', e.target.checked)} /> {t('conn.allowPrivate')}
        </label>
      </Field>
      <Field label={t('conn.timeout')} htmlFor="c-timeout" error={val.error('timeout') ?? val.error('maxResponse')}>
        <div className="row">
          <input id="c-timeout" type="number" min={1} max={300} className="input mono" style={{ width: 90 }} {...val.bind('timeout', 'live')} value={form.timeoutSec} onChange={(e) => set('timeoutSec', Number(e.target.value))} />
          <span className="muted small">{t('common.seconds')}</span>
          <input type="number" min={1} max={100} className="input mono" style={{ width: 90, marginLeft: 16 }} {...val.bind('maxResponse', 'live')} value={form.maxResponseMb} onChange={(e) => set('maxResponseMb', Number(e.target.value))} aria-label={t('conn.maxResponse')} />
          <span className="muted small">{t('conn.maxResponse')}</span>
        </div>
      </Field>
      <Field label={t('common.state')}>
        <label className="check">
          <input type="checkbox" checked={form.enabled} onChange={(e) => set('enabled', e.target.checked)} /> {t('conn.enabledLabel')}
        </label>
      </Field>
      {error && <div className="callout bad" style={{ marginTop: 12 }}>{error}</div>}
    </Dialog>
  );
}

// ------------------------------------------------------------- pickers

function SecretPicker({
  refValue,
  onChange,
  secrets,
  allowLiteral,
  id,
  invalid,
  onBlur,
}: {
  refValue: SecretRef;
  onChange: (r: SecretRef) => void;
  secrets: Secret[];
  allowLiteral?: boolean;
  id: string;
  invalid?: boolean;
  onBlur?: () => void;
}) {
  const { t } = useI18n();
  const selectValue = refValue.mode === 'existing' ? `s:${refValue.name}` : refValue.mode;
  const nameBad = invalid && refValue.mode === 'new' && Boolean(rules.secretName(refValue.name) || secrets.some((s) => s.name === refValue.name));
  const valueBad = invalid && refValue.mode !== 'existing' && !refValue.value;
  return (
    <div onBlur={onBlur}>
      <select
        id={id}
        className="select"
        value={selectValue}
        onChange={(e) => {
          const v = e.target.value;
          if (v.startsWith('s:')) onChange({ ...refValue, mode: 'existing', name: v.slice(2) });
          else if (v === 'new') onChange({ ...refValue, mode: 'new', name: refValue.mode === 'new' ? refValue.name : '', value: '' });
          else onChange({ ...refValue, mode: 'literal', value: '' });
        }}
      >
        {secrets.length > 0 && (
          <optgroup label={t('conn.existingSecrets')}>
            {secrets.map((s) => (
              <option key={s.id} value={`s:${s.name}`}>{s.name}</option>
            ))}
          </optgroup>
        )}
        <option value="new">＋ {t('conn.newSecret')}</option>
        {allowLiteral && <option value="literal">{t('conn.plainText')}</option>}
      </select>
      {refValue.mode === 'new' && (
        <div className="row" style={{ marginTop: 6 }}>
          <input className="input mono" style={{ width: '38%' }} placeholder="SECRET_NAME" aria-invalid={nameBad || undefined} value={refValue.name} onChange={(e) => onChange({ ...refValue, name: e.target.value.replace(/\s/g, '_') })} aria-label={t('common.name')} />
          <input className="input mono grow" type="password" autoComplete="off" placeholder={t('secret.pasteValue')} aria-invalid={valueBad || undefined} value={refValue.value} onChange={(e) => onChange({ ...refValue, value: e.target.value })} aria-label={t('secret.value')} />
          <select className="select" style={{ width: 120 }} value={refValue.type} onChange={(e) => onChange({ ...refValue, type: e.target.value as SecretType })} aria-label={t('common.type')}>
            {SECRET_TYPES.map((x) => (
              <option key={x} value={x}>{t(`secretType.${x}` as MessageKey)}</option>
            ))}
          </select>
        </div>
      )}
      {refValue.mode === 'literal' && (
        <input className="input" style={{ marginTop: 6 }} aria-invalid={valueBad || undefined} value={refValue.value} onChange={(e) => onChange({ ...refValue, value: e.target.value })} placeholder={t('conn.plainTextPlaceholder')} />
      )}
    </div>
  );
}

function TemplateRows({
  rows,
  onChange,
  secrets,
  namePlaceholder,
  onBlur,
}: {
  rows: Array<{ name: string; value: string }>;
  onChange: (rows: Array<{ name: string; value: string }>) => void;
  secrets: Secret[];
  namePlaceholder: string;
  onBlur?: () => void;
}) {
  const { t } = useI18n();
  const update = (i: number, patch: Partial<{ name: string; value: string }>) => onChange(rows.map((r, j) => (j === i ? { ...r, ...patch } : r)));
  return (
    <div onBlur={onBlur}>
      {rows.map((row, i) => (
        <div key={i} className="kv-row">
          <input className="input mono" placeholder={namePlaceholder} value={row.name} onChange={(e) => update(i, { name: e.target.value })} aria-label={t('common.name')} />
          <div className="row">
            <input className="input mono grow" placeholder="Bearer {{secret.API_KEY}}" value={row.value} onChange={(e) => update(i, { value: e.target.value })} aria-label={t('auth.valueTemplate')} />
            <select className="select" style={{ width: 44 }} value="" onChange={(e) => e.target.value && update(i, { value: `${row.value}{{secret.${e.target.value}}}` })} aria-label={t('auth.insertSecret')} title={t('auth.insertSecret')}>
              <option value="">{'{ }'}</option>
              {secrets.map((s) => (
                <option key={s.id} value={s.name}>{s.name}</option>
              ))}
            </select>
          </div>
          <Button variant="ghost" icon={<Trash2 />} aria-label={t('common.remove')} onClick={() => onChange(rows.filter((_, j) => j !== i))} />
        </div>
      ))}
      <Button variant="ghost" icon={<Plus />} onClick={() => onChange([...rows, { name: '', value: '' }])}>{t('common.add')}</Button>
    </div>
  );
}
