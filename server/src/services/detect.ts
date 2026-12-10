import { z } from 'zod';
import { BlockedAddressError, guardedFetch, isAddressBlocked } from '../proxy/netguard.js';
import { describeError } from '../proxy/httpForward.js';

/**
 * Recognises which product a base URL belongs to, so the connection dialog can
 * pick the matching template (auth type, allow rules, test path) by itself.
 *
 * Probes are unauthenticated GETs to public "about this server" endpoints: no
 * credential ever leaves Keynest here. They go through the same SSRF guard as
 * the proxy, never follow redirects and read at most PROBE_MAX_BYTES.
 */

export type DetectResult =
  /** `url`, when present, is the base URL the template expects (e.g. with /api/v4 appended). */
  | { ok: true; templateId: string; product: string; edition: string; version: string | null; url?: string }
  | { ok: false; reason: 'unrecognized' }
  | { ok: false; reason: 'private_network'; host: string }
  | { ok: false; reason: 'blocked'; host: string }
  | { ok: false; reason: 'redirect'; status: number; location: string | null }
  | { ok: false; reason: 'unreachable'; error: string };

const PROBE_TIMEOUT_MS = 8000;
const PROBE_MAX_BYTES = 64 * 1024;

const jiraServerInfo = z.object({
  deploymentType: z.string().optional(),
  version: z.string().optional(),
  buildNumber: z.number().optional(),
  baseUrl: z.string().optional(),
});

const applinksManifest = z.object({ typeId: z.string(), version: z.string().nullish() });

const planeInstance = z.object({
  instance: z.object({
    instance_id: z.string().nullish(),
    instance_name: z.string().nullish(),
    current_version: z.string().nullish(),
  }),
  config: z.record(z.string(), z.unknown()).optional(),
});

const githubMeta = z.object({ installed_version: z.string() });

const gitlabVersion = z.object({ version: z.string(), revision: z.string() });

type ProbeOutcome = { status: number; location: string | null; headers: Headers; json: unknown; text: string | null };

/** Joins a probe path onto a base URL that may carry its own context path (https://host/jira). */
function probeUrl(base: URL, path: string): URL {
  const url = new URL(base.toString());
  url.pathname = `${url.pathname.replace(/\/+$/, '')}${path}`;
  url.search = '';
  url.hash = '';
  return url;
}

/** Reads JSON or XML bodies (at most PROBE_MAX_BYTES); anything else is left unread. */
async function probe(url: URL, allowPrivate: boolean, accept = 'application/json'): Promise<ProbeOutcome> {
  const fetchFn = guardedFetch(allowPrivate, PROBE_TIMEOUT_MS);
  const res = await fetchFn(url.toString(), { method: 'GET', headers: { accept } });
  const location = res.headers.get('location');
  const empty = { status: res.status, location, headers: res.headers, json: null, text: null };
  if (res.status >= 300 && res.status < 400) {
    await res.body?.cancel();
    return empty;
  }
  const type = res.headers.get('content-type') ?? '';
  const isJson = type.includes('json');
  if (!res.body || !(isJson || type.includes('xml'))) {
    await res.body?.cancel();
    return empty;
  }
  const chunks: Uint8Array[] = [];
  let size = 0;
  const reader = res.body.getReader();
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    size += value.byteLength;
    if (size > PROBE_MAX_BYTES) {
      await reader.cancel();
      return empty;
    }
    chunks.push(value);
  }
  const text = Buffer.concat(chunks).toString('utf8');
  if (!isJson) return { ...empty, text };
  try {
    return { ...empty, text, json: JSON.parse(text) };
  } catch {
    return { ...empty, text };
  }
}

function blockedCause(err: unknown): BlockedAddressError | null {
  for (let e: unknown = err, depth = 0; e && depth < 4; e = (e as { cause?: unknown }).cause, depth++) {
    if (e instanceof BlockedAddressError) return e;
  }
  return null;
}

type Detector = (base: URL, allowPrivate: boolean) => Promise<DetectResult | null>;

/** A redirect means "something is in the way" (often a login page), not "not this product". */
const redirectOf = (out: ProbeOutcome): DetectResult | null =>
  out.status >= 300 && out.status < 400 ? { ok: false, reason: 'redirect', status: out.status, location: out.location } : null;

/** Jira answers /rest/api/2/serverInfo without authentication, on Cloud and self-hosted alike. */
const detectJira: Detector = async (base, allowPrivate) => {
  const out = await probe(probeUrl(base, '/rest/api/2/serverInfo'), allowPrivate);
  if (out.status !== 200) return redirectOf(out);
  const parsed = jiraServerInfo.safeParse(out.json);
  if (!parsed.success || (!parsed.data.deploymentType && !parsed.data.buildNumber)) return null;
  const deployment = (parsed.data.deploymentType ?? 'Server').toLowerCase();
  const cloud = deployment === 'cloud';
  return {
    ok: true,
    templateId: cloud ? 'jira-cloud' : 'jira-server',
    product: 'Jira',
    edition: cloud ? 'Cloud' : deployment === 'datacenter' ? 'Data Center' : 'Server',
    version: cloud ? null : (parsed.data.version ?? null),
  };
};

/**
 * Self-hosted Confluence publishes its application-links manifest anonymously (other
 * Atlassian products fetch it to pair up). It comes as JSON or XML depending on the server.
 */
const detectConfluence: Detector = async (base, allowPrivate) => {
  const out = await probe(probeUrl(base, '/rest/applinks/1.0/manifest'), allowPrivate, 'application/json, application/xml;q=0.9');
  if (out.status !== 200) return redirectOf(out);
  let typeId: string | undefined;
  let version: string | null | undefined;
  const parsed = applinksManifest.safeParse(out.json);
  if (parsed.success) {
    typeId = parsed.data.typeId;
    version = parsed.data.version;
  } else if (out.text) {
    typeId = /<typeId>\s*([^<\s]+)\s*<\/typeId>/.exec(out.text)?.[1];
    version = /<version>\s*([^<\s]+)\s*<\/version>/.exec(out.text)?.[1];
  }
  if (typeId?.toLowerCase() !== 'confluence') return null;
  return { ok: true, templateId: 'confluence-server', product: 'Confluence', edition: 'Server / Data Center', version: version ?? null };
};

/** Plane serves its public instance info (name, version, sign-in options) at /api/instances/. */
const detectPlane: Detector = async (base, allowPrivate) => {
  const out = await probe(probeUrl(base, '/api/instances/'), allowPrivate);
  if (out.status !== 200) return redirectOf(out);
  const parsed = planeInstance.safeParse(out.json);
  if (!parsed.success) return null;
  const { instance } = parsed.data;
  if (!instance.current_version && !instance.instance_id && !instance.instance_name) return null;
  return { ok: true, templateId: 'plane', product: 'Plane', edition: 'Self-hosted', version: instance.current_version ?? null };
};

/**
 * The instance root of a URL typed with or without its API prefix:
 * https://git.example.com/gitlab/api/v4 → https://git.example.com/gitlab.
 */
function instanceRoot(base: URL, apiPrefix: RegExp): URL {
  const url = new URL(base.toString());
  url.pathname = url.pathname.replace(/\/+$/, '').replace(apiPrefix, '') || '/';
  url.search = '';
  url.hash = '';
  return url;
}

/** Base URL string without a trailing slash, as connection URLs are stored. */
const asBase = (url: URL) => url.toString().replace(/\/+$/, '');

/** GitHub Enterprise Server answers /api/v3/meta anonymously, with its installed version. */
const detectGitHubEnterprise: Detector = async (base, allowPrivate) => {
  const root = instanceRoot(base, /\/api(\/v3)?$/i);
  const out = await probe(probeUrl(root, '/api/v3/meta'), allowPrivate);
  if (out.status !== 200) return redirectOf(out);
  const parsed = githubMeta.safeParse(out.json);
  if (!parsed.success) return null;
  return {
    ok: true,
    templateId: 'github-enterprise',
    product: 'GitHub',
    edition: 'Enterprise Server',
    version: parsed.data.installed_version,
    url: asBase(probeUrl(root, '/api/v3')),
  };
};

/**
 * GitLab's /api/v4/version needs a token; without one GitLab answers with its own
 * 401 body ({"message":"401 Unauthorized"}) and, on most versions, an X-Gitlab-Meta header.
 */
const detectGitLab: Detector = async (base, allowPrivate) => {
  const root = instanceRoot(base, /\/api(\/v4)?$/i);
  const out = await probe(probeUrl(root, '/api/v4/version'), allowPrivate);
  if (out.status !== 200 && out.status !== 401) return redirectOf(out);
  const version = gitlabVersion.safeParse(out.json);
  const unauthorized = out.status === 401 && (out.json as { message?: unknown } | null)?.message === '401 Unauthorized';
  if (!version.success && !unauthorized && !out.headers.has('x-gitlab-meta')) return null;
  return {
    ok: true,
    templateId: 'gitlab-self-managed',
    product: 'GitLab',
    edition: 'Self-managed',
    version: version.success ? version.data.version : null,
    url: asBase(probeUrl(root, '/api/v4')),
  };
};

/** Hosted services whose address alone names the product: no request needed. */
function detectByHost(base: URL): DetectResult | null {
  const host = base.hostname.toLowerCase();
  const path = base.pathname.toLowerCase();
  if (/\.atlassian\.net$/.test(host) && /^\/wiki(\/|$)/.test(path)) {
    return { ok: true, templateId: 'confluence-cloud', product: 'Confluence', edition: 'Cloud', version: null };
  }
  if (host === 'api.plane.so') return { ok: true, templateId: 'plane', product: 'Plane', edition: 'Cloud', version: null };
  if (host === 'github.com' || host === 'www.github.com' || host === 'api.github.com') {
    return { ok: true, templateId: 'github-rest', product: 'GitHub', edition: 'GitHub.com', version: null, url: 'https://api.github.com' };
  }
  // Enterprise Cloud with data residency: SUBDOMAIN.ghe.com, API at api.SUBDOMAIN.ghe.com.
  const ghe = /^(?:api\.)?([a-z0-9-]+)\.ghe\.com$/.exec(host);
  if (ghe) {
    return { ok: true, templateId: 'github-rest', product: 'GitHub', edition: 'Enterprise Cloud', version: null, url: `https://api.${ghe[1]}.ghe.com` };
  }
  if (host === 'gitlab.com' || host === 'www.gitlab.com') {
    return { ok: true, templateId: 'gitlab-cloud', product: 'GitLab', edition: 'GitLab.com', version: null, url: 'https://gitlab.com/api/v4' };
  }
  return null;
}

const DETECTORS: Detector[] = [detectJira, detectConfluence, detectPlane, detectGitHubEnterprise, detectGitLab];

export async function detectService(rawUrl: string, allowPrivate: boolean): Promise<DetectResult> {
  const base = new URL(rawUrl);
  const known = detectByHost(base);
  if (known) return known;
  let redirect: DetectResult | null = null;
  try {
    for (const detector of DETECTORS) {
      const result = await detector(base, allowPrivate);
      if (result?.ok) return result;
      redirect ??= result;
    }
  } catch (err) {
    const blocked = blockedCause(err);
    if (blocked) {
      // Metadata and other always-blocked ranges stay blocked even with the opt-in.
      return isAddressBlocked(blocked.address, true)
        ? { ok: false, reason: 'blocked', host: base.hostname }
        : { ok: false, reason: 'private_network', host: base.hostname };
    }
    return { ok: false, reason: 'unreachable', error: describeError(err).slice(0, 300) };
  }
  return redirect ?? { ok: false, reason: 'unrecognized' };
}
