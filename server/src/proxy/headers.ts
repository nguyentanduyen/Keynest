/**
 * Which agent request headers may reach an upstream.
 *
 * Forwarding is an allowlist: a header the agent sends is dropped unless it is listed
 * here or the admin added it to the connection's `forwardHeaders`. A denylist cannot
 * keep up with the headers some servers act on, such as `X-HTTP-Method-Override`
 * (turns an allowed GET into a DELETE) or `X-Original-URL` (rewrites the path after
 * Keynest has checked it), so anything unknown is dropped instead.
 */
export const DEFAULT_FORWARD_HEADERS: ReadonlySet<string> = new Set([
  // Content negotiation and the request body.
  'accept',
  'accept-language',
  'content-type',
  'content-language',
  'content-disposition',
  'content-encoding',
  // Conditional and partial requests.
  'if-match',
  'if-none-match',
  'if-modified-since',
  'if-unmodified-since',
  'if-range',
  'range',
  'cache-control',
  'prefer',
  // Request identity.
  'user-agent',
  'idempotency-key',
  'x-request-id',
  'x-correlation-id',
  // API versioning headers of the services Keynest ships templates for.
  'x-github-api-version',
  'x-atlassian-token',
  'x-experimentalapi',
  'openai-organization',
  'openai-project',
  'openai-beta',
  'anthropic-version',
  'anthropic-beta',
  'notion-version',
]);

/**
 * Headers that are never forwarded, even if an admin lists them: credentials,
 * hop-by-hop and framing headers, client-address headers, and headers that make a
 * server use a different method or path than the one the policy checked.
 */
const NEVER_FORWARD = new Set([
  'authorization',
  'proxy-authorization',
  'cookie',
  'host',
  'connection',
  'keep-alive',
  'transfer-encoding',
  'te',
  'trailer',
  'upgrade',
  'content-length',
  'accept-encoding',
  'expect',
  'http2-settings',
  'forwarded',
  'x-real-ip',
  'x-client-ip',
  'true-client-ip',
  'x-originating-ip',
  'x-cluster-client-ip',
  'x-http-method-override',
  'x-http-method',
  'x-method-override',
  'x-original-method',
  'x-original-url',
  'x-rewrite-url',
  'x-original-uri',
  'x-override-url',
  'x-host',
  'x-original-host',
  'x-middleware-subrequest',
]);
const NEVER_FORWARD_PREFIXES = ['proxy-', 'x-forwarded-', 'x-keynest-'];

export function isNeverForwarded(name: string): boolean {
  const lower = name.toLowerCase();
  return NEVER_FORWARD.has(lower) || NEVER_FORWARD_PREFIXES.some((p) => lower.startsWith(p));
}

/** Builds the forwarding check for one connection (built-in allowlist + the admin's extra names). */
export function headerForwarder(extra: readonly string[] | undefined): (name: string) => boolean {
  const allowed = new Set(DEFAULT_FORWARD_HEADERS);
  for (const name of extra ?? []) allowed.add(name.toLowerCase());
  return (name) => {
    const lower = name.toLowerCase();
    return allowed.has(lower) && !isNeverForwarded(lower);
  };
}
