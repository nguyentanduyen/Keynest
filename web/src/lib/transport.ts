/** Mirrors server/src/proxy/netguard.ts: is this host this machine (localhost, 127.0.0.0/8, ::1)? */
export function isLoopbackHost(hostname: string): boolean {
  const host = hostname.replace(/^\[|\]$/g, '').toLowerCase();
  if (host === 'localhost' || host.endsWith('.localhost')) return true;
  if (host === '::1') return true;
  const v4 = /^(?:::ffff:)?(\d+)\.(\d+)\.(\d+)\.(\d+)$/.exec(host);
  return !!v4 && v4[1] === '127';
}

/** True for http:// to a host other than this machine: traffic crosses the network in clear text. */
export function isUnencryptedUrl(value: string): boolean {
  let url: URL;
  try {
    url = new URL(value.trim());
  } catch {
    return false;
  }
  return url.protocol === 'http:' && !isLoopbackHost(url.hostname);
}

/** Distinct origins of the given URLs that would travel unencrypted. */
export function unencryptedOrigins(values: Array<string | null | undefined>): string[] {
  const out = new Set<string>();
  for (const v of values) if (v && isUnencryptedUrl(v)) out.add(new URL(v.trim()).origin);
  return [...out];
}
