import dns from 'node:dns';
import { BlockList, isIP, type LookupFunction } from 'node:net';
import { Agent, fetch as undiciFetch } from 'undici';
import type { FetchLike } from '@modelcontextprotocol/sdk/shared/transport.js';

/**
 * Outbound network guard (SSRF defence in depth).
 *
 * Upstream hosts are fixed by admins, so agents cannot choose a destination. The guard
 * still checks every resolved address at connect time, which also defeats DNS
 * rebinding of an admin-chosen hostname. Private ranges are allowed per connection
 * (internal APIs are a normal use case); cloud metadata / link-local never are.
 */
const PRIVATE = new BlockList();
for (const [net, prefix] of [
  ['0.0.0.0', 8],
  ['10.0.0.0', 8],
  ['100.64.0.0', 10],
  ['127.0.0.0', 8],
  ['172.16.0.0', 12],
  ['192.0.0.0', 24],
  ['192.168.0.0', 16],
  ['198.18.0.0', 15],
] as const) {
  PRIVATE.addSubnet(net, prefix, 'ipv4');
}
for (const [net, prefix] of [
  ['::', 128],
  ['::1', 128],
  ['fc00::', 7],
] as const) {
  PRIVATE.addSubnet(net, prefix, 'ipv6');
}

const ALWAYS_BLOCKED = new BlockList();
for (const [net, prefix] of [
  ['169.254.0.0', 16], // link-local incl. cloud metadata 169.254.169.254
  ['192.0.2.0', 24],
  ['198.51.100.0', 24],
  ['203.0.113.0', 24],
  ['224.0.0.0', 4],
  ['240.0.0.0', 4],
] as const) {
  ALWAYS_BLOCKED.addSubnet(net, prefix, 'ipv4');
}
for (const [net, prefix] of [
  ['fe80::', 10],
  ['ff00::', 8],
  ['2001:db8::', 32],
  ['100::', 64],
  ['fd00:ec2::', 32], // AWS IMDS over IPv6
] as const) {
  ALWAYS_BLOCKED.addSubnet(net, prefix, 'ipv6');
}

export class BlockedAddressError extends Error {
  readonly code = 'EKEYNEST_BLOCKED';
  constructor(readonly address: string, readonly host: string) {
    super(`Connection to ${host} (${address}) is blocked by Keynest network policy`);
    this.name = 'BlockedAddressError';
  }
}

/** Unwraps IPv4-mapped / NAT64 IPv6 addresses so v4 rules apply to them. */
function embeddedV4(address: string): string | null {
  const lower = address.toLowerCase();
  const mapped = /^::ffff:(\d+\.\d+\.\d+\.\d+)$/.exec(lower);
  if (mapped) return mapped[1]!;
  const hexMapped = /^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/.exec(lower);
  if (hexMapped) {
    const hi = parseInt(hexMapped[1]!, 16);
    const lo = parseInt(hexMapped[2]!, 16);
    return `${hi >> 8}.${hi & 255}.${lo >> 8}.${lo & 255}`;
  }
  const nat64 = /^64:ff9b::(\d+\.\d+\.\d+\.\d+)$/.exec(lower);
  if (nat64) return nat64[1]!;
  return null;
}

export function isAddressBlocked(address: string, allowPrivate: boolean): boolean {
  const v4 = embeddedV4(address);
  if (v4) return isAddressBlocked(v4, allowPrivate);
  const family = isIP(address);
  if (family === 0) return true;
  const type = family === 4 ? 'ipv4' : 'ipv6';
  if (ALWAYS_BLOCKED.check(address, type)) return true;
  if (!allowPrivate && PRIVATE.check(address, type)) return true;
  return false;
}

type LookupCallback = (err: NodeJS.ErrnoException | null, address: string | dns.LookupAddress[], family?: number) => void;

function guardedLookup(allowPrivate: boolean): LookupFunction {
  return ((hostname: string, options: dns.LookupOptions | number | LookupCallback, maybeCallback?: LookupCallback) => {
    const callback = (typeof options === 'function' ? options : maybeCallback) as LookupCallback;
    const opts: dns.LookupOptions = typeof options === 'object' ? options : typeof options === 'number' ? { family: options } : {};
    dns.lookup(hostname, { ...opts, all: true }, (err, addresses) => {
      if (err) return callback(err, []);
      for (const entry of addresses) {
        if (isAddressBlocked(entry.address, allowPrivate)) {
          return callback(new BlockedAddressError(entry.address, hostname) as unknown as NodeJS.ErrnoException, []);
        }
      }
      if (addresses.length === 0) return callback(Object.assign(new Error(`No address for ${hostname}`), { code: 'ENOTFOUND' }), []);
      if (opts.all) return callback(null, addresses);
      return callback(null, addresses[0]!.address, addresses[0]!.family);
    });
  }) as LookupFunction;
}

const LOOPBACK = new BlockList();
LOOPBACK.addSubnet('127.0.0.0', 8, 'ipv4');
LOOPBACK.addAddress('::1', 'ipv6');

/**
 * Whether a URL points at this machine (localhost, 127.0.0.0/8, ::1). Plain HTTP to
 * those never leaves the host, so nothing on the network can read it.
 */
export function isLoopbackUrl(url: URL): boolean {
  const host = url.hostname.replace(/^\[|\]$/g, '').toLowerCase();
  if (host === 'localhost' || host.endsWith('.localhost')) return true;
  const address = embeddedV4(host) ?? host;
  const family = isIP(address);
  if (family === 0) return false;
  return LOOPBACK.check(address, family === 4 ? 'ipv4' : 'ipv6');
}

/** Whether a request to this URL would travel the network unencrypted. */
export function isUnencryptedUrl(value: string | URL): boolean {
  let url: URL;
  try {
    url = typeof value === 'string' ? new URL(value) : value;
  } catch {
    return false;
  }
  return url.protocol === 'http:' && !isLoopbackUrl(url);
}

/** Checks hosts that are IP literals: Node skips `lookup` for those. */
export function assertUrlAllowed(url: URL, allowPrivate: boolean): void {
  const host = url.hostname.replace(/^\[|\]$/g, '');
  if (isIP(host) && isAddressBlocked(host, allowPrivate)) throw new BlockedAddressError(host, url.hostname);
  if (url.protocol !== 'https:' && url.protocol !== 'http:') throw new Error(`Unsupported protocol ${url.protocol}`);
}

const dispatchers = new Map<boolean, Agent>();

export function dispatcherFor(allowPrivate: boolean): Agent {
  let agent = dispatchers.get(allowPrivate);
  if (!agent) {
    agent = new Agent({
      connect: { lookup: guardedLookup(allowPrivate) },
      keepAliveTimeout: 30_000,
      connections: 64,
    });
    dispatchers.set(allowPrivate, agent);
  }
  return agent;
}

/**
 * A fetch that never follows redirects and refuses blocked destinations.
 * `timeoutMs = null` disables the overall deadline (needed for long-lived SSE streams).
 */
export function guardedFetch(allowPrivate: boolean, timeoutMs: number | null): FetchLike {
  return async (input, init) => {
    const url = new URL(String(input));
    assertUrlAllowed(url, allowPrivate);
    const signals: AbortSignal[] = [];
    if (timeoutMs !== null) signals.push(AbortSignal.timeout(timeoutMs));
    if (init?.signal) signals.push(init.signal);
    const response = await undiciFetch(url, {
      ...(init as Parameters<typeof undiciFetch>[1]),
      redirect: 'manual',
      signal: AbortSignal.any(signals),
      dispatcher: dispatcherFor(allowPrivate),
    });
    return response as unknown as Response;
  };
}

export async function closeDispatchers(): Promise<void> {
  await Promise.all([...dispatchers.values()].map((d) => d.close()));
  dispatchers.clear();
}
