import fs from 'node:fs';
import path from 'node:path';

export interface Config {
  dataDir: string;
  dbPath: string;
  /** Master key (KEK) material when running in auto-unseal mode. */
  masterKey: { source: 'file' | 'env'; value: string } | null;
  adminHost: string;
  adminPort: number;
  proxyHost: string;
  proxyPort: number;
  /** Public base URL agents use to reach the proxy, shown in the UI snippets. */
  publicProxyUrl: string | null;
  tls: { cert: Buffer; key: Buffer } | null;
  trustProxy: boolean;
  logLevel: string;
  webDir: string;
  sessionTtlMs: number;
  sessionIdleMs: number;
  maxRequestBodyBytes: number;
  /** Also write every audit entry to stdout as one JSON line, for off-host log shipping. */
  auditStdout: boolean;
}

const DEFAULT_KEY_FILE = '/run/secrets/keynest_master_key';

function int(value: string | undefined, fallback: number, name: string): number {
  if (value === undefined || value === '') return fallback;
  const n = Number(value);
  if (!Number.isInteger(n) || n < 0) throw new Error(`${name} must be a non-negative integer`);
  return n;
}

function bool(value: string | undefined, fallback: boolean): boolean {
  if (value === undefined || value === '') return fallback;
  return ['1', 'true', 'yes', 'on'].includes(value.toLowerCase());
}

export function loadConfig(env: NodeJS.ProcessEnv = process.env): Config {
  const dataDir = path.resolve(env.KEYNEST_DATA_DIR ?? './data');

  let masterKey: Config['masterKey'] = null;
  const keyFile = env.KEYNEST_MASTER_KEY_FILE ?? (fs.existsSync(DEFAULT_KEY_FILE) ? DEFAULT_KEY_FILE : undefined);
  if (keyFile) {
    masterKey = { source: 'file', value: fs.readFileSync(keyFile, 'utf8').trim() };
  } else if (env.KEYNEST_MASTER_KEY) {
    masterKey = { source: 'env', value: env.KEYNEST_MASTER_KEY.trim() };
  }

  let tls: Config['tls'] = null;
  if (env.KEYNEST_TLS_CERT_FILE || env.KEYNEST_TLS_KEY_FILE) {
    if (!env.KEYNEST_TLS_CERT_FILE || !env.KEYNEST_TLS_KEY_FILE) {
      throw new Error('Both KEYNEST_TLS_CERT_FILE and KEYNEST_TLS_KEY_FILE must be set to enable TLS');
    }
    tls = {
      cert: fs.readFileSync(env.KEYNEST_TLS_CERT_FILE),
      key: fs.readFileSync(env.KEYNEST_TLS_KEY_FILE),
    };
  }

  const defaultWebDir = path.resolve(import.meta.dirname, '../public');

  return {
    dataDir,
    dbPath: path.join(dataDir, 'keynest.db'),
    masterKey,
    adminHost: env.KEYNEST_ADMIN_HOST ?? '0.0.0.0',
    adminPort: int(env.KEYNEST_ADMIN_PORT, 8443, 'KEYNEST_ADMIN_PORT'),
    proxyHost: env.KEYNEST_PROXY_HOST ?? '0.0.0.0',
    proxyPort: int(env.KEYNEST_PROXY_PORT, 9443, 'KEYNEST_PROXY_PORT'),
    publicProxyUrl: env.KEYNEST_PUBLIC_PROXY_URL ? env.KEYNEST_PUBLIC_PROXY_URL.replace(/\/+$/, '') : null,
    tls,
    trustProxy: bool(env.KEYNEST_TRUST_PROXY, false),
    logLevel: env.KEYNEST_LOG_LEVEL ?? 'info',
    webDir: env.KEYNEST_WEB_DIR ? path.resolve(env.KEYNEST_WEB_DIR) : defaultWebDir,
    sessionTtlMs: int(env.KEYNEST_SESSION_TTL_HOURS, 12, 'KEYNEST_SESSION_TTL_HOURS') * 3600_000,
    sessionIdleMs: int(env.KEYNEST_SESSION_IDLE_MINUTES, 120, 'KEYNEST_SESSION_IDLE_MINUTES') * 60_000,
    maxRequestBodyBytes: int(env.KEYNEST_MAX_BODY_MB, 10, 'KEYNEST_MAX_BODY_MB') * 1024 * 1024,
    auditStdout: bool(env.KEYNEST_AUDIT_STDOUT, false),
  };
}
