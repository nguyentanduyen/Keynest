import type { Config } from './config.js';
import { Keyring } from './crypto/keyring.js';
import { randomToken } from './crypto/random.js';
import { Store } from './db/store.js';
import { OAuthTokenCache } from './proxy/auth.js';
import { McpUpstreamPool } from './proxy/mcpUpstream.js';
import { AgentTokenService } from './services/agentTokens.js';
import { AuditLog } from './services/audit.js';
import { BlocklistService } from './services/blocklist.js';
import { ConnectionService } from './services/connections.js';
import { OAuthGrantService } from './services/oauthGrants.js';
import { UserService } from './services/users.js';
import { Vault } from './services/vault.js';
import { RateLimiter } from './util/rateLimit.js';

export const VERSION = '0.1.0';

export interface AppContext {
  version: string;
  config: Config;
  store: Store;
  keyring: Keyring;
  vault: Vault;
  connections: ConnectionService;
  tokens: AgentTokenService;
  users: UserService;
  audit: AuditLog;
  /** Requests blocked from the activity log; checked on every agent call. */
  blocklist: BlocklistService;
  oauth: OAuthTokenCache;
  grants: OAuthGrantService;
  mcpPool: McpUpstreamPool;
  limits: {
    login: RateLimiter;
    unseal: RateLimiter;
    agentFailures: RateLimiter;
    agentRequests: RateLimiter;
  };
  /** One-time token required to create the first admin (printed to the logs). */
  setup: { token: string | null };
}

export function createContext(config: Config): AppContext {
  const store = new Store(config.dbPath);
  const keyring = new Keyring(store, config);
  const vault = new Vault(store, keyring);
  const connections = new ConnectionService(store, vault);
  const oauth = new OAuthTokenCache();
  const audit = new AuditLog(store, config.auditStdout ? (line) => process.stdout.write(`${line}\n`) : undefined);
  const grants = new OAuthGrantService(store, vault, audit);
  const mcpPool = new McpUpstreamPool({ vault, oauth, grants, version: VERSION });

  connections.onChange((id) => {
    mcpPool.invalidate(id);
    oauth.invalidate(`${id}:`);
    grants.connectionChanged(id);
  });
  keyring.onSeal(() => {
    oauth.clear();
    grants.clearPending();
    void mcpPool.closeAll();
  });

  const users = new UserService(store, keyring, config);
  return {
    version: VERSION,
    config,
    store,
    keyring,
    vault,
    connections,
    tokens: new AgentTokenService(store, vault),
    users,
    audit,
    blocklist: new BlocklistService(store),
    oauth,
    grants,
    mcpPool,
    limits: {
      login: new RateLimiter(10, 60_000),
      unseal: new RateLimiter(5, 60_000),
      agentFailures: new RateLimiter(30, 60_000),
      agentRequests: new RateLimiter(600, 60_000),
    },
    setup: { token: users.count() === 0 ? randomToken(18) : null },
  };
}
