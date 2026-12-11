import { REBUILD_AUDIT_STATS_SQL } from '../services/auditStats.js';

/** Ordered schema migrations; PRAGMA user_version records how many have run. */
export const MIGRATIONS: string[] = [
  `
  CREATE TABLE meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
  );

  CREATE TABLE users (
    id             TEXT PRIMARY KEY,
    username       TEXT NOT NULL UNIQUE COLLATE NOCASE,
    password_hash  TEXT NOT NULL,
    totp_secret    BLOB,
    totp_enabled   INTEGER NOT NULL DEFAULT 0,
    totp_last_step INTEGER NOT NULL DEFAULT 0,
    failed_logins  INTEGER NOT NULL DEFAULT 0,
    locked_until   INTEGER NOT NULL DEFAULT 0,
    last_login_at  INTEGER,
    created_at     INTEGER NOT NULL,
    updated_at     INTEGER NOT NULL
  );

  CREATE TABLE sessions (
    token_hash   TEXT PRIMARY KEY,
    user_id      TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    csrf_token   TEXT NOT NULL,
    ip           TEXT,
    user_agent   TEXT,
    created_at   INTEGER NOT NULL,
    last_seen_at INTEGER NOT NULL,
    expires_at   INTEGER NOT NULL
  );
  CREATE INDEX idx_sessions_user ON sessions(user_id);

  CREATE TABLE projects (
    id          TEXT PRIMARY KEY,
    slug        TEXT NOT NULL UNIQUE,
    name        TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    dek_wrapped BLOB NOT NULL,
    kek_version INTEGER NOT NULL DEFAULT 1,
    created_at  INTEGER NOT NULL,
    updated_at  INTEGER NOT NULL
  );

  CREATE TABLE secrets (
    id              TEXT PRIMARY KEY,
    project_id      TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    name            TEXT NOT NULL,
    type            TEXT NOT NULL,
    description     TEXT NOT NULL DEFAULT '',
    current_version INTEGER NOT NULL,
    hint            TEXT NOT NULL DEFAULT '',
    created_at      INTEGER NOT NULL,
    updated_at      INTEGER NOT NULL,
    UNIQUE (project_id, name)
  );

  CREATE TABLE secret_versions (
    secret_id  TEXT NOT NULL REFERENCES secrets(id) ON DELETE CASCADE,
    version    INTEGER NOT NULL,
    ciphertext BLOB NOT NULL,
    created_at INTEGER NOT NULL,
    created_by TEXT,
    PRIMARY KEY (secret_id, version)
  );

  CREATE TABLE connections (
    id          TEXT PRIMARY KEY,
    project_id  TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    slug        TEXT NOT NULL,
    name        TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    kind        TEXT NOT NULL,
    url         TEXT NOT NULL,
    config      TEXT NOT NULL,
    enabled     INTEGER NOT NULL DEFAULT 1,
    created_at  INTEGER NOT NULL,
    updated_at  INTEGER NOT NULL,
    UNIQUE (project_id, slug)
  );

  CREATE TABLE agent_tokens (
    id           TEXT PRIMARY KEY,
    project_id   TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    name         TEXT NOT NULL,
    token_hash   TEXT NOT NULL UNIQUE,
    token_prefix TEXT NOT NULL,
    config       TEXT NOT NULL,
    expires_at   INTEGER,
    revoked_at   INTEGER,
    last_used_at INTEGER,
    last_used_ip TEXT,
    created_at   INTEGER NOT NULL,
    created_by   TEXT
  );
  CREATE INDEX idx_agent_tokens_project ON agent_tokens(project_id);

  CREATE TABLE audit_log (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    ts         INTEGER NOT NULL,
    actor_type TEXT NOT NULL,
    actor_id   TEXT,
    actor_name TEXT,
    project_id TEXT,
    action     TEXT NOT NULL,
    target     TEXT,
    outcome    TEXT NOT NULL,
    detail     TEXT,
    ip         TEXT,
    prev_hash  TEXT NOT NULL,
    hash       TEXT NOT NULL
  );
  CREATE INDEX idx_audit_project ON audit_log(project_id, id);
  `,
  // 2: roles. Existing users had full access, so they become owners.
  `
  ALTER TABLE users ADD COLUMN role TEXT NOT NULL DEFAULT 'owner';
  ALTER TABLE users ADD COLUMN projects TEXT;
  `,
  // 3: OAuth authorization-code grants. Tokens and registered client credentials are
  // encrypted with the project's data key; the plain columns are display metadata only.
  `
  CREATE TABLE oauth_grants (
    connection_id TEXT PRIMARY KEY REFERENCES connections(id) ON DELETE CASCADE,
    project_id    TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    ciphertext    BLOB NOT NULL,
    status        TEXT NOT NULL,
    expires_at    INTEGER,
    refreshable   INTEGER NOT NULL DEFAULT 0,
    scope         TEXT,
    issuer        TEXT,
    error         TEXT,
    connected_by  TEXT,
    connected_at  INTEGER,
    refreshed_at  INTEGER,
    updated_at    INTEGER NOT NULL
  );
  `,
  // 4: optional project group, used to group projects in the sidebar.
  `
  ALTER TABLE projects ADD COLUMN group_name TEXT NOT NULL DEFAULT '';
  `,
  // 5: dashboard rollups of agent traffic (see services/auditStats.ts), filled from the
  // existing log, and indexes for the activity filters.
  `
  CREATE TABLE audit_stats_daily (
    day        INTEGER NOT NULL,
    project_id TEXT    NOT NULL,
    slug       TEXT    NOT NULL,
    agent      TEXT    NOT NULL,
    outcome    TEXT    NOT NULL,
    calls      INTEGER NOT NULL,
    last_ts    INTEGER NOT NULL,
    PRIMARY KEY (day, project_id, slug, agent, outcome)
  ) WITHOUT ROWID;
  CREATE TABLE audit_stats_hourly (
    hour       INTEGER NOT NULL,
    project_id TEXT    NOT NULL,
    outcome    TEXT    NOT NULL,
    calls      INTEGER NOT NULL,
    PRIMARY KEY (hour, project_id, outcome)
  ) WITHOUT ROWID;
  ${REBUILD_AUDIT_STATS_SQL}
  CREATE INDEX idx_audit_action ON audit_log(action, id);
  CREATE INDEX idx_audit_actor ON audit_log(actor_type, id);
  `,
  // 6: who created each project (they may delete it). Earlier projects get it from the
  // project.create audit entry when that is still in the log.
  `
  ALTER TABLE projects ADD COLUMN created_by TEXT;
  UPDATE projects SET created_by = (
    SELECT actor_id FROM audit_log
    WHERE action = 'project.create' AND actor_type = 'user' AND outcome = 'success' AND project_id = projects.id
    ORDER BY id LIMIT 1
  );
  `,
  // 7: requests blocked from the activity log (see services/blocklist.ts). One row is one
  // exact request: an HTTP method + path on a connection, or one tool of an MCP connection.
  `
  CREATE TABLE blocked_requests (
    id           TEXT PRIMARY KEY,
    project_id   TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    kind         TEXT NOT NULL,
    connection   TEXT NOT NULL,
    method       TEXT NOT NULL DEFAULT '',
    target       TEXT NOT NULL,
    created_by   TEXT,
    created_name TEXT,
    created_at   INTEGER NOT NULL,
    hits         INTEGER NOT NULL DEFAULT 0,
    last_hit_at  INTEGER,
    UNIQUE (project_id, kind, connection, method, target)
  );
  `,
  // 8: plain http:// with a credential now needs settings.allowInsecureHttp. Connections that
  // already use it get the flag, so they keep working and can still be edited as they are.
  // (Loopback URLs need no flag; setting it on them as well changes nothing.)
  `
  UPDATE connections
  SET config = CASE
    WHEN json_type(config, '$.settings') = 'object' THEN json_set(config, '$.settings.allowInsecureHttp', json('true'))
    ELSE json_set(config, '$.settings', json('{"allowInsecureHttp":true}'))
  END
  WHERE coalesce(json_extract(config, '$.auth.type'), 'none') <> 'none'
    AND (
      lower(url) LIKE 'http://%'
      OR lower(coalesce(json_extract(config, '$.auth.tokenUrl'), '')) LIKE 'http://%'
      OR lower(coalesce(json_extract(config, '$.auth.authorizationUrl'), '')) LIKE 'http://%'
      OR lower(coalesce(json_extract(config, '$.git.url'), '')) LIKE 'http://%'
    );
  `,
];
