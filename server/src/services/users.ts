import type { Config } from '../config.js';
import type { Keyring } from '../crypto/keyring.js';
import { dummyVerify, hashPassword, validatePasswordStrength, verifyPassword } from '../crypto/password.js';
import { newId, randomToken, sha256Hex } from '../crypto/random.js';
import { generateTotpSecret, totpUri, verifyTotp } from '../crypto/totp.js';
import { toBuffer, type Store } from '../db/store.js';
import { badRequest, conflict, HttpError, notFound } from '../util/errors.js';

const USERNAME_RE = /^[A-Za-z0-9][A-Za-z0-9_.@-]{2,63}$/;

/**
 * owner: everything, including users and the vault.
 * admin: manages secrets, connections and tokens of the projects it can access.
 * viewer: read-only access to the projects it can access.
 */
export const ROLES = ['owner', 'admin', 'viewer'] as const;
export type Role = (typeof ROLES)[number];

/** Which projects a user may see: null = all (always for owners). */
export interface UserAccess {
  role: Role;
  projects: string[] | null;
}
const MAX_FAILED_LOGINS = 5;
const LOCK_MS = 15 * 60_000;

interface UserRow {
  id: string;
  username: string;
  password_hash: string;
  totp_secret: Uint8Array | null;
  totp_enabled: number;
  totp_last_step: number;
  failed_logins: number;
  locked_until: number;
  last_login_at: number | null;
  created_at: number;
  updated_at: number;
  role: Role;
  projects: string | null;
}

export interface UserDto extends UserAccess {
  id: string;
  username: string;
  totpEnabled: boolean;
  lastLoginAt: number | null;
  createdAt: number;
}

export interface SessionInfo {
  user: UserDto;
  csrfToken: string;
  expiresAt: number;
}

const toDto = (u: UserRow): UserDto => ({
  id: u.id,
  username: u.username,
  role: ROLES.includes(u.role) ? u.role : 'viewer',
  projects: u.role === 'owner' || !u.projects ? null : (JSON.parse(u.projects) as string[]),
  totpEnabled: u.totp_enabled === 1,
  lastLoginAt: u.last_login_at,
  createdAt: u.created_at,
});

const totpAad = (userId: string) => `keynest:totp:${userId}`;

export type LoginResult = { status: 'ok'; sessionToken: string; session: SessionInfo } | { status: 'mfa_required' };

export class UserService {
  constructor(
    private readonly store: Store,
    private readonly keyring: Keyring,
    private readonly config: Config,
  ) {}

  count(): number {
    return this.store.get<{ n: number }>('SELECT COUNT(*) AS n FROM users')!.n;
  }

  list(): UserDto[] {
    return this.store.all<UserRow>('SELECT * FROM users ORDER BY username').map(toDto);
  }

  get(id: string): UserDto {
    return toDto(this.row(id));
  }

  private row(id: string): UserRow {
    const row = this.store.get<UserRow>('SELECT * FROM users WHERE id = ?', id);
    if (!row) throw notFound('User not found');
    return row;
  }

  /** Throws if the username/password would be rejected by create(). */
  validateNew(username: string, password: string): void {
    if (!USERNAME_RE.test(username)) throw badRequest('Username must be 3-64 characters: letters, digits, "_", ".", "@" or "-"');
    const weak = validatePasswordStrength(password);
    if (weak) throw badRequest(weak);
    if (this.store.get('SELECT 1 FROM users WHERE username = ?', username)) throw conflict('Username already exists');
  }

  async create(username: string, password: string, access: UserAccess = { role: 'owner', projects: null }): Promise<UserDto> {
    this.validateNew(username, password);
    const id = newId();
    const now = Date.now();
    this.store.run(
      'INSERT INTO users (id, username, password_hash, role, projects, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?)',
      id,
      username,
      await hashPassword(password),
      access.role,
      this.encodeProjects(access),
      now,
      now,
    );
    return this.get(id);
  }

  /** Changes a user's role / project scope. The last owner can never be demoted. */
  updateAccess(id: string, access: Partial<UserAccess>, actingUserId: string): UserDto {
    const row = this.row(id);
    const current = toDto(row);
    const next: UserAccess = { role: access.role ?? current.role, projects: access.projects !== undefined ? access.projects : current.projects };
    if (id === actingUserId && next.role !== current.role) throw badRequest('You cannot change your own role');
    if (current.role === 'owner' && next.role !== 'owner' && this.ownerCount() <= 1) throw badRequest('Keynest needs at least one owner');
    this.store.run('UPDATE users SET role = ?, projects = ?, updated_at = ? WHERE id = ?', next.role, this.encodeProjects(next), Date.now(), id);
    return this.get(id);
  }

  delete(id: string, actingUserId: string): UserDto {
    if (id === actingUserId) throw badRequest('You cannot delete your own account');
    const row = this.row(id);
    if (row.role === 'owner' && this.ownerCount() <= 1) throw badRequest('Keynest needs at least one owner');
    this.store.run('DELETE FROM users WHERE id = ?', id);
    return toDto(row);
  }

  private ownerCount(): number {
    return this.store.get<{ n: number }>("SELECT COUNT(*) AS n FROM users WHERE role = 'owner'")!.n;
  }

  private encodeProjects(access: UserAccess): string | null {
    if (access.role === 'owner' || access.projects === null) return null;
    return JSON.stringify([...new Set(access.projects)].slice(0, 500));
  }

  async login(username: string, password: string, totp: string | undefined, meta: { ip: string; userAgent: string }): Promise<LoginResult> {
    const row = this.store.get<UserRow>('SELECT * FROM users WHERE username = ?', username);
    const now = Date.now();
    if (!row) {
      await dummyVerify(password);
      throw new HttpError(401, 'Invalid username or password', 'invalid_credentials');
    }
    if (row.locked_until > now) {
      throw new HttpError(423, 'Account temporarily locked after too many failed attempts. Try again later.', 'locked');
    }
    if (!(await verifyPassword(password, row.password_hash))) {
      this.registerFailure(row);
      throw new HttpError(401, 'Invalid username or password', 'invalid_credentials');
    }
    if (row.totp_enabled) {
      if (!totp) return { status: 'mfa_required' };
      const step = verifyTotp(this.decryptTotp(row), totp.trim(), row.totp_last_step);
      if (step === null) {
        this.registerFailure(row);
        throw new HttpError(401, 'Invalid authentication code', 'invalid_totp');
      }
      this.store.run('UPDATE users SET totp_last_step = ? WHERE id = ?', step, row.id);
    }
    this.store.run('UPDATE users SET failed_logins = 0, locked_until = 0, last_login_at = ? WHERE id = ?', now, row.id);
    const sessionToken = randomToken(32);
    const csrfToken = randomToken(24);
    const expiresAt = now + this.config.sessionTtlMs;
    this.store.run(
      'INSERT INTO sessions (token_hash, user_id, csrf_token, ip, user_agent, created_at, last_seen_at, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)',
      sha256Hex(sessionToken),
      row.id,
      csrfToken,
      meta.ip,
      meta.userAgent.slice(0, 300),
      now,
      now,
      expiresAt,
    );
    return { status: 'ok', sessionToken, session: { user: this.get(row.id), csrfToken, expiresAt } };
  }

  private registerFailure(row: UserRow): void {
    const failures = row.failed_logins + 1;
    const lockedUntil = failures >= MAX_FAILED_LOGINS ? Date.now() + LOCK_MS : 0;
    this.store.run('UPDATE users SET failed_logins = ?, locked_until = ? WHERE id = ?', lockedUntil ? 0 : failures, lockedUntil, row.id);
  }

  /** Validates a session cookie, enforcing both absolute and idle expiry. */
  session(token: string | undefined): SessionInfo | null {
    if (!token || token.length > 100) return null;
    const hash = sha256Hex(token);
    const row = this.store.get<{ user_id: string; csrf_token: string; last_seen_at: number; expires_at: number }>(
      'SELECT user_id, csrf_token, last_seen_at, expires_at FROM sessions WHERE token_hash = ?',
      hash,
    );
    if (!row) return null;
    const now = Date.now();
    if (row.expires_at <= now || now - row.last_seen_at > this.config.sessionIdleMs) {
      this.store.run('DELETE FROM sessions WHERE token_hash = ?', hash);
      return null;
    }
    if (now - row.last_seen_at > 30_000) this.store.run('UPDATE sessions SET last_seen_at = ? WHERE token_hash = ?', now, hash);
    const user = this.store.get<UserRow>('SELECT * FROM users WHERE id = ?', row.user_id);
    if (!user) return null;
    return { user: toDto(user), csrfToken: row.csrf_token, expiresAt: row.expires_at };
  }

  logout(token: string | undefined): void {
    if (token) this.store.run('DELETE FROM sessions WHERE token_hash = ?', sha256Hex(token));
  }

  purgeExpiredSessions(): void {
    const now = Date.now();
    this.store.run('DELETE FROM sessions WHERE expires_at <= ? OR last_seen_at <= ?', now, now - this.config.sessionIdleMs);
  }

  async changePassword(userId: string, current: string, next: string, keepSessionToken: string | undefined): Promise<void> {
    const row = this.row(userId);
    if (!(await verifyPassword(current, row.password_hash))) throw new HttpError(400, 'Current password is incorrect', 'invalid_credentials');
    const weak = validatePasswordStrength(next);
    if (weak) throw badRequest(weak);
    this.store.run('UPDATE users SET password_hash = ?, updated_at = ? WHERE id = ?', await hashPassword(next), Date.now(), userId);
    // Sign out every other session of this user.
    this.store.run('DELETE FROM sessions WHERE user_id = ? AND token_hash != ?', userId, keepSessionToken ? sha256Hex(keepSessionToken) : '');
  }

  /** Starts TOTP enrolment: stores a pending secret (encrypted with the KEK). */
  beginTotp(userId: string): { secret: string; uri: string } {
    const row = this.row(userId);
    if (row.totp_enabled) throw badRequest('Two-factor authentication is already enabled');
    const secret = generateTotpSecret();
    this.store.run(
      'UPDATE users SET totp_secret = ?, totp_last_step = 0, updated_at = ? WHERE id = ?',
      this.keyring.wrap(Buffer.from(secret), totpAad(userId)),
      Date.now(),
      userId,
    );
    return { secret, uri: totpUri(secret, row.username) };
  }

  enableTotp(userId: string, code: string): void {
    const row = this.row(userId);
    if (row.totp_enabled) throw badRequest('Two-factor authentication is already enabled');
    if (!row.totp_secret) throw badRequest('Start enrolment first');
    const step = verifyTotp(this.decryptTotp(row), code.trim(), 0);
    if (step === null) throw badRequest('Invalid authentication code');
    this.store.run('UPDATE users SET totp_enabled = 1, totp_last_step = ?, updated_at = ? WHERE id = ?', step, Date.now(), userId);
  }

  async disableTotp(userId: string, password: string): Promise<void> {
    const row = this.row(userId);
    if (!(await verifyPassword(password, row.password_hash))) throw new HttpError(400, 'Password is incorrect', 'invalid_credentials');
    this.store.run('UPDATE users SET totp_enabled = 0, totp_secret = NULL, totp_last_step = 0, updated_at = ? WHERE id = ?', Date.now(), userId);
  }

  private decryptTotp(row: UserRow): string {
    if (!row.totp_secret) throw new Error('TOTP secret missing');
    return this.keyring.unwrap(toBuffer(row.totp_secret), totpAad(row.id)).toString('utf8');
  }
}
