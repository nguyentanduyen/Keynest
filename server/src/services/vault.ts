import { randomBytes } from 'node:crypto';
import { decrypt, encrypt } from '../crypto/aead.js';
import { dekAad, type Keyring } from '../crypto/keyring.js';
import { newId } from '../crypto/random.js';
import { toBuffer, type Store } from '../db/store.js';
import { badRequest, conflict, notFound } from '../util/errors.js';

export const SLUG_RE = /^[a-z0-9](?:[a-z0-9-]{0,30}[a-z0-9])?$/;
export const SECRET_NAME_RE = /^[A-Za-z][A-Za-z0-9_.-]{0,63}$/;
export const SECRET_TYPES = ['api_key', 'token', 'password', 'client_id', 'client_secret', 'certificate', 'other'] as const;
export type SecretType = (typeof SECRET_TYPES)[number];

export const MAX_GROUP_LENGTH = 60;

/** Trims and collapses whitespace in a group label; '' means ungrouped. */
function normalizeGroup(group: string | undefined): string {
  const value = (group ?? '').trim().replace(/\s+/g, ' ');
  if (value.length > MAX_GROUP_LENGTH) throw badRequest(`Project group must be at most ${MAX_GROUP_LENGTH} characters`);
  return value;
}

const MAX_SECRET_BYTES = 64 * 1024;
const KEEP_VERSIONS = 5;

export interface ProjectRow {
  id: string;
  slug: string;
  name: string;
  description: string;
  group_name: string;
  created_by: string | null;
  dek_wrapped: Uint8Array;
  kek_version: number;
  created_at: number;
  updated_at: number;
}

export interface ProjectDto {
  id: string;
  slug: string;
  name: string;
  description: string;
  /** Free-form group label for the sidebar; '' = ungrouped. */
  group: string;
  /** User id of the creator, who may delete the project; null if unknown. */
  createdBy: string | null;
  createdAt: number;
  updatedAt: number;
  counts?: { secrets: number; connections: number; tokens: number; blocked: number };
}

interface SecretRow {
  id: string;
  project_id: string;
  name: string;
  type: SecretType;
  description: string;
  current_version: number;
  hint: string;
  created_at: number;
  updated_at: number;
}

export interface SecretDto {
  id: string;
  name: string;
  type: SecretType;
  description: string;
  version: number;
  hint: string;
  createdAt: number;
  updatedAt: number;
}

export interface SecretVersionDto {
  version: number;
  createdAt: number;
  createdBy: string | null;
  current: boolean;
}

const projectDto = (p: ProjectRow): ProjectDto => ({
  id: p.id,
  slug: p.slug,
  name: p.name,
  description: p.description,
  group: p.group_name ?? '',
  createdBy: p.created_by ?? null,
  createdAt: p.created_at,
  updatedAt: p.updated_at,
});

const secretDto = (s: SecretRow): SecretDto => ({
  id: s.id,
  name: s.name,
  type: s.type,
  description: s.description,
  version: s.current_version,
  hint: s.hint,
  createdAt: s.created_at,
  updatedAt: s.updated_at,
});

const secretAad = (projectId: string, secretId: string, version: number) => `keynest:secret:${projectId}:${secretId}:${version}`;

/**
 * Secrets are write-only through the API: there is no method returning a plaintext
 * value to an HTTP caller. Plaintext is produced only by resolve*(), which the proxy
 * uses at request time.
 */
export class Vault {
  private readonly deks = new Map<string, Buffer>();

  constructor(
    private readonly store: Store,
    private readonly keyring: Keyring,
  ) {
    keyring.onSeal(() => this.clearCache());
  }

  clearCache(): void {
    for (const key of this.deks.values()) key.fill(0);
    this.deks.clear();
  }

  // ---------------------------------------------------------------- projects

  listProjects(): ProjectDto[] {
    const rows = this.store.all<ProjectRow & { secrets: number; connections: number; tokens: number; blocked: number }>(`
      SELECT p.*,
        (SELECT COUNT(*) FROM secrets s WHERE s.project_id = p.id) AS secrets,
        (SELECT COUNT(*) FROM connections c WHERE c.project_id = p.id) AS connections,
        (SELECT COUNT(*) FROM agent_tokens t WHERE t.project_id = p.id AND t.revoked_at IS NULL) AS tokens,
        (SELECT COUNT(*) FROM blocked_requests b WHERE b.project_id = p.id) AS blocked
      FROM projects p ORDER BY p.name COLLATE NOCASE`);
    return rows.map((r) => ({ ...projectDto(r), counts: { secrets: r.secrets, connections: r.connections, tokens: r.tokens, blocked: r.blocked } }));
  }

  getProjectRow(id: string): ProjectRow {
    const row = this.store.get<ProjectRow>('SELECT * FROM projects WHERE id = ?', id);
    if (!row) throw notFound('Project not found');
    return row;
  }

  findProjectBySlug(slug: string): ProjectRow | undefined {
    return this.store.get<ProjectRow>('SELECT * FROM projects WHERE slug = ?', slug);
  }

  getProject(id: string): ProjectDto {
    return projectDto(this.getProjectRow(id));
  }

  createProject(input: { name: string; slug: string; description?: string; group?: string }, createdBy: string | null = null): ProjectDto {
    const name = input.name.trim();
    if (!name || name.length > 100) throw badRequest('Project name must be 1-100 characters');
    if (!SLUG_RE.test(input.slug)) throw badRequest('Slug must be 1-32 lowercase letters, digits or dashes');
    if (this.findProjectBySlug(input.slug)) throw conflict('A project with this slug already exists');
    const group = normalizeGroup(input.group);
    const id = newId();
    const dek = randomBytes(32);
    const wrapped = this.keyring.wrap(dek, dekAad(id));
    const now = Date.now();
    this.store.run(
      'INSERT INTO projects (id, slug, name, description, group_name, created_by, dek_wrapped, kek_version, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?, ?)',
      id,
      input.slug,
      name,
      (input.description ?? '').slice(0, 1000),
      group,
      createdBy,
      wrapped,
      now,
      now,
    );
    this.deks.set(id, dek);
    return this.getProject(id);
  }

  updateProject(id: string, input: { name?: string; description?: string; group?: string }): ProjectDto {
    const project = this.getProjectRow(id);
    const name = input.name?.trim() ?? project.name;
    if (!name || name.length > 100) throw badRequest('Project name must be 1-100 characters');
    const group = input.group === undefined ? project.group_name : normalizeGroup(input.group);
    this.store.run(
      'UPDATE projects SET name = ?, description = ?, group_name = ?, updated_at = ? WHERE id = ?',
      name,
      (input.description ?? project.description).slice(0, 1000),
      group,
      Date.now(),
      id,
    );
    return this.getProject(id);
  }

  deleteProject(id: string): void {
    this.getProjectRow(id);
    this.store.run('DELETE FROM projects WHERE id = ?', id);
    this.deks.get(id)?.fill(0);
    this.deks.delete(id);
  }

  private dek(projectId: string): Buffer {
    const cached = this.deks.get(projectId);
    if (cached) return cached;
    const project = this.getProjectRow(projectId);
    const dek = this.keyring.unwrap(project.dek_wrapped, dekAad(projectId));
    this.deks.set(projectId, dek);
    return dek;
  }

  /** Encrypts other per-project data (e.g. OAuth grants) with the project's data key. */
  sealData(projectId: string, aad: string, value: string): Buffer {
    return encrypt(this.dek(projectId), Buffer.from(value, 'utf8'), aad);
  }

  openData(projectId: string, aad: string, blob: Uint8Array): string {
    return decrypt(this.dek(projectId), blob, aad).toString('utf8');
  }

  // ----------------------------------------------------------------- secrets

  listSecrets(projectId: string): SecretDto[] {
    this.getProjectRow(projectId);
    return this.store
      .all<SecretRow>('SELECT * FROM secrets WHERE project_id = ? ORDER BY name COLLATE NOCASE', projectId)
      .map(secretDto);
  }

  secretNames(projectId: string): Set<string> {
    return new Set(this.store.all<{ name: string }>('SELECT name FROM secrets WHERE project_id = ?', projectId).map((r) => r.name));
  }

  getSecret(projectId: string, secretId: string): SecretDto {
    return secretDto(this.secretRow(projectId, secretId));
  }

  private secretRow(projectId: string, secretId: string): SecretRow {
    const row = this.store.get<SecretRow>('SELECT * FROM secrets WHERE id = ? AND project_id = ?', secretId, projectId);
    if (!row) throw notFound('Secret not found');
    return row;
  }

  createSecret(
    projectId: string,
    input: { name: string; type: string; description?: string; value: string },
    userId: string | null,
  ): SecretDto {
    this.getProjectRow(projectId);
    if (!SECRET_NAME_RE.test(input.name)) {
      throw badRequest('Secret name must start with a letter and contain only letters, digits, "_", "." or "-" (max 64)');
    }
    const type = parseType(input.type);
    const value = normalizeValue(input.value, type);
    if (this.store.get('SELECT 1 FROM secrets WHERE project_id = ? AND name = ?', projectId, input.name)) {
      throw conflict('A secret with this name already exists in the project');
    }
    const id = newId();
    const now = Date.now();
    this.store.tx(() => {
      this.store.run(
        'INSERT INTO secrets (id, project_id, name, type, description, current_version, hint, created_at, updated_at) VALUES (?, ?, ?, ?, ?, 1, ?, ?, ?)',
        id,
        projectId,
        input.name,
        type,
        (input.description ?? '').slice(0, 500),
        hintFor(value, type),
        now,
        now,
      );
      this.insertVersion(projectId, id, 1, value, userId);
    });
    return this.getSecret(projectId, id);
  }

  rotateSecret(projectId: string, secretId: string, rawValue: string, userId: string | null): SecretDto {
    const row = this.secretRow(projectId, secretId);
    return this.writeNewVersion(projectId, row, normalizeValue(rawValue, row.type), userId);
  }

  /** Version history (metadata only; values are never returned). */
  listVersions(projectId: string, secretId: string): SecretVersionDto[] {
    const row = this.secretRow(projectId, secretId);
    return this.store
      .all<{ version: number; created_at: number; username: string | null }>(
        `SELECT v.version, v.created_at, u.username FROM secret_versions v
         LEFT JOIN users u ON u.id = v.created_by
         WHERE v.secret_id = ? ORDER BY v.version DESC`,
        secretId,
      )
      .map((v) => ({ version: v.version, createdAt: v.created_at, createdBy: v.username, current: v.version === row.current_version }));
  }

  /**
   * Restores an older value by writing it as a new version, so history stays
   * append-only and the audit trail shows the rollback.
   */
  rollbackSecret(projectId: string, secretId: string, version: number, userId: string | null): SecretDto {
    const row = this.secretRow(projectId, secretId);
    if (version === row.current_version) throw badRequest('That version is already current');
    const old = this.store.get<{ ciphertext: Uint8Array }>('SELECT ciphertext FROM secret_versions WHERE secret_id = ? AND version = ?', secretId, version);
    if (!old) throw notFound('Version not found (only the last 5 versions are kept)');
    const plain = decrypt(this.dek(projectId), toBuffer(old.ciphertext), secretAad(projectId, secretId, version));
    try {
      return this.writeNewVersion(projectId, row, plain.toString('utf8'), userId);
    } finally {
      plain.fill(0);
    }
  }

  private writeNewVersion(projectId: string, row: SecretRow, value: string, userId: string | null): SecretDto {
    const secretId = row.id;
    const version = row.current_version + 1;
    this.store.tx(() => {
      this.insertVersion(projectId, secretId, version, value, userId);
      this.store.run(
        'UPDATE secrets SET current_version = ?, hint = ?, updated_at = ? WHERE id = ?',
        version,
        hintFor(value, row.type),
        Date.now(),
        secretId,
      );
      this.store.run('DELETE FROM secret_versions WHERE secret_id = ? AND version <= ?', secretId, version - KEEP_VERSIONS);
    });
    return this.getSecret(projectId, secretId);
  }

  updateSecretMeta(projectId: string, secretId: string, input: { description?: string }): SecretDto {
    const row = this.secretRow(projectId, secretId);
    this.store.run(
      'UPDATE secrets SET description = ?, updated_at = ? WHERE id = ?',
      (input.description ?? row.description).slice(0, 500),
      Date.now(),
      secretId,
    );
    return this.getSecret(projectId, secretId);
  }

  deleteSecret(projectId: string, secretId: string): SecretDto {
    const row = this.secretRow(projectId, secretId);
    this.store.run('DELETE FROM secrets WHERE id = ?', secretId);
    return secretDto(row);
  }

  private insertVersion(projectId: string, secretId: string, version: number, value: string, userId: string | null): void {
    const ciphertext = encrypt(this.dek(projectId), Buffer.from(value, 'utf8'), secretAad(projectId, secretId, version));
    this.store.run(
      'INSERT INTO secret_versions (secret_id, version, ciphertext, created_at, created_by) VALUES (?, ?, ?, ?, ?)',
      secretId,
      version,
      ciphertext,
      Date.now(),
      userId,
    );
  }

  /** Decrypts the current value of the named secrets. For proxy use only. */
  resolve(projectId: string, names: Iterable<string>): Map<string, string> {
    const out = new Map<string, string>();
    for (const name of new Set(names)) {
      const row = this.store.get<{ id: string; current_version: number; ciphertext: Uint8Array }>(
        `SELECT s.id, s.current_version, v.ciphertext FROM secrets s
         JOIN secret_versions v ON v.secret_id = s.id AND v.version = s.current_version
         WHERE s.project_id = ? AND s.name = ?`,
        projectId,
        name,
      );
      if (!row) throw new MissingSecretError(name);
      const plain = decrypt(this.dek(projectId), toBuffer(row.ciphertext), secretAad(projectId, row.id, row.current_version));
      out.set(name, plain.toString('utf8'));
      plain.fill(0);
    }
    return out;
  }
}

export class MissingSecretError extends Error {
  constructor(readonly secretName: string) {
    super(`Secret "${secretName}" referenced by the connection does not exist`);
    this.name = 'MissingSecretError';
  }
}

function parseType(type: string): SecretType {
  if (!(SECRET_TYPES as readonly string[]).includes(type)) throw badRequest(`Secret type must be one of: ${SECRET_TYPES.join(', ')}`);
  return type as SecretType;
}

function normalizeValue(value: unknown, type: SecretType): string {
  if (typeof value !== 'string') throw badRequest('Secret value must be a string');
  const normalized = type === 'certificate' ? value : value.trim();
  if (!normalized) throw badRequest('Secret value must not be empty');
  if (Buffer.byteLength(normalized, 'utf8') > MAX_SECRET_BYTES) throw badRequest('Secret value is too large (max 64 KiB)');
  return normalized;
}

/** A short, non-sensitive hint so admins can tell values apart. Never for passwords. */
function hintFor(value: string, type: SecretType): string {
  if (type === 'password' || type === 'certificate' || value.length < 20) return '';
  return `…${value.slice(-4)}`;
}
