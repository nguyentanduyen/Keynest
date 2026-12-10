import { randomBytes } from 'node:crypto';
import type { Config } from '../config.js';
import type { Store } from '../db/store.js';
import { decrypt, encrypt } from './aead.js';
import { scryptAsync } from './password.js';

/**
 * Holds the key-encryption key (KEK) in memory.
 *
 * - "file" mode (auto-unseal): the KEK is 32 random bytes supplied through a Docker
 *   secret / file (or, discouraged, an env var). Keynest unseals itself on boot.
 * - "passphrase" mode (manual unseal): the KEK is derived from an operator passphrase
 *   with scrypt; after every restart an admin must unseal from the web UI.
 *
 * The KEK only wraps per-project data keys (DEKs); it never encrypts secrets directly.
 */
export type UnsealMode = 'file' | 'passphrase';

const CHECK_PLAINTEXT = Buffer.from('keynest-kek-check-v1');
const CHECK_AAD = 'keynest:kek-check';
const KDF = { nLog2: 17, r: 8, p: 1 };

/** Associated data binding a wrapped project DEK to its project. */
export const dekAad = (projectId: string) => `keynest:dek:${projectId}`;

export class Keyring {
  private kek: Buffer | null = null;
  private readonly onSealListeners: Array<() => void> = [];

  constructor(
    private readonly store: Store,
    private readonly config: Config,
  ) {}

  get mode(): UnsealMode {
    return this.config.masterKey ? 'file' : 'passphrase';
  }

  get initialized(): boolean {
    return this.store.getMeta('kek.check') !== undefined;
  }

  get sealed(): boolean {
    return this.kek === null;
  }

  onSeal(listener: () => void): void {
    this.onSealListeners.push(listener);
  }

  /** File mode: load the key from config, initialising the vault on first boot. */
  autoUnseal(): void {
    if (!this.config.masterKey) throw new Error('No master key configured');
    const stored = this.store.getMeta('kek.source');
    if (stored && stored !== 'file') {
      throw new Error(
        'This vault was initialised with a passphrase, but a master key file is configured. Remove KEYNEST_MASTER_KEY_FILE / KEYNEST_MASTER_KEY to unseal with the passphrase.',
      );
    }
    const key = parseMasterKey(this.config.masterKey.value);
    if (!this.initialized) {
      this.store.tx(() => {
        this.store.setMeta('kek.source', 'file');
        this.store.setMeta('kek.check', encrypt(key, CHECK_PLAINTEXT, CHECK_AAD).toString('base64'));
      });
    } else {
      this.assertCheck(key, 'The configured master key does not match this vault');
    }
    this.kek = key;
  }

  /** Passphrase mode, first run: derive the KEK and record a verification blob. */
  async initWithPassphrase(passphrase: string): Promise<void> {
    if (this.mode !== 'passphrase') throw new Error('Vault uses a master key file');
    if (this.initialized) throw new Error('Vault already initialised');
    const salt = randomBytes(16);
    const key = await deriveKek(passphrase, salt);
    this.store.tx(() => {
      this.store.setMeta('kek.source', 'passphrase');
      this.store.setMeta('kek.salt', salt.toString('base64'));
      this.store.setMeta('kek.kdf', JSON.stringify(KDF));
      this.store.setMeta('kek.check', encrypt(key, CHECK_PLAINTEXT, CHECK_AAD).toString('base64'));
    });
    this.kek = key;
  }

  async unsealWithPassphrase(passphrase: string): Promise<void> {
    if (this.mode !== 'passphrase') throw new Error('Vault uses a master key file');
    if (!this.initialized) throw new Error('Vault not initialised');
    if (!this.sealed) return;
    const salt = Buffer.from(this.store.getMeta('kek.salt') ?? '', 'base64');
    const kdf = JSON.parse(this.store.getMeta('kek.kdf') ?? JSON.stringify(KDF)) as typeof KDF;
    const key = await deriveKek(passphrase, salt, kdf);
    this.assertCheck(key, 'Incorrect passphrase');
    this.kek = key;
  }

  seal(): void {
    if (this.kek) this.kek.fill(0);
    this.kek = null;
    for (const listener of this.onSealListeners) listener();
  }

  /**
   * Wraps a new DEK. First checks that the in-memory KEK is still the vault's KEK:
   * if the master key was changed offline (`keynest rekey`) while this process kept
   * running, wrapping with the stale key would make the new project unreadable, so
   * the vault seals itself instead and asks for a restart.
   */
  wrap(plaintext: Buffer, aad: string): Buffer {
    const kek = this.requireKek();
    if (!this.checkMatches(kek)) {
      this.seal();
      throw new Error('The master key was changed outside this process. Restart Keynest.');
    }
    return encrypt(kek, plaintext, aad);
  }

  unwrap(blob: Uint8Array, aad: string): Buffer {
    return decrypt(this.requireKek(), blob, aad);
  }

  /** Passphrase mode: re-derive the KEK from a new passphrase and re-wrap every project DEK. */
  async changePassphrase(current: string, next: string): Promise<void> {
    if (this.mode !== 'passphrase' || this.store.getMeta('kek.source') !== 'passphrase') {
      throw new Error('The vault does not use a passphrase');
    }
    this.requireKek();
    const kdf = JSON.parse(this.store.getMeta('kek.kdf') ?? JSON.stringify(KDF)) as typeof KDF;
    const currentKey = await deriveKek(current, Buffer.from(this.store.getMeta('kek.salt') ?? '', 'base64'), kdf);
    this.assertCheck(currentKey, 'Incorrect current passphrase');
    currentKey.fill(0);
    if (current === next) throw new Error('The new passphrase must be different');
    const salt = randomBytes(16);
    const newKey = await deriveKek(next, salt);
    this.rekeyTo(newKey, { 'kek.source': 'passphrase', 'kek.salt': salt.toString('base64'), 'kek.kdf': JSON.stringify(KDF) });
  }

  /** Offline maintenance (CLI): switch to a master key file. */
  rekeyToFile(newKey: Buffer): void {
    if (newKey.length !== 32) throw new Error('Master key must be 32 bytes');
    this.rekeyTo(Buffer.from(newKey), { 'kek.source': 'file', 'kek.salt': null, 'kek.kdf': null });
  }

  /** Offline maintenance (CLI): switch to (or change) a passphrase. */
  async rekeyToPassphrase(passphrase: string): Promise<void> {
    const salt = randomBytes(16);
    const newKey = await deriveKek(passphrase, salt);
    this.rekeyTo(newKey, { 'kek.source': 'passphrase', 'kek.salt': salt.toString('base64'), 'kek.kdf': JSON.stringify(KDF) });
  }

  /**
   * Re-wraps every project DEK under `newKey` and replaces the KEK metadata in one
   * transaction, then swaps the in-memory key. Secrets themselves are untouched
   * because they are encrypted with the DEKs, which do not change.
   */
  private rekeyTo(newKey: Buffer, meta: Record<string, string | null>): void {
    const oldKey = this.requireKek();
    const projects = this.store.all<{ id: string; dek_wrapped: Uint8Array }>('SELECT id, dek_wrapped FROM projects');
    this.store.tx(() => {
      for (const p of projects) {
        const dek = decrypt(oldKey, p.dek_wrapped, dekAad(p.id));
        this.store.run('UPDATE projects SET dek_wrapped = ?, kek_version = kek_version + 1 WHERE id = ?', encrypt(newKey, dek, dekAad(p.id)), p.id);
        dek.fill(0);
      }
      for (const [key, value] of Object.entries(meta)) {
        if (value === null) this.store.run('DELETE FROM meta WHERE key = ?', key);
        else this.store.setMeta(key, value);
      }
      this.store.setMeta('kek.check', encrypt(newKey, CHECK_PLAINTEXT, CHECK_AAD).toString('base64'));
    });
    oldKey.fill(0);
    this.kek = newKey;
  }

  private checkMatches(key: Buffer): boolean {
    try {
      return decrypt(key, Buffer.from(this.store.getMeta('kek.check') ?? '', 'base64'), CHECK_AAD).equals(CHECK_PLAINTEXT);
    } catch {
      return false;
    }
  }

  private requireKek(): Buffer {
    if (!this.kek) throw new SealedError();
    return this.kek;
  }

  private assertCheck(key: Buffer, message: string): void {
    if (!this.checkMatches(key)) throw new Error(message);
  }
}

export class SealedError extends Error {
  constructor() {
    super('Vault is sealed');
    this.name = 'SealedError';
  }
}

export function parseMasterKey(value: string): Buffer {
  const trimmed = value.trim();
  let key: Buffer;
  if (/^[0-9a-fA-F]{64}$/.test(trimmed)) {
    key = Buffer.from(trimmed, 'hex');
  } else {
    key = Buffer.from(trimmed.replace(/-/g, '+').replace(/_/g, '/'), 'base64');
  }
  if (key.length !== 32) {
    throw new Error('Master key must be 32 bytes encoded as base64 or hex (generate one with `keynest gen-key`)');
  }
  return key;
}

export function generateMasterKey(): string {
  return randomBytes(32).toString('base64');
}

async function deriveKek(passphrase: string, salt: Buffer, kdf = KDF): Promise<Buffer> {
  if (passphrase.length < 12) throw new Error('Passphrase must be at least 12 characters long');
  const N = 2 ** kdf.nLog2;
  return scryptAsync(passphrase.normalize('NFKC'), salt, 32, {
    N,
    r: kdf.r,
    p: kdf.p,
    maxmem: 256 * N * kdf.r + 32 * 1024 * 1024,
  });
}
