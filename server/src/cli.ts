import fs from 'node:fs';
import path from 'node:path';
import { loadConfig, type Config } from './config.js';
import { generateMasterKey, Keyring, parseMasterKey } from './crypto/keyring.js';
import { Store } from './db/store.js';
import { AuditLog } from './services/audit.js';

const HELP = `Usage: keynest <command> [options]

Commands:
  serve          Start the admin UI and agent proxy (default)
  gen-key        Print a new random 32-byte master key (base64) for KEYNEST_MASTER_KEY_FILE
  backup <file>  Write a consistent copy of the database to <file> (safe while Keynest runs).
                 The copy stays encrypted: keep the master key / passphrase to restore it.
  rekey          Re-wrap every project key under a new master key. STOP Keynest first.
                   --to file --new-key-file <path>          switch to (or rotate) a key file
                   --to passphrase --new-passphrase-file <path>
                 The current key comes from KEYNEST_MASTER_KEY_FILE / KEYNEST_MASTER_KEY
                 (file mode) or --passphrase-file <path> / KEYNEST_PASSPHRASE (passphrase mode).
  verify-audit   Verify the integrity of the audit log hash chain
  help           Show this help
`;

type Out = { write(text: string): unknown };

function option(args: string[], name: string): string | undefined {
  const i = args.indexOf(name);
  return i >= 0 ? args[i + 1] : undefined;
}

function readSecretFile(file: string): string {
  return fs.readFileSync(file, 'utf8').replace(/\r?\n$/, '');
}

export async function backup(config: Config, dest: string): Promise<string> {
  const target = path.resolve(dest);
  if (fs.existsSync(target)) throw new Error(`${target} already exists`);
  fs.mkdirSync(path.dirname(target), { recursive: true, mode: 0o700 });
  const store = new Store(config.dbPath);
  try {
    // VACUUM INTO produces a transactionally consistent, compacted copy even while
    // the server is writing (WAL mode).
    store.db.prepare('VACUUM INTO ?').run(target);
  } finally {
    store.close();
  }
  try {
    fs.chmodSync(target, 0o600);
  } catch {
    // Windows hosts; the container runs on Linux.
  }
  return target;
}

export async function rekey(config: Config, args: string[], env: NodeJS.ProcessEnv, out: Out): Promise<void> {
  const to = option(args, '--to');
  if (to !== 'file' && to !== 'passphrase') throw new Error('Specify --to file or --to passphrase');
  const store = new Store(config.dbPath);
  try {
    const source = store.getMeta('kek.source');
    if (!source) throw new Error('The vault has not been initialised yet');

    // Unlock with the current key.
    let keyring: Keyring;
    if (source === 'file') {
      if (!config.masterKey) throw new Error('The vault uses a key file: set KEYNEST_MASTER_KEY_FILE to the current key');
      keyring = new Keyring(store, config);
      keyring.autoUnseal();
    } else {
      const ppFile = option(args, '--passphrase-file');
      const passphrase = ppFile ? readSecretFile(ppFile) : env.KEYNEST_PASSPHRASE;
      if (!passphrase) throw new Error('The vault uses a passphrase: pass --passphrase-file or set KEYNEST_PASSPHRASE');
      keyring = new Keyring(store, { ...config, masterKey: null });
      await keyring.unsealWithPassphrase(passphrase);
    }

    // Re-wrap under the new key.
    if (to === 'file') {
      const keyFile = option(args, '--new-key-file');
      if (!keyFile) throw new Error('--new-key-file is required');
      keyring.rekeyToFile(parseMasterKey(readSecretFile(keyFile)));
      out.write(
        'Rekeyed to the new master key file.\n' +
          'Point KEYNEST_MASTER_KEY_FILE (or the keynest_master_key Docker secret) at the new file, then start Keynest.\n',
      );
    } else {
      const ppFile = option(args, '--new-passphrase-file');
      const next = ppFile ? readSecretFile(ppFile) : env.KEYNEST_NEW_PASSPHRASE;
      if (!next) throw new Error('Pass --new-passphrase-file or set KEYNEST_NEW_PASSPHRASE');
      await keyring.rekeyToPassphrase(next);
      out.write(
        'Rekeyed to the new passphrase.\n' +
          'Remove KEYNEST_MASTER_KEY_FILE / KEYNEST_MASTER_KEY (and the Docker secret) if set, start Keynest and unseal it from the web UI.\n',
      );
    }
    new AuditLog(store).record({ actorType: 'system', action: 'system.rekey', outcome: 'success', detail: { from: source, to } });
    keyring.seal();
  } finally {
    store.close();
  }
}

export async function runCli(args: string[], env: NodeJS.ProcessEnv = process.env, out: Out = process.stdout, err: Out = process.stderr): Promise<number> {
  const [command] = args;
  try {
    switch (command) {
      case 'gen-key':
        out.write(`${generateMasterKey()}\n`);
        return 0;
      case 'backup': {
        const dest = args[1];
        if (!dest) throw new Error('Usage: keynest backup <file>');
        const file = await backup(loadConfig(env), dest);
        out.write(`Backup written to ${file}\nIt is encrypted with the master key: store the key (or passphrase) separately from the backup.\n`);
        return 0;
      }
      case 'rekey':
        await rekey(loadConfig(env), args.slice(1), env, out);
        return 0;
      case 'verify-audit': {
        const store = new Store(loadConfig(env).dbPath);
        const result = await new AuditLog(store).verify().finally(() => store.close());
        out.write(
          (result.ok ? `Audit log OK (${result.checked} entries)\n` : `Audit log BROKEN at entry #${result.brokenAt} after ${result.checked} valid entries\n`) +
            (result.prunedThrough ? `Entries up to #${result.prunedThrough} were removed by retention.\n` : ''),
        );
        return result.ok ? 0 : 2;
      }
      case 'help':
      case '--help':
      case '-h':
        out.write(HELP);
        return 0;
      default:
        err.write(`Unknown command: ${command}\n\n${HELP}`);
        return 1;
    }
  } catch (e) {
    err.write(`Error: ${(e as Error).message}\n`);
    return 1;
  }
}
