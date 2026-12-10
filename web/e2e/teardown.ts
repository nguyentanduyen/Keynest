import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

/** Removes the throwaway Keynest data directories left by e2e/server.mjs. */
export default function teardown() {
  const state = path.join(path.dirname(fileURLToPath(import.meta.url)), '.state.json');
  fs.rmSync(state, { force: true });
  // The server is killed only after global teardown, so its own directory can still be
  // locked on Windows here; directories from earlier runs are removed instead.
  const tmp = os.tmpdir();
  for (const name of fs.readdirSync(tmp)) {
    if (!name.startsWith('keynest-e2e-')) continue;
    try {
      fs.rmSync(path.join(tmp, name), { recursive: true, force: true });
    } catch {
      // still in use by the running server; the next run removes it
    }
  }
}
