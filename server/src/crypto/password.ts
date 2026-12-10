import { randomBytes, scrypt, timingSafeEqual, type ScryptOptions } from 'node:crypto';

/**
 * Password hashing with scrypt (built into Node, no native dependency).
 * Parameters follow OWASP guidance (N=2^15, r=8, p=3: 32 MiB, same cost as N=2^17 p=1).
 */
const N_LOG2 = 15;
const R = 8;
const P = 3;
const KEY_LEN = 64;

export function scryptAsync(secret: string | Buffer, salt: Buffer, keyLen: number, opts: ScryptOptions): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    scrypt(secret, salt, keyLen, opts, (err, key) => (err ? reject(err) : resolve(key)));
  });
}

function scryptOptions(nLog2: number, r: number, p: number): ScryptOptions {
  const N = 2 ** nLog2;
  return { N, r, p, maxmem: 256 * N * r + 32 * 1024 * 1024 };
}

export async function hashPassword(password: string): Promise<string> {
  const salt = randomBytes(16);
  const key = await scryptAsync(password.normalize('NFKC'), salt, KEY_LEN, scryptOptions(N_LOG2, R, P));
  return ['scrypt', N_LOG2, R, P, salt.toString('base64'), key.toString('base64')].join('$');
}

export async function verifyPassword(password: string, stored: string): Promise<boolean> {
  const parts = stored.split('$');
  if (parts.length !== 6 || parts[0] !== 'scrypt') return false;
  const [, nLog2, r, p, saltB64, keyB64] = parts as [string, string, string, string, string, string];
  const expected = Buffer.from(keyB64, 'base64');
  const key = await scryptAsync(
    password.normalize('NFKC'),
    Buffer.from(saltB64, 'base64'),
    expected.length,
    scryptOptions(Number(nLog2), Number(r), Number(p)),
  );
  return key.length === expected.length && timingSafeEqual(key, expected);
}

/** Precomputed hash used to keep login timing uniform when the user does not exist. */
let dummyHash: string | null = null;
export async function dummyVerify(password: string): Promise<void> {
  dummyHash ??= await hashPassword('keynest-dummy-password');
  await verifyPassword(password, dummyHash);
}

export function validatePasswordStrength(password: string): string | null {
  if (password.length < 12) return 'Password must be at least 12 characters long';
  if (password.length > 256) return 'Password is too long';
  return null;
}
