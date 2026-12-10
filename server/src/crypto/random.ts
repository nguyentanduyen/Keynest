import { createHash, randomBytes, randomUUID, timingSafeEqual } from 'node:crypto';

export const AGENT_TOKEN_PREFIX = 'kn_';

export function newId(): string {
  return randomUUID();
}

export function randomToken(bytes = 32): string {
  return randomBytes(bytes).toString('base64url');
}

/** Agent tokens: `kn_` + 256 bits of randomness. Only the SHA-256 digest is stored. */
export function generateAgentToken(): string {
  return AGENT_TOKEN_PREFIX + randomToken(32);
}

export function sha256Hex(value: string | Buffer): string {
  return createHash('sha256').update(value).digest('hex');
}

export function safeEqual(a: string, b: string): boolean {
  const ab = Buffer.from(a, 'utf8');
  const bb = Buffer.from(b, 'utf8');
  if (ab.length !== bb.length) return false;
  return timingSafeEqual(ab, bb);
}
