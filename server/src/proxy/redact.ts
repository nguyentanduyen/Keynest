/**
 * Removes known secret values (and common encodings of them) from anything returned
 * to an agent. This is a second line of defence: the primary guarantee is that
 * secrets are only ever placed in requests to the admin-configured upstream.
 */
export const REDACTED = '[REDACTED by Keynest]';
const MIN_LENGTH = 6;

export class Redactor {
  private readonly needles: string[];
  private readonly needleBuffers: Buffer[];

  constructor(values: Iterable<string>) {
    const set = new Set<string>();
    for (const value of values) {
      if (!value || value.length < MIN_LENGTH) continue;
      for (const v of encodings(value)) set.add(v);
    }
    // Longest first so a longer encoding is replaced before a substring of it.
    this.needles = [...set].filter((n) => n.length >= MIN_LENGTH).sort((a, b) => b.length - a.length);
    this.needleBuffers = this.needles.map((n) => Buffer.from(n, 'utf8'));
  }

  get empty(): boolean {
    return this.needles.length === 0;
  }

  string(input: string): string {
    let out = input;
    for (const needle of this.needles) {
      if (out.includes(needle)) out = out.split(needle).join(REDACTED);
    }
    return out;
  }

  buffer(input: Buffer): Buffer {
    let out = input;
    const replacement = Buffer.from(REDACTED, 'utf8');
    for (const needle of this.needleBuffers) {
      let idx = out.indexOf(needle);
      if (idx === -1) continue;
      const parts: Buffer[] = [];
      let start = 0;
      while (idx !== -1) {
        parts.push(out.subarray(start, idx), replacement);
        start = idx + needle.length;
        idx = out.indexOf(needle, start);
      }
      parts.push(out.subarray(start));
      out = Buffer.concat(parts);
    }
    return out;
  }

  /** Deep-redacts strings inside a JSON-like value (keys included). */
  json<T>(value: T): T {
    if (this.empty) return value;
    const walk = (v: unknown): unknown => {
      if (typeof v === 'string') return this.string(v);
      if (Array.isArray(v)) return v.map(walk);
      if (v && typeof v === 'object') {
        const out: Record<string, unknown> = {};
        for (const [k, inner] of Object.entries(v)) out[this.string(k)] = walk(inner);
        return out;
      }
      return v;
    };
    return walk(value) as T;
  }
}

/**
 * The value plus the encodings an upstream might reflect it in: URL (upper and
 * lower case escapes, form style), JSON-escaped, hex, case-folded, and base64 /
 * base64url at every byte alignment, so a secret embedded in a larger base64
 * blob (e.g. an echoed JSON document) is still caught.
 */
export function encodings(value: string): string[] {
  const out = new Set<string>([value]);
  const bytes = Buffer.from(value, 'utf8');
  const url = encodeURIComponent(value);
  out.add(url);
  out.add(url.replace(/%[0-9A-F]{2}/g, (m) => m.toLowerCase()));
  out.add(url.replace(/%20/g, '+'));
  out.add(new URLSearchParams({ v: value }).toString().slice(2)); // application/x-www-form-urlencoded
  out.add(JSON.stringify(value).slice(1, -1));
  out.add(bytes.toString('hex'));
  out.add(bytes.toString('hex').toUpperCase());
  if (/[a-z]/i.test(value)) {
    out.add(value.toUpperCase());
    out.add(value.toLowerCase());
  }
  for (const variant of ['base64', 'base64url'] as const) {
    out.add(bytes.toString(variant));
    out.add(bytes.toString(variant).replace(/=+$/, ''));
    if (bytes.length < 12) continue; // shifted cores of short values would be too short to be specific
    for (const shift of [0, 1, 2]) {
      const shifted = Buffer.concat([Buffer.alloc(shift), bytes]).toString(variant);
      // Keep only the 4-char groups made entirely of secret bytes.
      const fullGroups = Math.floor((shift + bytes.length) / 3);
      const core = shifted.slice(shift ? 4 : 0, fullGroups * 4);
      if (core.length >= 12) out.add(core);
    }
  }
  return [...out].filter((n) => n.length >= MIN_LENGTH);
}
