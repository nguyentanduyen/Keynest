/**
 * In-memory token bucket keyed by an arbitrary string (IP, token id, username).
 * Keynest runs as a single process, so in-memory state is sufficient.
 */
export class RateLimiter {
  private readonly buckets = new Map<string, { tokens: number; updated: number }>();
  private readonly refillPerMs: number;

  constructor(
    private readonly capacity: number,
    windowMs: number,
  ) {
    this.refillPerMs = capacity / windowMs;
  }

  /** Consumes one token; returns false when the bucket is empty. */
  take(key: string, capacity = this.capacity, refillPerMs = this.refillPerMs): boolean {
    const now = Date.now();
    const bucket = this.buckets.get(key) ?? { tokens: capacity, updated: now };
    // A clock that moves backwards (NTP step) must not drain the bucket.
    bucket.tokens = Math.min(capacity, bucket.tokens + Math.max(0, now - bucket.updated) * refillPerMs);
    bucket.updated = now;
    const allowed = bucket.tokens >= 1;
    if (allowed) bucket.tokens -= 1;
    this.buckets.set(key, bucket);
    if (this.buckets.size > 50_000) this.prune(now);
    return allowed;
  }

  private prune(now: number): void {
    for (const [key, bucket] of this.buckets) {
      if (now - bucket.updated > 3600_000) this.buckets.delete(key);
    }
  }
}
