export interface IdempotencyStore {
  /**
   * Atomically claims `key` for `ttlSeconds`.
   * Returns `true` if newly acquired (first delivery), or `false` if already claimed (duplicate).
   */
  acquire(key: string, ttlSeconds: number): Promise<boolean> | boolean;
  /**
   * Releases a claimed key (used if the handler throws so retries can re-process).
   */
  release?(key: string): Promise<void> | void;
}

export interface MemoryIdempotencyStoreOptions {
  /** Maximum number of keys retained in memory before oldest entries are evicted (default: 10,000). */
  maxEntries?: number;
}

/**
 * Zero-dependency bounded in-memory TTL idempotency store suitable for single-instance servers,
 * local development, and automated tests. For multi-instance production deployments,
 * pass a Redis/Postgres/Upstash adapter implementing `IdempotencyStore`.
 */
export class MemoryIdempotencyStore implements IdempotencyStore {
  private readonly entries = new Map<string, number>();
  private readonly maxEntries: number;

  constructor(options: MemoryIdempotencyStoreOptions = {}) {
    this.maxEntries = Math.max(1, options.maxEntries ?? 10_000);
  }

  private pruneExpired(nowMs: number): void {
    for (const [k, expiresAt] of this.entries) {
      if (expiresAt <= nowMs) this.entries.delete(k);
    }
  }

  acquire(key: string, ttlSeconds: number): boolean {
    const now = Date.now();
    const existing = this.entries.get(key);
    if (existing !== undefined && existing > now) {
      return false;
    }
    if (existing !== undefined) {
      this.entries.delete(key);
    }

    if (this.entries.size >= this.maxEntries) {
      this.pruneExpired(now);
      while (this.entries.size >= this.maxEntries) {
        const oldestKey = this.entries.keys().next().value;
        if (oldestKey === undefined) break;
        this.entries.delete(oldestKey);
      }
    }

    this.entries.set(key, now + ttlSeconds * 1000);
    return true;
  }

  release(key: string): void {
    this.entries.delete(key);
  }

  size(): number {
    return this.entries.size;
  }

  clear(): void {
    this.entries.clear();
  }
}

export interface IdempotencyGuardOptions {
  store?: IdempotencyStore;
  /** How long processed event IDs remain locked in seconds (default: 86400 = 24h). */
  ttlSeconds?: number;
  /** If true (default), releases the key when `handler` throws so provider retries can succeed. */
  releaseOnError?: boolean;
}

export type IdempotencyRunResult<T> =
  | { duplicate: true; value?: undefined }
  | { duplicate: false; value: T };

export interface IdempotencyGuard {
  /**
   * Executes `handler` at most once per unique `key` across both sequential and concurrent deliveries.
   */
  run<T>(key: string, handler: () => Promise<T> | T): Promise<IdempotencyRunResult<T>>;
}

export function createIdempotencyGuard(options: IdempotencyGuardOptions = {}): IdempotencyGuard {
  const store = options.store ?? new MemoryIdempotencyStore();
  const ttlSeconds = options.ttlSeconds ?? 86_400;
  const releaseOnError = options.releaseOnError ?? true;

  return {
    async run<T>(key: string, handler: () => Promise<T> | T): Promise<IdempotencyRunResult<T>> {
      const acquired = await store.acquire(key, ttlSeconds);
      if (!acquired) {
        return { duplicate: true };
      }
      try {
        const value = await handler();
        return { duplicate: false, value };
      } catch (err) {
        if (releaseOnError && store.release) {
          await store.release(key);
        }
        throw err;
      }
    },
  };
}
