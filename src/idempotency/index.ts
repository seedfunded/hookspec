export type IdempotencyStatus = 'processing' | 'done';

export interface IdempotencyStore {
  /**
   * Atomically claims `key` for `ttlSeconds` (or `leaseSeconds` during two-phase processing).
   * Returns `true` if newly acquired (first delivery), or `false` if already claimed (duplicate).
   */
  acquire(key: string, ttlSeconds: number): Promise<boolean> | boolean;
  /**
   * Optional two-phase commit hook: promotes a processing lease to `done` for the full `ttlSeconds`
   * after the handler succeeds. If the process crashes mid-handler before `commit` runs, the short
   * `leaseSeconds` expires automatically so provider retries can recover the event.
   */
  commit?(key: string, ttlSeconds: number): Promise<void> | void;
  /**
   * Releases a claimed key (used if the handler throws so retries can re-process immediately).
   */
  release?(key: string): Promise<void> | void;
}

export interface MemoryIdempotencyStoreOptions {
  /** Maximum number of keys retained in memory before oldest entries are evicted (default: 10,000). */
  maxEntries?: number;
}

interface StoreEntry {
  expiresAt: number;
  status: IdempotencyStatus;
}

/**
 * Zero-dependency bounded in-memory TTL idempotency store with two-phase lease-then-commit support.
 * Suitable for single-instance servers, local development, and automated tests.
 * For multi-instance production deployments, pass a Redis/Postgres/Upstash `IdempotencyStore`.
 */
export class MemoryIdempotencyStore implements IdempotencyStore {
  private readonly entries = new Map<string, StoreEntry>();
  private readonly maxEntries: number;

  constructor(options: MemoryIdempotencyStoreOptions = {}) {
    this.maxEntries = Math.max(1, options.maxEntries ?? 10_000);
  }

  private pruneExpired(nowMs: number): void {
    for (const [k, entry] of this.entries) {
      if (entry.expiresAt <= nowMs) this.entries.delete(k);
    }
  }

  acquire(key: string, ttlSeconds: number): boolean {
    const now = Date.now();
    const existing = this.entries.get(key);
    if (existing !== undefined && existing.expiresAt > now) {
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

    this.entries.set(key, {
      expiresAt: now + ttlSeconds * 1000,
      status: 'processing',
    });
    return true;
  }

  commit(key: string, ttlSeconds: number): void {
    const now = Date.now();
    this.entries.set(key, {
      expiresAt: now + ttlSeconds * 1000,
      status: 'done',
    });
  }

  release(key: string): void {
    this.entries.delete(key);
  }

  getStatus(key: string): IdempotencyStatus | null {
    const entry = this.entries.get(key);
    if (!entry) return null;
    if (entry.expiresAt <= Date.now()) {
      this.entries.delete(key);
      return null;
    }
    return entry.status;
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
  /** How long completed event IDs remain locked in seconds (default: 86400 = 24h). */
  ttlSeconds?: number;
  /**
   * Short processing lease duration in seconds while `handler` is running (default: 30s).
   * Used when `store.commit` is implemented so a mid-handler crash/SIGKILL never silently
   * drops an event for the full 24h `ttlSeconds`.
   */
  leaseSeconds?: number;
  /** If true (default), releases the key when `handler` throws so provider retries can succeed. */
  releaseOnError?: boolean;
}

export type IdempotencyRunResult<T> =
  | { duplicate: true; value?: undefined }
  | { duplicate: false; value: T };

export interface IdempotencyGuard {
  /**
   * Executes `handler` at most once per unique `key` across sequential and concurrent deliveries,
   * using a short processing lease followed by a commit to `ttlSeconds` on completion.
   */
  run<T>(key: string, handler: () => Promise<T> | T): Promise<IdempotencyRunResult<T>>;
}

export function createIdempotencyGuard(options: IdempotencyGuardOptions = {}): IdempotencyGuard {
  const store = options.store ?? new MemoryIdempotencyStore();
  const ttlSeconds = options.ttlSeconds ?? 86_400;
  const leaseSeconds = Math.min(options.leaseSeconds ?? 30, ttlSeconds);
  const releaseOnError = options.releaseOnError ?? true;
  const supportsTwoPhase = typeof store.commit === 'function';

  return {
    async run<T>(key: string, handler: () => Promise<T> | T): Promise<IdempotencyRunResult<T>> {
      const acquired = await store.acquire(key, supportsTwoPhase ? leaseSeconds : ttlSeconds);
      if (!acquired) {
        return { duplicate: true };
      }
      try {
        const value = await handler();
        if (supportsTwoPhase && store.commit) {
          await store.commit(key, ttlSeconds);
        }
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
