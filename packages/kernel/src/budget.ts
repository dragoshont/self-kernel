import { CancelledError, KernelError, TimeoutError } from "./errors.js";

/**
 * Canonical failure types live in `errors.ts`. They are re-exported here so
 * callers of the budget API can catch them without a second import, and so
 * `instanceof` works across the kernel (one class, not two lookalikes).
 */
export { CancelledError, TimeoutError };

export class BudgetExceededError extends KernelError {
  constructor(message: string, details?: unknown) {
    super("E_BUDGET_EXCEEDED", message, { details, retryable: true });
    this.name = "BudgetExceededError";
  }
}

export function withTimeout<T>(
  promise: Promise<T>,
  timeoutMs: number,
  signal?: AbortSignal,
  label = "operation",
): Promise<T> {
  if (!Number.isFinite(timeoutMs) || timeoutMs < 0) {
    throw new RangeError(`timeoutMs must be a finite number >= 0, got ${timeoutMs}`);
  }
  return new Promise<T>((resolve, reject) => {
    let settled = false;
    const timer =
      timeoutMs === Number.POSITIVE_INFINITY
        ? undefined
        : setTimeout(() => {
            cleanup();
            reject(new TimeoutError(`${label} exceeded ${timeoutMs}ms`));
          }, timeoutMs);
    timer?.unref();
    const onAbort = (): void => {
      cleanup();
      const reason = signal?.reason as { code?: unknown } | undefined;
      if (reason?.code === "E_TIMEOUT") {
        reject(signal?.reason as Error);
      } else {
        reject(new CancelledError(`${label} was cancelled`));
      }
    };
    const cleanup = (): void => {
      if (settled) return;
      settled = true;
      if (timer !== undefined) clearTimeout(timer);
      signal?.removeEventListener("abort", onAbort);
    };
    if (signal) {
      if (signal.aborted) {
        onAbort();
        return;
      }
      signal.addEventListener("abort", onAbort, { once: true });
    }
    promise.then(
      (value) => {
        cleanup();
        resolve(value);
      },
      (error: unknown) => {
        cleanup();
        reject(error);
      },
    );
  });
}

type Release = () => void;

interface Waiter {
  resolve: (release: Release) => void;
  reject: (error: Error) => void;
  signal?: AbortSignal;
  onAbort: () => void;
  settled: boolean;
}

/** FIFO counting semaphore. */
export class Semaphore {
  readonly limit: number;
  readonly maxQueued: number;
  #inUse = 0;
  #queue: Waiter[] = [];

  constructor(limit: number, maxQueued = Number.POSITIVE_INFINITY) {
    if (!Number.isInteger(limit) || limit < 1) {
      throw new RangeError(`limit must be an integer >= 1, got ${limit}`);
    }
    if (
      maxQueued !== Number.POSITIVE_INFINITY &&
      (!Number.isInteger(maxQueued) || maxQueued < 0)
    ) {
      throw new RangeError(`maxQueued must be a non-negative integer or Infinity`);
    }
    this.limit = limit;
    this.maxQueued = maxQueued;
  }

  get inUse(): number {
    return this.#inUse;
  }

  get waiting(): number {
    return this.#queue.length;
  }

  acquire(signal?: AbortSignal): Promise<Release> {
    if (signal?.aborted) {
      return Promise.reject(new CancelledError("acquire was cancelled before a slot was free"));
    }
    if (this.#queue.length === 0 && this.#inUse < this.limit) {
      this.#inUse += 1;
      return Promise.resolve(this.#makeRelease());
    }
    if (this.#queue.length >= this.maxQueued) {
      return Promise.reject(
        new BudgetExceededError(`semaphore queue limit ${this.maxQueued} exceeded`),
      );
    }
    return new Promise<Release>((resolve, reject) => {
      const waiter: Waiter = {
        resolve,
        reject,
        signal,
        onAbort: () => {},
        settled: false,
      };
      waiter.onAbort = (): void => {
        if (waiter.settled) return;
        waiter.settled = true;
        signal?.removeEventListener("abort", waiter.onAbort);
        const index = this.#queue.indexOf(waiter);
        if (index >= 0) this.#queue.splice(index, 1);
        reject(new CancelledError("acquire was cancelled while queued"));
      };
      signal?.addEventListener("abort", waiter.onAbort, { once: true });
      this.#queue.push(waiter);
    });
  }

  #makeRelease(): Release {
    let done = false;
    return () => {
      if (done) return;
      done = true;
      const next = this.#queue.shift();
      if (next) {
        if (!next.settled) {
          next.settled = true;
          next.signal?.removeEventListener("abort", next.onAbort);
          next.resolve(this.#makeRelease()); // slot handed off; #inUse unchanged
        }
        return;
      }
      this.#inUse -= 1;
    };
  }
}

/** Continuously refilling token bucket, capped at capacity. */
export class TokenBucket {
  readonly capacity: number;
  readonly refillPerSecond: number;
  #tokens: number;
  #lastRefill: number;
  #now: () => number;

  constructor(options: { capacity: number; refillPerSecond: number; now?: () => number }) {
    const { capacity, refillPerSecond, now } = options;
    if (!Number.isFinite(capacity) || capacity < 0) {
      throw new RangeError(`capacity must be a finite number >= 0, got ${capacity}`);
    }
    if (!Number.isFinite(refillPerSecond) || refillPerSecond < 0) {
      throw new RangeError(`refillPerSecond must be a finite number >= 0, got ${refillPerSecond}`);
    }
    this.capacity = capacity;
    this.refillPerSecond = refillPerSecond;
    this.#now = now ?? Date.now;
    this.#tokens = capacity;
    this.#lastRefill = this.#now();
  }

  get tokens(): number {
    return this.#peek();
  }

  #peek(): number {
    const now = this.#now();
    const elapsed = Math.max(0, now - this.#lastRefill);
    return Math.min(this.capacity, this.#tokens + (elapsed / 1000) * this.refillPerSecond);
  }

  tryRemove(tokens = 1): boolean {
    if (!Number.isFinite(tokens) || tokens < 0) {
      throw new RangeError(`tokens must be a finite number >= 0, got ${tokens}`);
    }
    this.#tokens = this.#peek();
    this.#lastRefill = this.#now();
    if (this.#tokens >= tokens) {
      this.#tokens -= tokens;
      return true;
    }
    return false;
  }
}

export interface RequestBudgetOptions {
  maxConcurrent: number;
  maxQueued?: number; // default maxConcurrent
  maxRequestsPerMinute?: number; // optional token bucket
}

export interface RequestBudgetStats {
  inUse: number;
  waiting: number;
  completed: number;
  timedOut: number;
  cancelled: number;
  rejected: number;
}

type Outcome = "timeout" | "cancelled";

/**
 * Concurrency, queue and rate governor for async tasks. A run's timeout is a
 * deadline for the whole attempt (queue wait + execution).
 */
export class RequestBudget {
  readonly maxConcurrent: number;
  readonly maxQueued: number;
  readonly maxRequestsPerMinute?: number;
  #sem: Semaphore;
  #bucket?: TokenBucket;
  #completed = 0;
  #timedOut = 0;
  #cancelled = 0;
  #rejected = 0;

  constructor(options: RequestBudgetOptions) {
    if (!Number.isInteger(options.maxConcurrent) || options.maxConcurrent < 1) {
      throw new RangeError(`maxConcurrent must be an integer >= 1, got ${options.maxConcurrent}`);
    }
    const maxQueued = options.maxQueued ?? options.maxConcurrent;
    if (!Number.isInteger(maxQueued) || maxQueued < 0) {
      throw new RangeError(`maxQueued must be an integer >= 0, got ${maxQueued}`);
    }
    const perMinute = options.maxRequestsPerMinute;
    if (perMinute !== undefined && (!Number.isFinite(perMinute) || perMinute <= 0)) {
      throw new RangeError(`maxRequestsPerMinute must be a finite number > 0, got ${perMinute}`);
    }
    this.maxConcurrent = options.maxConcurrent;
    this.maxQueued = maxQueued;
    this.maxRequestsPerMinute = perMinute;
    this.#sem = new Semaphore(options.maxConcurrent);
    this.#bucket = perMinute === undefined ? undefined : new TokenBucket({
      capacity: perMinute,
      refillPerSecond: perMinute / 60,
    });
  }

  stats(): RequestBudgetStats {
    return {
      inUse: this.#sem.inUse,
      waiting: this.#sem.waiting,
      completed: this.#completed,
      timedOut: this.#timedOut,
      cancelled: this.#cancelled,
      rejected: this.#rejected,
    };
  }

  run<T>(
    label: string,
    timeoutMs: number,
    fn: (signal: AbortSignal) => Promise<T>,
    options: { signal?: AbortSignal } = {},
  ): Promise<T> {
    if (!Number.isFinite(timeoutMs) || timeoutMs < 0) {
      return Promise.reject(new RangeError(`timeoutMs must be a finite number >= 0, got ${timeoutMs}`));
    }
    const full =
      this.#sem.inUse >= this.maxConcurrent && this.#sem.waiting >= this.maxQueued;
    if (full) {
      this.#rejected += 1;
      return Promise.reject(
        new BudgetExceededError(`request "${label}" rejected: queue is full (${this.maxQueued})`),
      );
    }
    if (this.#bucket && !this.#bucket.tryRemove(1)) {
      this.#rejected += 1;
      return Promise.reject(
        new BudgetExceededError(`request "${label}" rejected: rate limit exhausted`),
      );
    }
    return this.#dispatch(label, timeoutMs, fn, options.signal);
  }

  async #dispatch<T>(
    label: string,
    timeoutMs: number,
    fn: (signal: AbortSignal) => Promise<T>,
    external?: AbortSignal,
  ): Promise<T> {
    if (external?.aborted) {
      this.#cancelled += 1;
      throw new CancelledError(`request "${label}" was cancelled before it started`);
    }
    const ctrl = new AbortController();
    let outcome: Outcome | undefined;
    const settleWith = (kind: Outcome): void => {
      if (outcome !== undefined) return;
      outcome = kind;
      ctrl.abort();
    };
    const onExternal = (): void => settleWith("cancelled");
    if (external) external.addEventListener("abort", onExternal, { once: true });
    const timer =
      timeoutMs === Number.POSITIVE_INFINITY
        ? undefined
        : setTimeout(() => settleWith("timeout"), timeoutMs);
    timer?.unref();

    const failure = (): Error =>
      outcome === "timeout"
        ? new TimeoutError(`request "${label}" exceeded ${timeoutMs}ms`)
        : new CancelledError(`request "${label}" was cancelled`);

    let release: Release | undefined;
    try {
      try {
        release = await this.#sem.acquire(ctrl.signal);
      } catch {
        // The waiter was aborted while queued; classify by which event caused it.
        if (outcome === "timeout") {
          this.#timedOut += 1;
        } else {
          this.#cancelled += 1;
        }
        throw failure();
      }
      let value: T;
      try {
        value = await new Promise<T>((resolve, reject) => {
          const onAbort = (): void => reject(failure());
          if (ctrl.signal.aborted) {
            reject(failure());
            return;
          }
          ctrl.signal.addEventListener("abort", onAbort, { once: true });
          const detach = (): void => ctrl.signal.removeEventListener("abort", onAbort);
          let started: Promise<T>;
          try {
            started = fn(ctrl.signal);
          } catch (error) {
            detach();
            reject(error);
            return;
          }
          // Always attach both handlers so a late settlement is never unhandled.
          started.then(
            (result) => {
              detach();
              resolve(result);
            },
            (error: unknown) => {
              detach();
              reject(error);
            },
          );
        });
      } catch (error) {
        if (outcome === "timeout") {
          this.#timedOut += 1;
          throw failure();
        }
        if (outcome === "cancelled") {
          this.#cancelled += 1;
          throw failure();
        }
        throw error;
      }
      this.#completed += 1;
      return value;
    } finally {
      if (timer !== undefined) clearTimeout(timer);
      external?.removeEventListener("abort", onExternal);
      release?.();
    }
  }
}
