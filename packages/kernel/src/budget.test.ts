import { describe, expect, it } from "vitest";

import {
  BudgetExceededError,
  CancelledError,
  RequestBudget,
  Semaphore,
  TimeoutError,
  TokenBucket,
  withTimeout,
} from "./budget.js";

const sleep = (ms: number): Promise<void> => new Promise((resolve) => setTimeout(resolve, ms));

function deferred<T = void>(): {
  promise: Promise<T>;
  resolve: (value: T) => void;
  reject: (error: unknown) => void;
} {
  let resolve!: (value: T) => void;
  let reject!: (error: unknown) => void;
  const promise = new Promise<T>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

/** Awaits a rejection with the handler attached synchronously. */
async function rejection(promise: Promise<unknown>): Promise<unknown> {
  return promise.then(
    () => {
      throw new Error("expected promise to reject, but it resolved");
    },
    (error: unknown) => error,
  );
}

describe("Semaphore", () => {
  it("grants slots in FIFO order", async () => {
    const sem = new Semaphore(1);
    const order: string[] = [];
    const a = await sem.acquire();
    const b = sem.acquire().then((release) => {
      order.push("b");
      return release;
    });
    const c = sem.acquire().then((release) => {
      order.push("c");
      return release;
    });
    expect(sem.inUse).toBe(1);
    expect(sem.waiting).toBe(2);

    a();
    const releaseB = await b;
    expect(sem.waiting).toBe(1);
    expect(sem.inUse).toBe(1);
    releaseB();
    const releaseC = await c;
    releaseC();

    expect(order).toEqual(["b", "c"]);
    expect(sem.inUse).toBe(0);
    expect(sem.waiting).toBe(0);
  });

  it("rejects an aborted waiter with CancelledError and removes it from the queue", async () => {
    const sem = new Semaphore(1);
    const held = await sem.acquire();
    const ctrl = new AbortController();
    const queued = sem.acquire(ctrl.signal);
    expect(sem.waiting).toBe(1);

    ctrl.abort();
    const error = await rejection(queued);
    expect(error).toBeInstanceOf(CancelledError);
    expect((error as CancelledError).code).toBe("E_CANCELLED");
    expect(sem.waiting).toBe(0);
    expect(sem.inUse).toBe(1);

    const already = await rejection(sem.acquire(ctrl.signal));
    expect(already).toBeInstanceOf(CancelledError);

    held();
    const next = await sem.acquire();
    expect(sem.inUse).toBe(1);
    next();
    expect(sem.inUse).toBe(0);
  });

  it("C09-13 rejects a semaphore queue beyond its explicit bound", async () => {
    const semaphore = new Semaphore(1, 1);
    const release = await semaphore.acquire();
    const waiting = semaphore.acquire();
    await expect(semaphore.acquire()).rejects.toMatchObject({
      code: "E_BUDGET_EXCEEDED",
    });
    release();
    (await waiting)();
  });

  it("releases exactly one slot even if the release function is called repeatedly", async () => {
    const sem = new Semaphore(1);
    const a = await sem.acquire();
    let handedOff = false;
    const pending = sem.acquire().then((release) => {
      handedOff = true;
      return release;
    });

    a();
    a();
    a();
    const r = await pending;
    expect(handedOff).toBe(true);
    expect(sem.inUse).toBe(1);
    expect(sem.waiting).toBe(0);

    let lateResolved = false;
    const late = sem.acquire().then((release) => {
      lateResolved = true;
      return release;
    });
    await sleep(10);
    expect(lateResolved).toBe(false); // a second release by a() would have leaked a slot

    r();
    const lateRelease = await late;
    expect(sem.inUse).toBe(1);
    lateRelease();
    expect(sem.inUse).toBe(0);
  });
});

describe("TokenBucket", () => {
  it("refills continuously, caps at capacity, and validates input", async () => {
    let clock = 0;
    const bucket = new TokenBucket({
      capacity: 5,
      refillPerSecond: 1,
      now: () => clock,
    });
    expect(bucket.tryRemove(0)).toBe(true);
    expect(bucket.tryRemove(5)).toBe(true);
    expect(bucket.tryRemove()).toBe(false); // exhausted, no time elapsed

    clock = 1_500; // refills 1.5 tokens
    expect(bucket.tryRemove()).toBe(true);
    expect(bucket.tokens).toBeCloseTo(0.5, 5);
    expect(bucket.tryRemove()).toBe(false);

    clock = 100_000; // would refill way past capacity
    expect(bucket.tokens).toBeCloseTo(5, 5);
    expect(bucket.tryRemove(5)).toBe(true);
    expect(bucket.tryRemove(0.1)).toBe(false);

    expect(() => bucket.tryRemove(-1)).toThrow(RangeError);

    await sleep(20); // real-time refill path
    const real = new TokenBucket({ capacity: 1, refillPerSecond: 100 });
    expect(real.tryRemove()).toBe(true);
    expect(real.tryRemove()).toBe(false);
    await sleep(30);
    expect(real.tryRemove()).toBe(true);
  });
});

describe("RequestBudget", () => {
  it("C09-13 never exceeds maxConcurrent and saturates it (peak tracking)", async () => {
    const budget = new RequestBudget({ maxConcurrent: 3, maxQueued: 20 });
    let active = 0;
    let peak = 0;
    const tasks = Array.from({ length: 12 }, (_, i) =>
      budget.run(`task-${i}`, 1_000, async () => {
        active += 1;
        peak = Math.max(peak, active);
        await sleep(15);
        active -= 1;
        return i;
      }),
    );
    const results = await Promise.all(tasks);

    expect(peak).toBe(3);
    expect(results).toEqual(Array.from({ length: 12 }, (_, i) => i));
    expect(budget.stats()).toEqual({
      inUse: 0,
      waiting: 0,
      completed: 12,
      timedOut: 0,
      cancelled: 0,
      rejected: 0,
    });
  });

  it("C09-13 rejects an aborted queued run with CancelledError and frees the queue", async () => {
    const budget = new RequestBudget({ maxConcurrent: 1, maxQueued: 2 });
    const gate = deferred<string>();
    const first = budget.run("first", 1_000, () => gate.promise);
    const blocked = deferred<string>();
    const queuedCtrl = new AbortController();
    const queued = budget.run("queued", 1_000, () => blocked.promise, { signal: queuedCtrl.signal });

    await sleep(5);
    expect(budget.stats()).toMatchObject({ inUse: 1, waiting: 1 });

    queuedCtrl.abort();
    const error = await rejection(queued);
    expect(error).toBeInstanceOf(CancelledError);
    expect(budget.stats()).toMatchObject({ waiting: 0, cancelled: 1 });

    // Queue is free again: a new run slots in behind the still-running one.
    const third = budget.run("third", 1_000, async () => "third");
    expect(budget.stats()).toMatchObject({ waiting: 1 });

    gate.resolve("first-done");
    blocked.resolve("ignored"); // late settle of the cancelled fn stays handled
    expect(await first).toBe("first-done");
    expect(await third).toBe("third");
    expect(budget.stats()).toEqual({
      inUse: 0,
      waiting: 0,
      completed: 2,
      timedOut: 0,
      cancelled: 1,
      rejected: 0,
    });
  });

  it("C09-13 rejects with TimeoutError, releases the slot, and contains the late rejection", async () => {
    const unhandled: unknown[] = [];
    const onUnhandled = (reason: unknown): void => {
      unhandled.push(reason);
    };
    process.on("unhandledRejection", onUnhandled);
    try {
      const budget = new RequestBudget({ maxConcurrent: 1 });
      const start = Date.now();
      const slow = budget.run("slow", 15, async () => {
        await sleep(60); // ignores the abort; rejects after the budget expired
        throw new Error("late failure");
      });
      const error = await rejection(slow);
      expect(error).toBeInstanceOf(TimeoutError);
      expect((error as TimeoutError).code).toBe("E_TIMEOUT");
      expect(Date.now() - start).toBeGreaterThanOrEqual(10);
      expect(budget.stats()).toMatchObject({ inUse: 0, timedOut: 1 });

      // The slot was released at timeout, not when the underlying fn settled.
      const fastStart = Date.now();
      expect(await budget.run("fast", 500, async () => "fast-done")).toBe("fast-done");
      expect(Date.now() - fastStart).toBeLessThan(40);

      // An abort-aware fn still surfaces TimeoutError, not its own abort error.
      const observer = await rejection(
        budget.run("observer", 15, (signal) => {
          expect(signal.aborted).toBe(false);
          return new Promise<string>((_resolve, reject) => {
            signal.addEventListener("abort", () => reject(new Error("internal abort")), {
              once: true,
            });
          });
        }),
      );
      expect(observer).toBeInstanceOf(TimeoutError);

      await sleep(80); // let the timed-out fns settle late, while handlers are attached
      expect(unhandled).toEqual([]);
      expect(budget.stats()).toMatchObject({ inUse: 0, timedOut: 2, completed: 1 });
    } finally {
      process.off("unhandledRejection", onUnhandled);
    }
  });

  it("C09-13 rejects with CancelledError when the caller aborts mid-run", async () => {
    const budget = new RequestBudget({ maxConcurrent: 2 });
    const ctrl = new AbortController();
    const running = budget.run(
      "worker",
      1_000,
      async () => {
        await sleep(40);
        return "ignored"; // resolves after cancellation; must not resurrect the run
      },
      { signal: ctrl.signal },
    );
    await sleep(5);
    expect(budget.stats()).toMatchObject({ inUse: 1 });

    ctrl.abort();
    const error = await rejection(running);
    expect(error).toBeInstanceOf(CancelledError);
    expect(budget.stats()).toMatchObject({ inUse: 0, cancelled: 1, completed: 0 });

    await sleep(60);
    expect(budget.stats()).toMatchObject({ completed: 0, cancelled: 1 });
  });

  it("C09-13 rejects with BudgetExceededError when the queue is full and never calls fn", async () => {
    const budget = new RequestBudget({ maxConcurrent: 1, maxQueued: 1 });
    const gate = deferred<undefined>();
    const first = budget.run("a", 1_000, () => gate.promise);
    const second = budget.run("b", 1_000, async () => "b");

    let overflowCalled = false;
    const overflow = budget.run("c", 1_000, async () => {
      overflowCalled = true;
      return "c";
    });
    const error = await rejection(overflow);
    expect(error).toBeInstanceOf(BudgetExceededError);
    expect((error as BudgetExceededError).code).toBe("E_BUDGET_EXCEEDED");
    expect(overflowCalled).toBe(false);
    expect(budget.stats()).toMatchObject({ inUse: 1, waiting: 1, rejected: 1 });

    gate.resolve(undefined);
    await first;
    expect(await second).toBe("b");
  });

  it("C09-13 rejects with BudgetExceededError once the per-minute rate is exhausted", async () => {
    const budget = new RequestBudget({
      maxConcurrent: 4,
      maxQueued: 4,
      maxRequestsPerMinute: 3,
    });
    let calls = 0;
    const ok: string[] = [];
    for (let i = 0; i < 3; i += 1) {
      ok.push(
        await budget.run(`r${i}`, 1_000, async () => {
          calls += 1;
          await sleep(5);
          return `r${i}`;
        }),
      );
    }
    let fourthCalled = false;
    const error = await rejection(
      budget.run("r3", 1_000, async () => {
        fourthCalled = true;
        return "r3";
      }),
    );
    expect(error).toBeInstanceOf(BudgetExceededError);
    expect(fourthCalled).toBe(false);
    expect(calls).toBe(3);
    expect(ok).toEqual(["r0", "r1", "r2"]);
    expect(budget.stats()).toMatchObject({ rejected: 1, completed: 3 });
  });

  it("C09-13 reports accurate stats across every outcome", async () => {
    const budget = new RequestBudget({
      maxConcurrent: 1,
      maxQueued: 1,
      maxRequestsPerMinute: 60_000,
    });

    expect(await budget.run("ok", 500, async () => 1)).toBe(1);

    const slow = await rejection(
      budget.run("slow", 10, async () => {
        await sleep(50);
        return 2;
      }),
    );
    expect(slow).toBeInstanceOf(TimeoutError);

    const ctrl = new AbortController();
    const worker = budget.run(
      "worker",
      1_000,
      async () => {
        await sleep(30);
        return "w";
      },
      { signal: ctrl.signal },
    );
    await sleep(5);
    expect(budget.stats()).toMatchObject({ inUse: 1, waiting: 0 });

    const queued = budget.run("queued", 1_000, async () => {
      await sleep(5);
      return "q";
    });
    const overflow = await rejection(budget.run("overflow", 1_000, async () => "o"));
    expect(overflow).toBeInstanceOf(BudgetExceededError);
    expect(budget.stats()).toMatchObject({ inUse: 1, waiting: 1 });

    ctrl.abort();
    expect(await rejection(worker)).toBeInstanceOf(CancelledError);
    expect(await queued).toBe("q");

    expect(budget.stats()).toEqual({
      inUse: 0,
      waiting: 0,
      completed: 2,
      timedOut: 1,
      cancelled: 1,
      rejected: 1,
    });
    await sleep(60); // late settlements must not disturb the counters
    expect(budget.stats()).toEqual({
      inUse: 0,
      waiting: 0,
      completed: 2,
      timedOut: 1,
      cancelled: 1,
      rejected: 1,
    });
  });
});

describe("withTimeout", () => {
  it("resolves in time and clears its timer", async () => {
    const start = Date.now();
    expect(await withTimeout(sleep(5).then(() => 42), 500, undefined, "quick")).toBe(42);
    expect(Date.now() - start).toBeLessThan(200);
  });

  it("rejects with TimeoutError after timeoutMs and contains the late rejection", async () => {
    const unhandled: unknown[] = [];
    const onUnhandled = (reason: unknown): void => {
      unhandled.push(reason);
    };
    process.on("unhandledRejection", onUnhandled);
    try {
      const late = deferred<number>();
      const guarded = withTimeout(late.promise, 15, undefined, "late-op");
      const error = await rejection(guarded);
      expect(error).toBeInstanceOf(TimeoutError);
      expect((error as TimeoutError).message).toContain("late-op");
      late.reject(new Error("too late")); // settles after the timeout; must be swallowed
      await sleep(20);
      expect(unhandled).toEqual([]);
    } finally {
      process.off("unhandledRejection", onUnhandled);
    }
  });

  it("rejects with CancelledError when the signal aborts and on entry", async () => {
    const ctrl = new AbortController();
    const slow = deferred<string>();
    const guarded = withTimeout(slow.promise, 1_000, ctrl.signal, "sig-op");
    const settledEarly = rejection(guarded);
    await sleep(5);
    ctrl.abort();
    expect(await settledEarly).toBeInstanceOf(CancelledError);

    const abortedUpfront = new AbortController();
    abortedUpfront.abort();
    const upfront = await rejection(
      withTimeout(sleep(5).then(() => 1), 1_000, abortedUpfront.signal),
    );
    expect(upfront).toBeInstanceOf(CancelledError);
    slow.resolve("ignored");
  });
});
