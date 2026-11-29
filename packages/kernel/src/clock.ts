import { randomUUID } from "node:crypto";

export interface Clock {
  now(): Date;
  nowIso(): string;
}

export const systemClock: Clock = {
  now: () => new Date(),
  nowIso: () => new Date().toISOString(),
};

/** Deterministic clock for tests. */
export class FixedClock implements Clock {
  private current: number;

  constructor(start: string | number = 0) {
    this.current = typeof start === "number" ? start : Date.parse(start);
  }

  now(): Date {
    return new Date(this.current);
  }

  nowIso(): string {
    return this.now().toISOString();
  }

  advance(ms: number): void {
    this.current += ms;
  }

  set(iso: string | number): void {
    this.current = typeof iso === "number" ? iso : Date.parse(iso);
  }
}

export function newId(prefix: string): string {
  return `${prefix}_${randomUUID()}`;
}

export function isIsoDate(value: string): boolean {
  const parsed = Date.parse(value);
  return Number.isFinite(parsed) && new Date(parsed).toISOString() === value;
}
