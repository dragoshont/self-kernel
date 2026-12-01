import type { ObservationEvent, ObservationSink } from "@self/kernel";
import { randomUUID } from "node:crypto";
import {
  appendFileSync,
  closeSync,
  fsyncSync,
  mkdirSync,
  openSync,
  readdirSync,
  renameSync,
  statSync,
} from "node:fs";
import { basename, dirname } from "node:path";

export interface JsonlSinkOptions {
  path: string;
  fsync?: boolean;
  maxBytes?: number;
  /** Do not overwrite or delete an old archive when this limit is reached. */
  maxArchives?: number;
}

export interface JsonlObservationSink extends ObservationSink {
  close(): Promise<void>;
  stats(): { emitted: number; dropped: number; bytes: number; rotations: number };
}

const DEFAULT_MAX_BYTES = 16 * 1024 * 1024;

export function createJsonlObservationSink(options: JsonlSinkOptions): JsonlObservationSink {
  const maxBytes = options.maxBytes ?? DEFAULT_MAX_BYTES;
  const maxArchives = options.maxArchives ?? 8;
  if (!Number.isSafeInteger(maxBytes) || maxBytes < 0 || !Number.isSafeInteger(maxArchives) || maxArchives < 0) {
    throw new RangeError("JSONL limits must be non-negative integers");
  }
  const fsync = options.fsync ?? false;
  const filePath = options.path;

  try {
    mkdirSync(dirname(filePath), { recursive: true });
  } catch {
    // best effort; emit will record dropped on failure
  }

  let bytes = 0;
  try {
    bytes = statSync(filePath).size;
  } catch {
    bytes = 0;
  }

  let emitted = 0;
  let dropped = 0;
  let rotations = 0;
  let closePromise: Promise<void> | null = null;

  const sink: JsonlObservationSink = {
    emit(event: ObservationEvent): void {
      try {
        const line = JSON.stringify(event) + "\n";
        const lineBytes = Buffer.byteLength(line, "utf8");

        if (maxBytes > 0 && lineBytes > maxBytes) {
          dropped += 1;
          return;
        }
        if (maxBytes > 0 && bytes + lineBytes > maxBytes) {
          const prefix = `${basename(filePath)}.`;
          const archived = readdirSync(dirname(filePath)).filter((name) =>
            name.startsWith(prefix) && /^\d+(?:-[0-9a-f-]{36})?\.1$/u.test(name.slice(prefix.length)));
          if (archived.length >= maxArchives) {
            dropped += 1;
            return;
          }
          renameSync(filePath, `${filePath}.${Date.now()}-${randomUUID()}.1`);
          rotations += 1;
          bytes = 0;
        }

        appendFileSync(filePath, line, "utf8");
        if (fsync) {
          const fd = openSync(filePath, "r+");
          try {
            fsyncSync(fd);
          } finally {
            closeSync(fd);
          }
        }
        bytes += lineBytes;
        emitted += 1;
      } catch {
        dropped += 1;
      }
    },
    close(): Promise<void> {
      if (!closePromise) {
        closePromise = Promise.resolve();
      }
      return closePromise;
    },
    stats(): { emitted: number; dropped: number; bytes: number; rotations: number } {
      return { emitted, dropped, bytes, rotations };
    },
  };

  return sink;
}

export interface CountingSink extends ObservationSink {
  snapshot(): {
    total: number;
    byType: Record<string, number>;
    byExtension: Record<string, number>;
  };
  reset(): void;
}

export function createCountingSink(): CountingSink {
  let total = 0;
  const byType: Record<string, number> = {};
  const byExtension: Record<string, number> = {};

  const sink: CountingSink = {
    emit(event: ObservationEvent): void {
      try {
        total += 1;
        byType[event.type] = (byType[event.type] ?? 0) + 1;
        byExtension[event.extensionId] = (byExtension[event.extensionId] ?? 0) + 1;
      } catch {
        // never throw into kernel
      }
    },
    snapshot(): { total: number; byType: Record<string, number>; byExtension: Record<string, number> } {
      return {
        total,
        byType: { ...byType },
        byExtension: { ...byExtension },
      };
    },
    reset(): void {
      total = 0;
      for (const key of Object.keys(byType)) delete byType[key];
      for (const key of Object.keys(byExtension)) delete byExtension[key];
    },
  };

  return sink;
}
