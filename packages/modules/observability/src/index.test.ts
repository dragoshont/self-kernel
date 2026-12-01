import { describe, it, expect, beforeEach, afterEach } from "vitest";
import { mkdtemp, readFile, readdir, rm, stat } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createJsonlObservationSink, createCountingSink } from "./index.js";

describe("jsonl sink", () => {
  let dir: string;
  let path: string;

  beforeEach(async () => {
    dir = await mkdtemp(join(tmpdir(), "obs-"));
    path = join(dir, "nested", "out.jsonl");
  });

  afterEach(async () => {
    await rm(dir, { recursive: true, force: true });
  });

  it("writes valid JSONL lines and parses them back", async () => {
    const sink = createJsonlObservationSink({ path });
    sink.emit({ type: "a", at: "2026-01-01T00:00:00Z", extensionId: "ext", data: { x: 1 } });
    sink.emit({ type: "b", at: "2026-01-01T00:00:01Z", extensionId: "ext", runId: "r1", data: {} });
    await sink.close();
    const content = await readFile(path, "utf8");
    const lines = content.trim().split("\n");
    expect(lines).toHaveLength(2);
    const objs = lines.map((l) => JSON.parse(l));
    expect(objs[0].type).toBe("a");
    expect(objs[1].runId).toBe("r1");
    expect(sink.stats().emitted).toBe(2);
  });

  it("emit never throws when path is unwritable", async () => {
    const badPath = dir; // a directory
    const sink = createJsonlObservationSink({ path: badPath });
    expect(() => sink.emit({ type: "a", at: "t", extensionId: "e", data: {} })).not.toThrow();
    expect(sink.stats().dropped).toBeGreaterThanOrEqual(1);
  });

  it("rotation increments and keeps writing", async () => {
    const sink = createJsonlObservationSink({ path, maxBytes: 100 });
    for (let i = 0; i < 5; i++) {
      sink.emit({ type: "evt", at: "t", extensionId: "e", data: { i } });
    }
    await sink.close();
    expect(sink.stats().rotations).toBeGreaterThanOrEqual(1);
    const content = await readFile(path, "utf8");
    expect(content.length).toBeGreaterThan(0);
    const files = await readdir(join(dir, "nested"));
    expect(files.some((f) => f.startsWith("out.jsonl."))).toBe(true);
  });

  it("keeps existing archives and counts drops when the archive limit is reached after restart", async () => {
    const event = { type: "evt", at: "t", extensionId: "e", data: {} };
    const options = { path, maxBytes: 70, maxArchives: 1 };
    const sink = createJsonlObservationSink(options);
    sink.emit(event);
    sink.emit(event);
    expect(sink.stats().rotations).toBe(1);
    const before = await readdir(join(dir, "nested"));
    const reopened = createJsonlObservationSink(options);
    reopened.emit(event);
    expect(reopened.stats().dropped).toBe(1);
    expect(await readdir(join(dir, "nested"))).toEqual(before);
  });

  it("close is idempotent", async () => {
    const sink = createJsonlObservationSink({ path });
    sink.emit({ type: "a", at: "t", extensionId: "e", data: {} });
    const p1 = sink.close();
    const p2 = sink.close();
    expect(p1).toBe(p2);
    await expect(Promise.all([p1, p2])).resolves.toBeDefined();
  });
});

describe("counting sink", () => {
  it("totals and reset", () => {
    const sink = createCountingSink();
    sink.emit({ type: "a", at: "t", extensionId: "e1", data: {} });
    sink.emit({ type: "a", at: "t", extensionId: "e2", data: {} });
    sink.emit({ type: "b", at: "t", extensionId: "e1", data: {} });
    const snap = sink.snapshot();
    expect(snap.total).toBe(3);
    expect(snap.byType.a).toBe(2);
    expect(snap.byType.b).toBe(1);
    expect(snap.byExtension.e1).toBe(2);
    sink.reset();
    expect(sink.snapshot().total).toBe(0);
    expect(Object.keys(sink.snapshot().byType)).toHaveLength(0);
  });
});
