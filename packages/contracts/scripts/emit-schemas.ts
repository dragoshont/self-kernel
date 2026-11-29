#!/usr/bin/env node

import { mkdir, writeFile } from "node:fs/promises";
import { resolve } from "node:path";
import { manifestSchema } from "../src/manifest-schema.js";

const outDir = resolve(import.meta.dirname, "../schemas");
await mkdir(outDir, { recursive: true });
await writeFile(
  resolve(outDir, "extension-manifest.schema.json"),
  `${JSON.stringify(manifestSchema, null, 2)}\n`,
);
