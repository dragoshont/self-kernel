# Executed evidence

Run from the repository root:

```bash
npm run evidence
```

The script executes typecheck, the full Vitest suite, and the loopback two-kernel demo. It writes:

- `latest.json` — environment, exit statuses, test count, claim boundaries and public demo summary;
- `typecheck.log` — compiler output;
- `vitest.json` / `vitest.log` — machine-readable and human-readable test output;
- `local-demo.stdout.json` / `local-demo.stderr.log` — public demo output and errors;
- `sanitization.log` — files whose machine-local paths, private IP addresses or SSH destinations were redacted.

Runtime private keys and disposable state are removed. `scripts/sanitize-evidence.ts` replaces home paths, RFC1918 addresses and `<ssh-destination>` destinations while retaining loopback endpoints, digests, statuses and public certificate fingerprints. This directory never records a Linux, physical-machine, native-Pi or full-A2A claim unless those commands are actually run and the result file is separately identified.

## Native OpenCode SDK

Install the separate, locked recorder dependencies and run the native fixture:

```bash
npm ci --prefix scripts/opencode-native-deps --ignore-scripts
npx tsx scripts/record-opencode-native.ts
```

[`opencode-native/latest.json`](opencode-native/latest.json) records five standalone native cases and the same five through `permission.evaluate` and stdio RPC to a kernel-hosted policy. A scripted provider calls a native SDK tool. Its effect is an in-memory marker; the input strings are never passed to a shell. The recorder also checks the configured deny reason, a worker exit during an RPC, a timeout and an invalid decision. A separate native control checks same-provider model resolution with a scripted response. The recorder forces a fresh workspace build, checks the locked SDK dependency versions and rejects a source change during recording. CI validates the checked-in result and runs the adapter and bridge checks.

To validate a companion Linux container record with the local reference records:

```bash
npm run evidence:check -- --container ../self-kernel-research/evidence/linux-container
```

## Experiment records

- [`experiments/experiment-b.json`](experiments/experiment-b.json) — `npx tsx scripts/experiment-b.ts --pairs 3`
- [`experiments/experiment-c.json`](experiments/experiment-c.json) — `npx tsx scripts/experiment-c.ts --mode live --confirm-paid --out evidence/experiments/experiment-c.json`
- [`opencode-native/latest.json`](opencode-native/latest.json) — `npx tsx scripts/record-opencode-native.ts evidence/opencode-native/latest.json`

Experiment B records three matched gated/ungated pairs on one machine: a real SQLite milestone advance, 14/14 invariants, an in-process ES256 review transport, no tool executor and single-run samples. Experiment C records live pre-request provider and model routing on the installed OpenCode CLI v2.0.31; at record time only the local `local-omlx` model was served, so both declared task classes resolve to it. Fixture mode is plumbing evidence only, not live evidence, and no cross-provider or second-model live claim is made.
