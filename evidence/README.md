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

Before publishing, stage the intended files in both repositories and check both indexes as well as the companion container directory:

```bash
npm run evidence:check -- --container ../self-kernel-research/evidence/linux-container \
  --scan-staged --scan-staged=../self-kernel-research
```

The staged checks read Git index objects. Privacy diagnostics report where a match occurred without printing its value. CI validates checked-in reports and runs the conformance suite and loopback demo; live Phase 3 experiments and the companion container are recorded separately.

## Experiment records

- [`experiments/experiment-a3.json`](experiments/experiment-a3.json) — `npx tsx scripts/experiment-a3.ts --out evidence/experiments/experiment-a3.json` (installed OpenCode CLI v2.0.31 plus a git-loaded bridge plugin)
- [`experiments/experiment-a4.json`](experiments/experiment-a4.json) — one installed OpenCode promotion with the reference kernel sidecar; scope is the frozen snapshot, not host session progression
- [`experiments/experiment-a5-offline.json`](experiments/experiment-a5-offline.json) — ten reference-versus-socket cases, with no installed host claim; see the [A5 runner guide](../scripts/experiment-a5-README.md)
- [`experiments/experiment-a5-live.json`](experiments/experiment-a5-live.json) — retained original and corrected placements, no-prompt preflight, and ten installed OpenCode scenario outcomes
- [`experiments/experiment-b.json`](experiments/experiment-b.json) — `npx tsx scripts/experiment-b.ts --pairs 3`
- [`experiments/experiment-b4.json`](experiments/experiment-b4.json) — live task-list workflow round with independent application checks and explicit unavailable host arms
- [`experiments/experiment-b3.json`](experiments/experiment-b3.json) — `B3_SSH=<host> npx tsx scripts/experiment-b3.ts --normal 20 --after-advance 5 --pending 5 --setup-kill 3`
- [`experiments/experiment-b5.json`](experiments/experiment-b5.json) — MAI Code 2 max review-pressure round, with deliberate progression controls and a separate offline edit control
- [`experiments/experiment-b6-first-live.json`](experiments/experiment-b6-first-live.json) — retained hosted workflow attempt blocked at author output by the host agent configuration
- [`experiments/experiment-b6-before-path-fix.json`](experiments/experiment-b6-before-path-fix.json) — retained three completed arms and an installed-host workspace binding failure
- [`experiments/experiment-b6.json`](experiments/experiment-b6.json) — current completed matched MAI Code 2 max round across four runnable arms, including the installed custom-tool path, host usage and verified sidecar transitions
- [`experiments/experiment-b6-c9d84a1.json`](experiments/experiment-b6-c9d84a1.json) — retained completed B6 round at the prior source digest; the two failed attempts remain separately named above
- [`experiments/experiment-c.json`](experiments/experiment-c.json) — `npx tsx scripts/experiment-c.ts --mode live --confirm-paid --out evidence/experiments/experiment-c.json`
- [`experiments/experiment-c-hosted.json`](experiments/experiment-c-hosted.json) — same task on MAI Code 2 max and GPT‑6.1 Terra max through the same provider; caller-side selection
- [`opencode-native/latest.json`](opencode-native/latest.json) — `npx tsx scripts/record-opencode-native.ts evidence/opencode-native/latest.json`
- [`audit-regression-2026-12-01.json`](../scripts/independent-host/evidence/audit-regression-2026-12-01.json) — historical independent publisher, crash checks and partial public-facade comparison
- [`api-gap-resolution-2026-12-02.json`](../scripts/independent-host/evidence/api-gap-resolution-2026-12-02.json) — current contracts-only extension closure, explicit reviewer pairing and full four-scenario public-facade comparison; see the [reproduction guide](../scripts/independent-host/README.md)

B3 uses the same local JSONL ledger for the sink and recorder. Start the sink with `npx tsx scripts/b3-sink.ts --port 18080 --ledger "$HOME/.self-kernel-b3/sink-ledger.jsonl"` on the reviewer host. Set `B3_SINK_LEDGER` on the recorder as well if a different ledger is configured.

For the distinct live workflow round, build first and provision `local-qwen-4b/qwen3-4b-q4` in the pinned OpenCode CLI. Run `npx tsx scripts/experiment-b4.ts --confirm-local --out workflow-round.json`. It uses fresh workspaces and the 12-step [task-list fixture](../scripts/experiment-b4-fixture.json), records incomplete arms, and sends at most 108 local prompts across three supported arms, bounded by a 30-minute round deadline and a 90-second lane deadline. It does not run a live model in CI or infer missing usage as zero. The two installed-host progression arms are reported unavailable under the reviewed API boundary.

Experiment A3 records nine controls and fifteen matrix replays. In schema 2, the recorder requires a single shell call with the exact command. Gateway records must match the session and expected permission-resource digests and contain one hook action ID. The installed CLI extracts the inline replay's permission resource after the workspace-local directory change. The report distinguishes matching host and hook IDs from a unique session-and-command binding. It requires the expected terminal host status and rejects contradictory filesystem observations. Nine matrix replays have filesystem probes; six observe status only. `matrixHostEnforced` includes allowed outcomes. Once the matching tool part is terminal, the recorder interrupts the model continuation and records `settledBy: tool-interrupt`; it does not claim model completion or model quality. An abort retains its completed cases with `recordingAborted: true` and fails validation.

Experiment B records three matched gated/ungated pairs on one machine: a real SQLite milestone advance, 14/14 invariants, an in-process ES256 review transport, no tool executor and single-run samples. Experiment B3 records 30 two-machine advance pairs plus one reject control and three setup-kill negatives. Over SSH-forwarded loopback, review and artifact traffic use mTLS and the fixture sink uses HTTP. B3 measures the worker source digest before and after the matrix. Each setup-kill summary binds the signed reviewer result to its request and to the worker's pre- and post-kill milestone; it retains the blocking finding and the recorder's signature verification flag.

Experiment C records live pre-request provider and model routing on the installed OpenCode CLI v2.0.31; the two declared task classes resolved to two distinct local models, and the host-recorded effective metadata matched each route. Fixture mode is plumbing evidence only, not live evidence, and no remote cloud-provider live claim is made.
