# Experimental 0.1 conformance and evidence map

Source: research document section 9. The row IDs below are local identifiers, not an external standard. Every row ends in executable evidence or an explicit narrow/`NOT EXECUTED` result.

**Current reference run:** 2026-11-30, source digest `cad80272f9f9133f4d7ac4f2689052128a3dc14b6ec4c914c2119bca0cda3d13`.

| Record | Environment | Result | Evidence |
|---|---|---:|---|
| Darwin | macOS kernel 27.2.0, arm64, Node 26.10.0 | typecheck 0; 37 suites; 112 passed; 2 Linux-only checks skipped | `evidence/latest.json`, `evidence/vitest.json`, `evidence/local-demo.stdout.json` |
| Native Linux | Linux 6.8.0-149-generic, x86-64, Node 22.23.1 | typecheck 0; 37 suites; 114 passed; 0 failed | `evidence/native-linux/latest.json`, `evidence/native-linux/vitest.json`, `evidence/native-linux/local-demo.stdout.json` |
| Linux container | Docker 29.5.2 (Colima), arm64, Node 26.10.0 Alpine | typecheck 0; 37 suites; 114 passed; loopback demo passed | [container evidence][container] |

| Cross-record comparison | Same runtime source digest; ephemeral identity/port/time differences ignored | matching protected demo event traces and zero veto effect | `evidence/platform-comparison.json` |

This run supersedes the 2026-11-29 paired reference run `d70f4daed88b1644677be67102ebb859375fd2b9feb4f929eea3efb827a801a8`: the artifact symlink-rejection check is no longer platform-gated, so Darwin and Linux execute identical code paths and a Linux host that cannot create symlinks fails the test instead of skipping it.

The platform pair proves the exact source revision and recorded harnesses. It does not establish equivalence across every OS version, architecture, Node minor version, filesystem or network configuration.

**[Current physical record][physical]:** native Mac worker and Linux reviewer at the current source digest, connected by SSH-forwarded loopback. The separate direct-LAN listener probe timed out. The [earlier physical record](https://github.com/dragoshont/self-kernel-research/tree/main/evidence/physical-mac-linux/2026-11-29-run1) remains historical.

[physical]: https://github.com/dragoshont/self-kernel-research/tree/main/evidence/physical-mac-linux/2026-11-29-run2
[container]: https://github.com/dragoshont/self-kernel-research/tree/main/evidence/linux-container

## Status vocabulary

- **PASSED — paired local:** the named test executed in both current Darwin and native-Linux records and asserted the protected effect/trace outcome.
- **PASSED — tunneled physical:** the named procedure ran on the physical Mac and Linux machines over SSH-forwarded loopback at the current digest.
- **PARTIAL — local:** some mechanism was exercised, but the row's full source/native/physical prerequisite is missing.
- **NOT EXECUTED:** no result supports the platform or experiment named by the research row.
- **DESIGN-ONLY:** declaration or rejection exists but the underlying runtime capability has not run.

A passing unit test is never promoted to Linux, native-harness or two-machine evidence.

## §9 row map

| ID | Research row | Status | Executed / planned evidence | What remains outside the claim |
|---|---|---|---|---|
| C09-01 | Same module on Mac and Linux | **PASSED — exact revision** | Paired Darwin/Linux records share digest `d70f4dae…01a8`; typecheck and loopback demo pass on both and emit the same protected event trace (`milestone.proposed`, `review.dispatched`, `review.received`, `milestone.advanced`, `tool.denied`) | The Node versions differ (26.10.0 vs 22.23.1), Darwin skips the two C09-14 checks, and no broader OS/filesystem compatibility matrix was run |
| C09-02 | Same foreign plugin through an adapter | **PASSED — bounded native comparison** | `pi-native.test.ts` hashes the unmodified upstream `permission-gate.ts`, runs it in Pi 1.7.0 and through the TypeScript adapter, and compares the denial reason and executor calls for two cases | Pi gets a scripted model response and an instrumented executor. Comparison covers headless `tool_call` only; Pi's native error result maps to kernel denial; interactive UI and tool rewriting are unsupported |
| C09-03 | Missing required capability | **PASSED — paired local** | `C09-03` in `kernel-gate.test.ts` and `contract-boundary.test.ts`: activation fails, `extension.failed` contains `E_CAPABILITY_DENIED`, and no activation or policy fallback becomes approval | No OS process confinement is inferred |
| C09-04 | Unsupported mandatory security property | **PASSED — paired local** | `C09-04` tests in `kernel-gate.test.ts`, `peer-a2a.test.ts`, `contract-boundary.test.ts`: unsupported Pi hooks, `confined-wasm`, non-reviewer artifact access and wrong peer binding reject | Wasm activation and production identity infrastructure are not implemented |
| C09-05 | Policy ordering | **PASSED — paired local** | `C09-05` in `kernel-gate.test.ts` asserts ascending priority with extension-ID tie break and trace order | No cross-host ordering comparison |
| C09-06 | Veto semantics | **PASSED — paired local** | `C09-06` in `kernel-gate.test.ts`: pinned Pi `tool:before` denial occurs before executor/effect; no `tool.effect` is recorded; observation cannot claim policy | External executors cannot be rolled back after an effect already begins |
| C09-07 | Deferred review | **PASSED — loopback and tunneled physical** | Gate/peer tests and the [physical record][physical] show the worker stayed blocked until approval. A separate physical review rejected a snapshot without required evidence and never advanced | Physical transport was SSH-forwarded loopback; the reviewer checks evidence procedurally |
| C09-08 | Plugin crash or timeout | **PASSED — paired local** | In-process plus `rpc-boundary.test.ts` child-process crash/timeout; mandatory failure denies, and an unrelated optional observation module remains active | Native process authority remains unconfined; no OS-kill/restart policy beyond the local trusted process |
| C09-09 | Cancellation | **PASSED — paired local (bounded)** | `C09-09` gate/contract/adapter tests: cancelled run cannot advance; pre-abort or cancellation during activation prevents a tool effect; abort during hook stops later hooks | Arbitrary native code is cooperative only; a physical external side effect started before cancellation may be non-reversible |
| C09-10 | Restart | **PASSED — loopback and tunneled physical** | The reviewer stopped with a pending result; the Mac worker timed out and exited while blocked. After restarting both, the worker used `--resume`, the same task/digest/attempt completed, and the gate advanced once | No general supervisor or network-partition matrix |
| C09-11 | Stale or replayed approval | **PASSED — loopback and tunneled physical** | `C09-11` covers duplicate ID, assigned identity, expiry, revocation and superseded attempts. The physical record includes duplicate delivery, superseded snapshots and self-approval rejection | No distributed clock-skew matrix |
| C09-12 | Forged peer | **PASSED — loopback and tunneled physical** | Loopback covers pin mismatch, wrong JWS key, revocation, SPIFFE mismatch and active-key replacement. Physical: the unpaired TLS client and a stranger-signed review were both rejected | No mDNS or persistent adversary study |
| C09-13 | Resource exhaustion | **PASSED — unit/local** | `C09-13` in `budget.test.ts` and adapter-edge/size tests: concurrency/queue/rate bounds, timeout/cancel, late rejection containment, request bytes and Pi action bytes | No OS-memory cgroup, fuel/epoch or native process resource exhaustion evidence |
| C09-14 | Concurrent tasks on Linux | **PASSED — native Linux loopback** | `linux-task-separation.test.ts` checks overlapping store IDs; `peer-a2a.test.ts` advances a local milestone on the reviewer host while a remote review with matching run/milestone IDs is pending, then completes the remote review against its own digest | One native Linux loopback workload; no OS sandbox or multi-tenant workload claim |
| C09-15 | Adapter data edges | **PASSED — paired local** | `adapter-edges.test.ts`: optional field absent, oversize pre-hook denial, sync throw, async rejection, scalar/boolean/unknown-key result, pre-abort, mid-hook abort and cancelled-run behavior | These edge cases exercise the kernel adapter; native differential coverage is the smaller C09-02 profile |
| C09-20 | Same module on a second host | **PASSED — paired local (three profiles)** | `opencode-adapter.test.ts` C09-20: the bounded OpenCode adapter enforces the pinned permission-gate veto across the five-case `cross-harness-matrix`; denied actions never reach the executor and the denial reason is the plugin's own `event.message` | One gate rule (`rm -rf`), the `permission.evaluate` surface only; not a statistical claim |
| C09-21 | One policy, two harnesses | **PASSED — paired local (three profiles)** | `opencode-adapter.test.ts` C09-21: the same deny-`rm -rf` policy, written as a native Pi `tool_call` veto and a native OpenCode `permission.evaluate` veto, is replayed through two kernels and reaches identical allow/deny for every matrix case, matching the declared matrix (so parity is not degenerate) | Two independent plugin forms for two hosts; reasons are host-specific by design; only the decision is compared |
| C09-22 | Unsupported second-host surface | **PASSED — paired local (three profiles)** | `opencode-adapter.test.ts` C09-22: a non-`evaluate` permission hook or any non-`permission` context domain fails activation with `extension.failed`/`E_UNSUPPORTED_SEMANTICS` and then denies (fail-closed); an interactive `ask` result also fails closed with no `tool.effect` | Only `permission.evaluate` is adapted; tool/chat/shell hooks and `ask` escalation are declared unsupported, not downgraded |
| C09-23 | Second-host native differential | **PASSED — recorded native differential** | `opencode-native.test.ts`: verifies `fixtures/opencode-native-record.json` (a digest-sealed record produced by a **real in-process OpenCode 2.4.3 host** — `OpenCode.create` from `@opencode/sdk`, gate denying `rm -rf`, commands submitted through the host's own `ctx.permission.assert`) and shows the bounded adapter reproduces the real engine's decisions and protected-effect set exactly | The `@opencode/sdk` (~400 MB, native install script) is deliberately **not** a CI dependency, so the native engine is captured out-of-band by `scripts/record-opencode-native.ts`; one OpenCode version, in-process SDK (not the CLI binary) |

## Additional contract evidence

- `packages/kernel/src/artifacts.test.ts`: content-addressed snapshots, SHA/size checks, traversal/symlink refusal, file/count/total limits and idempotent snapshot creation.
- `packages/kernel/src/budget.test.ts`: FIFO semaphore, timeout/cancellation, token refill/cap and combined request-budget stats.
- `packages/modules/observability/src/index.test.ts`: valid JSONL, sink failure isolation, rotation, counters and idempotent close.
- `packages/conformance/test/contract-boundary.test.ts`: current-run grant scoping, invalid interface direction, required capability denial, reserved trust-class refusal, pre-effect cancellation, concurrent action-ID exactly-once behavior, and observation sink failure.

## Reproduction commands

On each target machine:

```bash
npm ci
npm run typecheck
npm test
npm run demo -- --state-dir .demo-run
```

Record and compare the exact runtime digests and protected demo traces. Run the first two commands on their respective hosts and copy the Linux evidence directory to the Darwin checkout before comparing:

```bash
SELF_EXECUTION_PROFILE=darwin-local npm run evidence
SELF_EXECUTION_PROFILE=native-linux SELF_EVIDENCE_DIR=evidence/native-linux npm run evidence
npm run evidence:platform -- --darwin evidence/latest.json --linux evidence/native-linux/latest.json
```

Reproduce the [Linux container run][container]:

```bash
./scripts/run-linux.sh
```

See the [physical two-machine procedure](two-kernel-demo.md) and [current result][physical].

## Evidence rules for future runs

A result file for C09-01 or C09-14 must include:

- machine and OS release/architecture;
- Node and package-lock artifact;
- extension/provenance digest;
- kernel profile and module runtime;
- protected transition/event types and counts;
- test command and raw exit status;
- reviewer/worker task IDs if the row is distributed.

A two-machine run must additionally record independently generated identity fingerprints, paired endpoints, TLS failure positives, source snapshot digest, signed review ID and task/attempt binding.
