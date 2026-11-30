# Experimental 0.1 conformance and evidence map

Source: research document section 9. The row IDs below are local identifiers, not an external standard. Every row ends in executable evidence or an explicit narrow/`NOT EXECUTED` result.

**Current reference run:** 2026-11-30, source digest `dfa1a147cf5ef589b1be89b55991daaef1e6ba1be0b27a2c1f67cca1fafd7a44`.

| Record | Environment | Result | Evidence |
|---|---|---:|---|
| Darwin | macOS kernel 27.2.0, arm64, Node 26.10.0 | typecheck 0; 42 suites; 139 passed; 2 Linux-only checks skipped | `evidence/latest.json`, `evidence/vitest.json`, `evidence/local-demo.stdout.json` |
| Native Linux | Linux 6.8.0-149-generic, x86-64, Node 22.23.1 | typecheck 0; 42 suites; 141 passed; 0 failed | `evidence/native-linux/latest.json`, `evidence/native-linux/vitest.json`, `evidence/native-linux/local-demo.stdout.json` |
| Linux container | Docker 29.5.2 (Colima), arm64, Node 26.10.0 Alpine | typecheck 0; 42 suites; 141 passed; loopback demo passed | [container evidence][container] |

| Cross-record comparison | Same runtime source digest; ephemeral identity/port/time differences ignored | matching protected demo event traces and zero veto effect | `evidence/platform-comparison.json` |

This run supersedes the 2026-11-29 paired reference run `d70f4daed88b1644677be67102ebb859375fd2b9feb4f929eea3efb827a801a8`. The artifact symlink-rejection check now runs on both Darwin and Linux; a host that cannot create the fixture symlink fails the test.

The platform pair proves the exact source revision and recorded harnesses. It does not establish equivalence across every OS version, architecture, Node minor version, filesystem or network configuration.

## Additional experiment records

| Record | Scope |
|---|---|
| [`evidence/experiments/experiment-b.json`](../evidence/experiments/experiment-b.json) | Experiment B: three matched gated/ungated pairs on one machine, a real SQLite milestone advance, all 14 invariants passed, in-process ES256 review transport, no tool executor and single-run samples. |
| [`evidence/experiments/experiment-a3.json`](../evidence/experiments/experiment-a3.json) | Experiment A3: installed OpenCode CLI v2.0.31 with a git-loaded bridge plugin whose `permission.evaluate` hook calls the kernel over a Unix-socket gateway. 24/24 cases. Nine strict cases assert host and kernel together: a gated allow executed a real `printf` effect, a gated deny left `sentinel.txt` intact, the ungated control deleted it, the host-native exact-command deny blocked before the plugin, and four transport faults (`exit`, `timeout`, `malformed`, `unavailable`) each denied with zero effect. The remaining fifteen cases replay the five shared decisions three times each and record the kernel ledger decision and the measured host outcome separately; in this run the ledger was correct 15/15 and the host enforced 15/15, and the two workspace-local decisions (six replays) count as enforced only when the command's effect is absent from the filesystem. Observation only; the CLI prompt and tool run are real, the reviewer policy is a fixed test rule. The retained record is an isolated run: one operator-observed run performed concurrently with a container image build produced a late-deny on `matrix-rm_rf_leading` (kernel deny recorded, host tool reported completed), and fail-closed behavior under host CPU starvation is not claimed. |
| [`evidence/experiments/experiment-b3.json`](../evidence/experiments/experiment-b3.json) | Experiment B3: 30/30 two-machine advance pairs plus one reject control and 3 setup-kill negatives. A macOS reviewer and a Linux worker exchanged reviews over SSH-forwarded loopback mTLS; a separate worker-side executor reconciled committed `advanced` transitions into an idempotency-keyed sink on the reviewer machine. 20 normal pairs, 5 worker crashes after the durable advance (`SIGKILL`, exit 137) and 5 harness kills while `awaiting_review` (the record stores the durable pre-resume state) resumed to one advance; every pair produced one sink effect, and post-sink executor crashes retried as duplicates. The external effect is derived outside the kernel transaction. In each setup-kill negative the worker died inside the reviewer's delay, so the reviewer's artifact fetch failed; the record keeps the reviewer's verified signed reject with a blocking fetch-failure finding and shows zero advances and zero applied effects. |
| [`evidence/experiments/experiment-c.json`](../evidence/experiments/experiment-c.json) | Experiment C: live pre-request provider and model routing on the installed OpenCode CLI v2.0.31 over two declared task classes. The lanes resolved to two distinct local models — `local-omlx/Qwen3.8-Flash-Next-oQ5e-WLSRefit-MTP` (9,363 ms) and `local-qwen-4b/qwen3-4b-q4` (3,703 ms) — and both host-recorded effective metadata compared equal. Deny-all was verified through `session.get`; 2/2 lanes and 7/7 zero-funded negative controls passed. Gate probes are in-process and separate from generation; no remote cloud-provider live claim is made. |
| [`evidence/opencode-native/latest.json`](../evidence/opencode-native/latest.json) | Real OpenCode SDK v2.4.3 native custom-tool marker: 5 decision cases each bridged to a kernel decision, a separate configured-deny control, 3 fault cases and a same-provider routing control. |

**[Historical physical restart record][physical]:** native Mac worker and Linux reviewer at source digest `d70f4dae…01a8`, connected by SSH-forwarded loopback. The separate direct-LAN listener probe timed out. The [earlier physical record](https://github.com/dragoshont/self-kernel-research/tree/82c3cf5/evidence/physical-mac-linux/2026-11-29-run1) has runtime digest `e04fda57…`.

[physical]: https://github.com/dragoshont/self-kernel-research/tree/82c3cf5/evidence/physical-mac-linux/2026-11-29-run2
[container]: https://github.com/dragoshont/self-kernel-research/tree/c8d756d78cedd66eb62f74549829988f531d30b3/evidence/linux-container

## Status vocabulary

- **PASSED — paired local:** the named test executed in both current Darwin and native-Linux records and asserted the protected effect/trace outcome.
- **PASSED — tunneled physical:** the named procedure ran on the physical Mac and Linux machines over SSH-forwarded loopback at the historical digest named above.
- **PARTIAL — local:** some mechanism was exercised, but the row's full source/native/physical prerequisite is missing.
- **NOT EXECUTED:** no result supports the platform or experiment named by the research row.
- **DESIGN-ONLY:** declaration or rejection exists but the underlying runtime capability has not run.

A passing unit test is never promoted to Linux, native-harness or two-machine evidence.

## §9 row map

| ID | Research row | Status | Executed / planned evidence | What remains outside the claim |
|---|---|---|---|---|
| C09-01 | Same module on Mac and Linux | **PASSED — exact revision** | The paired Darwin/Linux records share the current reference digest; typecheck and loopback demo pass on both and emit the same protected event trace (`milestone.proposed`, `review.dispatched`, `review.received`, `milestone.advanced`, `tool.denied`) | The Node versions differ (26.10.0 vs 22.23.1), Darwin skips the two C09-14 checks, and no broader OS/filesystem compatibility matrix was run |
| C09-02 | Same foreign plugin through an adapter | **PASSED — bounded native comparison** | `pi-native.test.ts` hashes the unmodified upstream `permission-gate.ts`, runs it in Pi 1.7.0 and through the TypeScript adapter, and compares the denial reason and executor calls for two cases | Pi gets a scripted model response and an instrumented executor. Comparison covers headless `tool_call` only; Pi's native error result maps to kernel denial; interactive UI and tool rewriting are unsupported |
| C09-03 | Missing required capability | **PASSED — paired local** | `C09-03` in `kernel-gate.test.ts` and `contract-boundary.test.ts`: activation fails, `extension.failed` contains `E_CAPABILITY_DENIED`, and no activation or policy fallback becomes approval | No OS process confinement is inferred |
| C09-04 | Unsupported mandatory security property | **PASSED — paired local** | `C09-04` tests in `kernel-gate.test.ts`, `peer-a2a.test.ts`, `contract-boundary.test.ts`: unsupported Pi hooks, `confined-wasm`, non-reviewer artifact access and wrong peer binding reject | Wasm activation and production identity infrastructure are not implemented |
| C09-05 | Policy ordering | **PASSED — paired local** | `C09-05` in `kernel-gate.test.ts` asserts ascending priority with extension-ID tie break and trace order | No cross-host ordering comparison |
| C09-06 | Veto semantics | **PASSED — paired local** | `C09-06` in `kernel-gate.test.ts`: pinned Pi `tool:before` denial occurs before executor/effect; no `tool.effect` is recorded; observation cannot claim policy | External executors cannot be rolled back after an effect already begins |
| C09-07 | Deferred review | **PASSED — loopback and tunneled physical** | Gate/peer tests and the [physical record][physical] show the worker stayed blocked until approval. A separate physical review rejected a snapshot without required evidence and never advanced. Experiment B3 adds 30 advance pairs and a reject control at the current digest | Physical transport was SSH-forwarded loopback; the reviewer checks evidence procedurally |
| C09-08 | Plugin crash, timeout or invalid RPC | **PASSED — paired local** | `rpc-boundary.test.ts` covers child-process crash/timeout, invalid wire envelopes and invalid JSON. A mandatory protocol-error policy denies both milestone and tool effects even when crash behavior is optional. Graceful shutdown reports success or failure as observed. | Native process authority remains unconfined; no general supervisor or restart policy |
| C09-09 | Cancellation | **PASSED — paired local (bounded)** | `C09-09` gate/contract/adapter tests: cancelled run cannot advance; pre-abort or cancellation during activation prevents a tool effect; abort during hook stops later hooks | Arbitrary native code is cooperative only; a physical external side effect started before cancellation may be non-reversible |
| C09-10 | Restart | **PASSED — loopback and tunneled physical** | The reviewer stopped with a pending result; the Mac worker timed out and exited while blocked. After restarting both, the worker used `--resume`, the same task/digest/attempt completed, and the gate advanced once. Experiment B3 repeats this for 5 pending-kill pairs and 5 after-advance crashes, each completing to one advance and one sink effect | No general supervisor or network-partition matrix |
| C09-11 | Stale or replayed approval | **PASSED — loopback and tunneled physical** | `C09-11` covers duplicate ID, assigned identity, expiry, revocation and superseded attempts. The physical record includes duplicate delivery, superseded snapshots and self-approval rejection | No distributed clock-skew matrix |
| C09-12 | Forged peer | **PASSED — loopback and tunneled physical** | Loopback covers pin mismatch, wrong JWS key, revocation, SPIFFE mismatch and active-key replacement. Physical: the unpaired TLS client and a stranger-signed review were both rejected | No mDNS or persistent adversary study |
| C09-13 | Resource exhaustion | **PASSED — unit/local** | `C09-13` in `budget.test.ts` and adapter-edge/size tests: concurrency/queue/rate bounds, timeout/cancel, late rejection containment, request bytes and Pi action bytes | No OS-memory cgroup, fuel/epoch or native process resource exhaustion evidence |
| C09-14 | Concurrent tasks on Linux | **PASSED — native Linux loopback** | `linux-task-separation.test.ts` checks overlapping store IDs; `peer-a2a.test.ts` advances a local milestone on the reviewer host while a remote review with matching run/milestone IDs is pending, then completes the remote review against its own digest | One native Linux loopback workload; no OS sandbox or multi-tenant workload claim |
| C09-15 | Adapter data edges | **PASSED — paired local** | `adapter-edges.test.ts`: optional field absent, oversize pre-hook denial, sync throw, async rejection, scalar/boolean/unknown-key result, pre-abort, mid-hook abort and cancelled-run behavior | These edge cases exercise the kernel adapter; native differential coverage is the smaller C09-02 profile |
| C09-20 | Kernel veto via the OpenCode adapter | **PASSED — three reference profiles** | `opencode-adapter.test.ts`: denied cases never reach the kernel's instrumented executor; the adapter passes through the fixture's denial reason | One text-match rule and the bounded `permission.evaluate` facade |
| C09-21 | Decision parity across two adapters | **PASSED — three reference profiles** | `opencode-adapter.test.ts`: independently authored Pi-shaped and OpenCode-shaped fixtures produce the expected allow/deny decisions in two separate kernel instances on the same five cases | Fixture comparison through the kernel, with no native host in this test |
| C09-22 | Unsupported OpenCode adapter surface | **PASSED — tested cases on three reference profiles** | `opencode-adapter.test.ts`: the tested unsupported registration and domain access cause a denial; `ask` denies with no `tool.effect` | Runtime validation of malformed effects and other untested inputs remains open |
| C09-23 | Native OpenCode permission comparison | **MATCHED — five recorded assertions** | `opencode-native.test.ts` compares kernel decisions and instrumented executor calls with the decisions in `fixtures/opencode-native-record.json`. The native SDK 2.4.3 side called `ctx.permission.assert` and executed no tool. | CI replays the checked-in fixture. An audit rerun reproduced the five decisions but the committed recorder emitted `unknown` SDK and plugin version fields. |
| C09-24 | Malformed OpenCode adapter input | **PASSED — conformance** | `opencode-adapter.test.ts`: malformed input and unsupported or late hook behavior cannot authorize the test effect | Bounded hook facade inside the kernel |
| C09-25 | OpenCode bridge decision handling | **PASSED — conformance** | `opencode-bridge.test.ts`: checks request correlation, malformed responses, timeout, and preservation of native ask/deny semantics | Uses a test transport; C09-26 exercises the native host and real RPC |
| C09-26 | Native OpenCode tool through kernel RPC | **PASSED — recorded OpenCode SDK 2.4.3** | [`record-opencode-native.ts`](../scripts/record-opencode-native.ts) exercises a native marker tool. The standalone policy and kernel RPC bridge agree on five cases. A configured deny skips the bridge; an unavailable worker, timeout and invalid response each deny with zero markers. | Dedicated in-process SDK fixture with a scripted provider, one kernel-hosted policy and a named marker action. CI validates the recorded result; the installed CLI was not used for this test. |
| C09-27 | Installed harness enforces the kernel decision | **PASSED — installed CLI bridge** | Experiment A3 pins OpenCode CLI v2.0.31, loads the bridge plugin through the CLI's plugin loader, and drives `permission.evaluate` to the kernel gateway. Allow executes a real effect; deny blocks with `permission.rejected` and preserves the sentinel; faults fail closed | One host, one plugin, a fixed policy rule and a scripted prompt; no general installed-harness compatibility claim |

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
