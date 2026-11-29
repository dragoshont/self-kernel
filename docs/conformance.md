# Experimental 0.1 conformance and evidence map

Source: research document section 9. The row IDs below are local identifiers, not an external standard. Every row ends in executable evidence or an explicit narrow/`NOT EXECUTED` result.

**Current paired reference run:** 2026-11-29, source digest `5653d41070cb30ab6030d78127364ea8582189e27e1fb484e3080f5a09a5f795`.

| Record | Environment | Result | Evidence |
|---|---|---:|---|
| Darwin | macOS kernel 27.2.0, arm64, Node 26.10.0 | typecheck 0; 34 suites; 106 passed; 2 Linux-only checks skipped | `evidence/latest.json`, `evidence/vitest.json`, `evidence/local-demo.stdout.json` |
| Native Linux | Linux 6.8.0-149-generic, x86-64, Node 22.23.1 | typecheck 0; 34 suites; 108 passed; 0 failed | `evidence/native-linux/latest.json`, `evidence/native-linux/vitest.json`, `evidence/native-linux/local-demo.stdout.json` |
| Cross-record comparison | Same runtime source digest; ephemeral identity/port/time differences ignored | matching protected demo event traces and zero veto effect | `evidence/platform-comparison.json` |

The platform pair proves the exact source revision and recorded harnesses. It does not establish equivalence across every OS version, architecture, Node minor version, filesystem or network configuration.

**[Historical physical record][physical]:** runtime source digest `e04fda57c8c22ada4a08a68bf4f5a3acdaa40ba2da9674895fa062eb4fbc0d10`. Its rows are labeled physical-historical because the current paired run above has a later runtime digest.

[physical]: https://github.com/dragoshont/self-kernel-research/tree/main/evidence/physical-mac-linux/2026-11-29-run1

## Status vocabulary

- **PASSED — paired local:** the named test executed in both current Darwin and native-Linux records and asserted the protected effect/trace outcome.
- **PASSED — physical historical:** the named procedure also ran across the recorded physical Mac and Linux machines at an older runtime digest; it is not evidence of the current digest.
- **PARTIAL — local:** some mechanism was exercised, but the row's full source/native/physical prerequisite is missing.
- **NOT EXECUTED:** no result supports the platform or experiment named by the research row.
- **DESIGN-ONLY:** declaration or rejection exists but the underlying runtime capability has not run.

A passing unit test is never promoted to Linux, native-harness or two-machine evidence.

## §9 row map

| ID | Research row | Status | Executed / planned evidence | What remains outside the claim |
|---|---|---|---|---|
| C09-01 | Same module on Mac and Linux | **PASSED — exact revision** | Paired Darwin/Linux records share digest `5653d410…f795`; typecheck and loopback demo pass on both and emit the same protected event trace (`milestone.proposed`, `review.dispatched`, `review.received`, `milestone.advanced`, `tool.denied`) | The Node versions differ (26.10.0 vs 22.23.1), Darwin skips the two C09-14 checks, and no broader OS/filesystem compatibility matrix was run |
| C09-02 | Same foreign plugin through an adapter | **PARTIAL — local** | `C09-02` in `packages/conformance/test/kernel-gate.test.ts`; `packages/modules/pi-adapter/src/pinned/pi-extension.ts` is the pinned `pi-fixture@9f3c2a1` source; supported and unsupported surfaces are in the manifest | This is a fixture, not a comparison with an actual Pi native host. Native Pi trace, source identity and disclosed behavior differences remain unexecuted |
| C09-03 | Missing required capability | **PASSED — paired local** | `C09-03` in `kernel-gate.test.ts` and `contract-boundary.test.ts`: activation fails, `extension.failed` contains `E_CAPABILITY_DENIED`, and no activation or policy fallback becomes approval | No OS process confinement is inferred |
| C09-04 | Unsupported mandatory security property | **PASSED — paired local** | `C09-04` tests in `kernel-gate.test.ts`, `peer-a2a.test.ts`, `contract-boundary.test.ts`: unsupported Pi hooks, `confined-wasm`, non-reviewer artifact access and wrong peer binding reject | Wasm activation and production identity infrastructure are not implemented |
| C09-05 | Policy ordering | **PASSED — paired local** | `C09-05` in `kernel-gate.test.ts` asserts ascending priority with extension-ID tie break and trace order | No cross-host ordering comparison |
| C09-06 | Veto semantics | **PASSED — paired local** | `C09-06` in `kernel-gate.test.ts`: pinned Pi `tool:before` denial occurs before executor/effect; no `tool.effect` is recorded; observation cannot claim policy | External executors cannot be rolled back after an effect already begins |
| C09-07 | Deferred review | **PASSED — current loopback; PASSED — physical historical** | Current: `C09-07` gate/peer tests on both paired records. Physical historical: Mac worker and native Linux reviewer completed run `physical-run`, task `task_a7043f77…036a`, review `rev_2793698a…8f0b`; see the [historical record][physical] | Physical transport was SSH-forwarded loopback, not direct LAN; reviewer procedure is deterministic, not semantic correctness |
| C09-08 | Plugin crash or timeout | **PASSED — paired local** | In-process plus `rpc-boundary.test.ts` child-process crash/timeout; mandatory failure denies, and an unrelated optional observation module remains active | Native process authority remains unconfined; no OS-kill/restart policy beyond the local trusted process |
| C09-09 | Cancellation | **PASSED — paired local (bounded)** | `C09-09` gate/contract/adapter tests: cancelled run cannot advance; pre-abort or cancellation during activation prevents a tool effect; abort during hook stops later hooks | Arbitrary native code is cooperative only; a physical external side effect started before cancellation may be non-reversible |
| C09-10 | Restart | **PASSED — current loopback; PASSED — physical historical** | Current: `C09-10` closes/reopens SQLite, observes a disconnect and a polling timeout while the gate stays blocked, then resumes the original task/digest/attempt. Physical historical: reviewer stopped while task `task_b4cce090…d751` was `reviewing` with `result=null`, then the same task completed after restart | Historical physical record predates the current digest; a production process supervisor and automated chaos matrix remain unexecuted |
| C09-11 | Stale or replayed approval | **PASSED — current loopback; PASSED — physical historical** | Current: `C09-11` covers duplicate review IDs, unassigned paired reviewers, expired results, self approval, revocation and superseded attempts. Physical historical: `E_DUPLICATE`, `E_DENIED` and `E_STALE_APPROVAL` were returned by the Mac kernel after cross-host review | Historical physical record predates the current digest; no distributed clock-skew or network-partition matrix |
| C09-12 | Forged peer | **PASSED — current loopback; PASSED — physical historical** | Current: unpaired mTLS, pinned-fingerprint mismatch, wrong JWS key, revocation, SPIFFE mismatch and active-key replacement are rejected. Physical historical: an unpaired TLS client failed before connection establishment and a stranger-signed review returned `E_INVALID_RESULT` (`kid` mismatch) | Historical physical record predates the current digest; no mDNS, physical network capture or persistent adversary study |
| C09-13 | Resource exhaustion | **PASSED — unit/local** | `C09-13` in `budget.test.ts` and adapter-edge/size tests: concurrency/queue/rate bounds, timeout/cancel, late rejection containment, request bytes and Pi action bytes | No OS-memory cgroup, fuel/epoch or native process resource exhaustion evidence |
| C09-14 | Concurrent tasks on Linux | **PASSED — native Linux loopback** | `linux-task-separation.test.ts` checks overlapping store IDs; `peer-a2a.test.ts` advances a local milestone on the reviewer host while a remote review with matching run/milestone IDs is pending, then completes the remote review against its own digest | One native Linux loopback workload; no OS sandbox or multi-tenant workload claim |
| C09-15 | Adapter data edges | **PASSED — paired local** | `adapter-edges.test.ts`: optional field absent, oversize pre-hook denial, sync throw, async rejection, scalar/boolean/unknown-key result, pre-abort, mid-hook abort and cancelled-run behavior | Pinned fixture/native Pi comparison is still C09-02's missing prerequisite |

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

Linux container path (provided, not claimed as executed):

```bash
./scripts/run-linux.sh
```

See the [physical two-machine procedure](two-kernel-demo.md) and [historical result][physical].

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
