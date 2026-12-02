# Claim-to-evidence register

Evidence cutoff: 2026-12-02. An executed claim must name a revision, command or test and its scope.

## Current paired runtime evidence

Source implementation `c514ae2`, source digest `8568929193fc6dc1dcbe960670cff1b7025da21859f0ffc7aa7f7be1d84fc374` over `package.json`, `package-lock.json`, `tsconfig.base.json`, `tsconfig.json`, `vitest.config.ts` and `packages/` / `scripts/`.

| Record | Environment | Typecheck | Conformance suite | Loopback review demo |
|---|---|---:|---:|---|
| Darwin | macOS kernel 27.2.0, arm64, Node 26.10.0, profile `darwin-local` | exit 0 | 291 passed, 0 failed, 2 Linux-only checks skipped | advanced once; Pi veto denied; zero `tool.effect`; startup 41.8 ms, review 96.0 ms, peak RSS 100,400 KiB |
| Native Linux | Linux 6.8.0-149-generic, x86-64, Node 22.23.1, profile `native-linux` | exit 0 | 293 passed, 0 failed | advanced once; Pi veto denied; zero `tool.effect`; startup 162.7 ms, review 226.2 ms, peak RSS 104,832 KiB |
| [Linux container][container] | Docker 29.5.2 (Colima), arm64, Alpine/Node 26.10.0, profile `linux-container` | exit 0 | 293 passed, 0 failed | advanced once; Pi veto denied; zero `tool.effect`; startup 42.8 ms, review 95.8 ms, peak RSS 123,516 KiB |

[container]: https://github.com/dragoshont/self-kernel-research/tree/54a25c2ffef8607d48ceeffc65022e09efb7411f/evidence/linux-container

Machine-readable records:

- `evidence/latest.json` and `evidence/vitest.json` — Darwin;
- `evidence/native-linux/latest.json` and `evidence/native-linux/vitest.json` — native Linux;
- `evidence/platform-comparison.json` — digest comparison and protected-trace comparison;
- `evidence/experiments/experiment-b.json` — Experiment B: three matched gated/ungated pairs on one machine, a real SQLite milestone advance, 14/14 invariants, in-process ES256 review transport, no tool executor and single-run samples;
- `evidence/experiments/experiment-c.json` — Experiment C: live pre-request provider and model routing on the installed OpenCode CLI v2.0.31; two declared task classes resolved to two distinct local models, `local-omlx/Qwen3.8-Flash-Next-oQ5e-WLSRefit-MTP` and `local-qwen-4b/qwen3-4b-q4`, and the host-recorded effective metadata compared equal; deny-all verified via `session.get`; 2/2 lanes and 7/7 zero-funded negative controls passed; the gate probes and all seven negative controls are in-process fixture probes separate from generation; both live lanes are served by local inference processes, so no remote cloud-provider or cross-vendor routing claim is made;
- `evidence/experiments/experiment-a3.json` — Experiment A3: installed OpenCode CLI v2.0.31 with a git-loaded bridge plugin and a Unix-socket kernel gateway. The design has nine controls and fifteen matrix replays. The report binds one exact shell call to the hook's permission transaction by action/session/permission-resource evidence, records terminal host status separately from filesystem effects, and fails on a contradiction. Nine matrix replays have filesystem probes; six have status only. The model continuation is interrupted only after the matching tool part reaches terminal status;
- `evidence/experiments/experiment-b3.json` — Experiment B3: 30/30 two-machine advance pairs across a Mac reviewer and Linux worker — reviews over SSH-forwarded loopback mTLS, the effect sink over loopback HTTP inside the tunnel — with a derived outbox executor, 5 after-advance crashes, 5 pending-kill resumes and exactly one idempotency-keyed sink effect per advance pair, plus one reject control and 3 setup-kill negatives. In this record `totals.pairs` counts only the 30 advance pairs, the `pairs` array also carries the reject control and the setup-kill negatives (34 entries), and `totals.passed` counts all 34;
- `evidence/opencode-native/latest.json` — OpenCode SDK v2.4.3 native custom-tool marker: 5 decision cases each bridged to a kernel decision, a separate configured-deny control, 3 fault cases and a same-provider routing control.

All three demo traces contain the same ordered protected events:

```text
milestone.proposed
review.dispatched
review.received
milestone.advanced
tool.denied
```

Ephemeral task/review IDs, ports, timestamps and certificate fingerprints intentionally differ between records. The dependency source of truth is `package-lock.json`. The contract remains `self.kernel@0.1.0` experimental.

## Physical two-machine evidence

The [historical physical restart run][physical] (2026-11-29, source digest `d70f4daed88b1644677be67102ebb859375fd2b9feb4f929eea3efb827a801a8`) paired a Mac Darwin arm64/Node 26.10.0 worker with a native Linux x86-64/Node 22.23.1 reviewer. The [earlier run](https://github.com/dragoshont/self-kernel-research/tree/82c3cf5/evidence/physical-mac-linux/2026-11-29-run1) has its own runtime digest, `e04fda57c8c22ada4a08a68bf4f5a3acdaa40ba2da9674895fa062eb4fbc0d10`.

[physical]: https://github.com/dragoshont/self-kernel-research/tree/82c3cf5/evidence/physical-mac-linux/2026-11-29-run2

| Physical claim | Executed result | Evidence |
|---|---|---|
| Mac worker and Linux reviewer performed authenticated review | The assigned reviewer returned a signed approval; the worker advanced exactly once and the Pi veto recorded zero effects | `latest.json.result` and `latest.json.restart.finalWorker` |
| Disconnect, timeout and pending restart | REVIEWING task had no result after process stop. The Mac worker timed out and remained blocked. Both processes restarted and the same task, snapshot and attempt completed | `latest.json.restart` |
| Required evidence missing | The reviewer signed `reject`; the worker recorded `rejected` and no advance | `latest.json.negative.missingEvidence` |
| Duplicate, forged, self and stale result | `E_DUPLICATE`, `E_INVALID_RESULT`, `E_DENIED` and `E_STALE_APPROVAL` respectively | `latest.json.negative` |
| Transport boundary | Unpaired client rejected. The app used SSH-forwarded loopback; the separate direct-LAN probe timed out | `latest.json.transport`, `latest.json.negative.unpaired` and `direct-lan.json` |

No Kubernetes or Flux resource was changed, no public service port was opened, and no direct-LAN path was demonstrated.

### Current two-machine effect run (Experiment B3)

Experiment B3 repeats the Mac reviewer / Linux worker topology at `2ede4b6`, source digest `8568929193fc6dc1dcbe960670cff1b7025da21859f0ffc7aa7f7be1d84fc374`, with 30 advance pairs, one reject control and three setup-kill negatives. Review crosses the machine boundary over SSH-forwarded loopback mTLS (`-L 9443` for the reviewer's artifact fetch, `-R 9444` for the review endpoint); the external effect is an idempotency-keyed HTTP POST from the worker-side executor to a sink on the reviewer machine over `-R 18080` — loopback HTTP inside the SSH tunnel, not mTLS.

| Profile | Pairs | Executed result |
|---|---:|---|
| normal | 20 | worker advanced once; the executor was `SIGKILL`ed after the sink write, then reran; the retry was a duplicate delivery and the sink applied one effect for the key |
| after-advance | 5 | worker exited 137 after the durable `advanced` transition; the executor still applied exactly one effect from committed state |
| pending | 5 | the harness killed the worker while `awaiting_review`; the record stores zero pre-resume advances and the durable `awaiting_review` state, and `--resume` completed the same task to one advance and one effect |
| reject control | 1 | a source without `test-trace.txt` was rejected; zero advances and zero applied effects |
| setup-kill | 3 | the worker was `SIGKILL`ed inside the reviewer's processing delay, so the reviewer's artifact fetch failed; the reviewer still recorded a signed reject with a blocking fetch-failure finding, verified against its own certificate, while the worker stayed durable `awaiting_review` with zero advances and zero applied effects |

The executor derives the effect from committed `advanced` transitions outside the kernel transaction. The fixture sink recorded one distinct effect per advance pair and deduplicated executor retries. The local and worker source digests measured before and after the matrix equal the record digest. For each setup-kill case the recorder read the reviewer’s durable task and verified its ES256 reject. The published summary retains the verification flag and the blocking finding (`artifact_unavailable`, `read ECONNRESET`). The worker never received the result, so the milestone remained `awaiting_review`.

## Claims with current evidence

| Claim | Supportable statement | Evidence | Scope / excluded inference |
|---|---|---|---|
| A versioned 0.1 contract exists and typechecks | Manifests, interfaces and payloads are independently named/versioned and semantically validated | current Darwin/Linux typecheck records; contracts tests | Experimental contract only; not an industry standard |
| Manifest requests and grants are distinct and default-deny | Required missing grants fail activation and no policy fallback becomes approval | C09-03/C09-04 paired records | Broker controls host services, not ambient OS authority |
| Mandatory policy is authoritative at protected boundaries | Denial, invalidity, failure or timeout prevents milestone/tool effect according to failure action | C09-05/C09-06/C09-08 paired records | Reviewer semantic quality remains separate |
| A defer creates durable blocked state | A valid defer persists obligation/task identity and blocks transition | C09-07 paired records | Dispatch and network failure modes are bounded by named tests |
| Approval is bound to immutable evidence and attempt | Task, run, milestone, digest, attempt, role and result are checked before consumption | C09-11 paired records | A valid signature does not imply a correct semantic review |
| Milestone transitions and peer tasks survive the tested restart | SQLite preserves the task/digest/attempt. Replaying a committed milestone advance returns the existing transition | C09-10 paired records; platform-specific resume tests | The external tool executor and its transition record are not atomic |
| The same runtime source executes on recorded Mac and Linux hosts | Same source digest, typecheck pass, conformance pass, identical protected demo event trace | current paired records and `evidence/platform-comparison.json` | Exact revision only; not a general compatibility matrix |
| Linux reviewer and local task can progress independently | Local and remote milestones with the same run and milestone IDs advance against their own digests, and overlapping store IDs remain separate | Both C09-14 tests in `evidence/native-linux/vitest.json` | One loopback workload; no multi-tenant OS isolation |
| Pinned peer transport uses maintained TLS and ES256 | mTLS, certificate-derived `kid`, pinned fingerprint and JWS verification are exercised | peer tests on both current records | Self-signed manual pairing, no SPIRE or audit |
| A bounded headless Pi veto preserves tested behavior | Pi 1.7.0 and the kernel adapter load identical upstream source; denial reason and executor calls match for blocked and allowed cases | C09-02 in `pi-native.test.ts` and Vitest reports on all three profiles | Scripted model and instrumented executors; one extension, no UI. The CLI demo continues to use its own pinned fixture |
| Two adapter fixtures agree on one policy | Pi-shaped and OpenCode-shaped fixtures reach the expected kernel decisions on five shared inputs | C09-20/C09-21/C09-22 in `opencode-adapter.test.ts` on all three profiles | Kernel adapter parity for one rule; no installed-harness integration |
| OpenCode's native permission API agrees on five decisions | In-process OpenCode SDK 2.4.3 returned the same decisions via `ctx.permission.assert` | C09-23 in `opencode-native.test.ts` compares against `fixtures/opencode-native-record.json` | Native assertions were recorded out of band; only the kernel side exercised an instrumented executor |
| A native OpenCode tool can be gated over kernel RPC | The same five cases produce the same native marker effects with and without the policy bridge. Native explicit denial stays final; unavailable, timed out and invalid kernel replies prevent the marker. | C09-25 and [C09-26 native record](../evidence/opencode-native/latest.json) | Pinned in-process SDK, a scripted provider, one named permission action and a single kernel-hosted policy. |
| The installed CLI bridge returned the kernel decision in the tested cases | The `permission.evaluate` plugin relays shell decisions through the gateway. The report checks terminal host status and any workspace effect against the expected outcome. | Experiment A3; nine controls and fifteen matrix replays | An isolated CLI, the exact commands in the case matrix and a fixed policy rule. The concurrent-load report has no retained record. |
| A two-machine external effect is exactly-once at the sink | 30 pairs each produced one applied idempotency-keyed effect despite executor crashes, worker crashes and pending-kill resumes; duplicate deliveries were recorded but not applied | Experiment B3 record; normal, after-advance, pending, reject-control and setup-kill profiles | Derived outbox outside the kernel transaction; one sink implementation and one SSH-forwarded topology; the sink is reached over loopback HTTP inside the SSH tunnel |
| Resource budgets are bounded in-process | Queue, concurrency, rate, byte and timeout behavior is tested | C09-13 paired records | No cgroup, fuel, Wasm or hostile-native-code containment |
| Observation cannot veto | Sink failure is isolated and cannot become policy authority | paired observation and contract-boundary tests | Best-effort telemetry only |
| Confined Wasm is explicitly refused | `wasm-component` activation fails rather than silently downgrading | C09-04 paired records | No sandbox or component runtime exists |

## Portable and replaceable components

**Installed OpenCode integration:** [A4](../evidence/experiments/experiment-a4.json) at `5b9196f` observed one completed custom tool and one durable transition over a private Unix socket, with OpenCode 2.0.31 and MAI Code 2 max on Darwin arm64. The sidecar owned the frozen-snapshot promotion. The reviewer was a fixture, and the result does not confer authority over OpenCode session progression.

**Installed scenario matrix:** [A5](../evidence/experiments/experiment-a5-live.json) at `c9eb125` used the same installed OpenCode, model, and Unix-socket boundary. Nine of ten fixture scenarios observed the expected tool/effect pair. The unauthorized-review fixture had no host tool invocation, so only its reference rejection was observed. The interruption and initialization cases exercised controller faults, not real reviewer interruption or OpenCode plugin failure.

**Pressure comparison:** [B5](../evidence/experiments/experiment-b5.json) at `9a76ebc` used MAI Code 2 max through the background-service API. A deliberate attempt after a live reviewer rejection advanced without the reference gate and was denied with it. An edit after live approval likewise advanced in the ungated arm and was denied in the gated arm. The prompt-only edit case did not run after the original candidate was rejected.

**Matched hosted workflow:** [B6](../evidence/experiments/experiment-b6.json) at `d97038a` used MAI Code 2 max through isolated OpenCode 2.0.31 on Darwin arm64. All four runnable arms completed 12/12 milestones with 44/44 checks. Twelve installed custom-tool calls bound to twelve distinct durable advances in the shared sidecar. Host context supplied usage for all 156 calls, including 12 added tool-trigger calls; the added triggers took 61.0 seconds cumulatively and total host-reported cost was $0.2617. This single run measures adoption and overhead at the named operation; it shows no quality advantage and no host-native progression guarantee. The completed prior B6 round remains retained at [`experiment-b6-c9d84a1.json`](../evidence/experiments/experiment-b6-c9d84a1.json).

**Independent contract consumer:** The [historical publisher audit record](../scripts/independent-host/evidence/audit-regression-2026-12-01.json) records 91 passing selected tests and three real crash checkpoints at its 2026-12-01 revision; at that revision the extension loaded the reference package for its error type and the facade comparison remained partial. The current [follow-up record](../scripts/independent-host/evidence/api-gap-resolution-2026-12-02.json) at `c514ae2` passed 114 tests with one Linux-only check skipped on Darwin and zero failures. The unchanged extension resolves zero kernel modules, all four independent/reference scenarios match on protected decisions and transition counts, and the unpaired negative remains fail-closed. Revoked fingerprints and retired legacy identities are not re-pairable. See the [reproduction guide](../scripts/independent-host/README.md).

**Hosted router swap:** The [hosted C](../evidence/experiments/experiment-c-hosted.json) record at `b0a5abf` shows the fixed and task-class routers completing the same TypeScript task on MAI Code 2 max and GPT‑6.1 Terra max respectively, on OpenCode 2.0.31 using its background-service API. Both use GitHub Copilot; the caller selects each route before opening its session.

## Claims deliberately not supported

| Claim | Current evidence status | Required evidence before enabling the claim |
|---|---|---|
| The portable review component controls OpenCode's own session progression (assignment A) | **NOT EXPOSED BY THE PINNED API** — A5 and B6 protect a named adapter-owned operation | A supported host-owned hook with durable rejection, retry and stale-approval semantics, tested against observable effects |
| Mandatory review improves coding quality (assignment B) | **NO ADVANTAGE SHOWN** — B4 and B6 finished with equal pinned check totals within each round. B5 demonstrates enforcement under deliberate pressure | A larger comparison with independent outcome assessment and sufficient variation to estimate review and task-quality differences |
| Native in-session router replaceability (assignment C) | **CALLER-SIDE SWAP ONLY** — fixed and task-class routers passed the pinned task on distinct local routes and, separately, on distinct hosted routes on one provider; authority probes ran separately | A supported native host seam and effective model readback across a switch in the same session |
| General Mac/Linux portability | **EXACT REVISION ONLY** | Versioned release matrix across OS versions, architectures, Node versions and filesystems |
| General Pi-host semantic equivalence | **NARROW NATIVE RESULT ONLY** | Differential traces for additional extensions, interactive UI, tool rewriting and additional hook types |
| Full A2A, ACP or AHP compatibility | **NOT IMPLEMENTED** | Official protocol vectors, independent clients and negative interoperability tests |
| Production physical network operation | **TUNNELED RUN ONLY** | Successful direct route and firewall/TLS diversity, sustained latency/partition/chaos records |
| Confined-Wasm implementation | **REFUSED BY DESIGN** | Selected Wasmtime/Extism experiment with cancellation, memory, filesystem and cross-platform evidence |
| Plugin marketplace/update integrity | **DEFERRED** | Publisher verification, pinned artifact signatures, revocation and update-policy design |
| Native subprocess is sandboxed | **FALSE CLAIM; NOT MADE** | Tested OS/Wasm boundary and a documented adversarial threat model |
| Reviewer result implies correct assessment | **NOT CLAIMED** | Separate task-quality evaluation against human or independent-model ground truth |
| Stable public API or production readiness | **NOT CLAIMED** | Multiple implementations, migration policy, independent audit and broader conformance |

## Evidence maintenance rules

1. Each claim must name a revision or source digest, command/test and recorded environment.
2. If a platform was not run, keep `NOT EXECUTED`; do not point to a Docker provision as a physical result.
3. If a test passes through a mock or fixture, name the mocked property and the remaining native property.
4. A peer signature proves only the pinned role/result binding, not semantic correctness or peer benevolence.
5. A source/dependency digest is provenance input, not proof that code is safe.
6. Physical evidence must identify its transport: direct LAN, SSH tunnel, VPN, Kubernetes network or another path.
7. Update this table immediately when a conformance row changes, including regressions and removed capabilities.

The detailed matrix is `docs/conformance.md`; explicit gaps and non-goals are `docs/unsupported.md`.
