# Claim-to-evidence register

Evidence cutoff: 2026-11-30. An executed claim must name a revision, command or test and its scope.

## Current paired runtime evidence

Source digest: `939f0fa43516fe02cf90ff0c8631d9a2162b3d3534fad8ef1d002d4337f49250` over `package.json`, `package-lock.json`, `tsconfig.base.json`, `tsconfig.json`, `vitest.config.ts` and `packages/` / `scripts/`.

| Record | Environment | Typecheck | Conformance suite | Loopback review demo |
|---|---|---:|---:|---|
| Darwin | macOS kernel 27.2.0, arm64, Node 26.10.0, profile `darwin-local` | exit 0 | 139 passed, 0 failed, 2 Linux-only checks skipped | advanced once; Pi veto denied; zero `tool.effect` |
| Native Linux | Linux 6.8.0-149-generic, x86-64, Node 22.23.1, profile `native-linux` | exit 0 | 141 passed, 0 failed | advanced once; Pi veto denied; zero `tool.effect` |
| [Linux container][container] | Docker 29.5.2 (Colima), arm64, Alpine/Node 26.10.0, profile `linux-container` | exit 0 | 141 passed, 0 failed | advanced once; Pi veto denied; zero `tool.effect` |

[container]: https://github.com/dragoshont/self-kernel-research/tree/82c3cf5/evidence/linux-container

Machine-readable records:

- `evidence/latest.json` and `evidence/vitest.json` — Darwin;
- `evidence/native-linux/latest.json` and `evidence/native-linux/vitest.json` — native Linux;
- `evidence/platform-comparison.json` — digest comparison and protected-trace comparison;
- `evidence/experiments/experiment-b.json` — Experiment B: three matched gated/ungated pairs on one machine, a real SQLite milestone advance, 14/14 invariants, in-process ES256 review transport, no tool executor and single-run samples;
- `evidence/experiments/experiment-c.json` — Experiment C: live pre-request provider and model routing on the installed OpenCode CLI v2.0.31; 2 declared task classes, but at record time only the local `local-omlx` model was served, so both lanes resolve to it; deny-all verified via `session.get`; 2/2 lanes and 7/7 zero-funded negative controls passed; gate probes are in-process and separate from generation, with no cross-provider or second-model live claim;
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
| Resource budgets are bounded in-process | Queue, concurrency, rate, byte and timeout behavior is tested | C09-13 paired records | No cgroup, fuel, Wasm or hostile-native-code containment |
| Observation cannot veto | Sink failure is isolated and cannot become policy authority | paired observation and contract-boundary tests | Best-effort telemetry only |
| Confined Wasm is explicitly refused | `wasm-component` activation fails rather than silently downgrading | C09-04 paired records | No sandbox or component runtime exists |

## Claims deliberately not supported

| Claim | Current evidence status | Required evidence before enabling the claim |
|---|---|---|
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
