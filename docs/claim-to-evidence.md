# Claim-to-evidence register

Evidence cutoff: 2026-11-29. This register is intentionally conservative. “Code exists” is not evidence that a platform, protocol or security property works; an executed claim must name a revision, command or test and its scope.

## Current paired runtime evidence

Runtime source digest: `97026822492b1001848cca0cfa014a73c5ffad60718e8378c9317c1e68baa47b` over `package.json`, `package-lock.json`, `tsconfig.base.json`, `tsconfig.json`, `vitest.config.ts` and `packages/` / `scripts/`.

| Record | Environment | Typecheck | Conformance suite | Loopback review demo |
|---|---|---:|---:|---|
| Darwin | macOS kernel 27.2.0, arm64, Node 26.10.0, profile `darwin-local` | exit 0 | 101 passed, 0 failed, 1 Linux-only row skipped | advanced once; Pi veto denied; zero `tool.effect` |
| Native Linux | Linux 6.8.0-149-generic, x86-64, Node 22.23.1, profile `native-linux` | exit 0 | 102 passed, 0 failed | advanced once; Pi veto denied; zero `tool.effect` |

Machine-readable records:

- `evidence/latest.json` and `evidence/vitest.json` — Darwin;
- `evidence/native-linux/latest.json` and `evidence/native-linux/vitest.json` — native Linux;
- `evidence/platform-comparison.json` — digest comparison and protected-trace comparison.

Both demo traces contain the same ordered protected events:

```text
milestone.proposed
review.dispatched
review.received
milestone.advanced
tool.denied
```

Ephemeral task/review IDs, ports, timestamps and certificate fingerprints intentionally differ between records. The dependency source of truth is `package-lock.json`. The contract remains `self.kernel@0.1.0` experimental.

## Historical physical two-machine evidence

The physical run at runtime source digest `e04fda57c8c22ada4a08a68bf4f5a3acdaa40ba2da9674895fa062eb4fbc0d10` used a Mac Darwin arm64/Node 26.10.0 worker and a native Ubuntu Linux x86-64/Node 22.23.1 reviewer. It is retained at `https://github.com/dragoshont/self-kernel-research/tree/main/evidence/physical-mac-linux/2026-11-29-run1/` and proves only that revision's recorded procedure, not the current paired runtime digest.

| Physical claim | Executed result | Evidence |
|---|---|---|
| Mac worker and Linux reviewer performed authenticated mTLS review | `physical-run` was blocked, remotely reviewed, approved, advanced and the Pi effect was denied | `physical-success-evidence.json`, `physical-success-signed-review.json`, `linux-reviewer-ready.json` |
| Reviewer restart while pending | `physical-restart-run` remained `reviewing` with `result=null` after process stop, then the same task/digest completed after restart and advanced once with zero effects | `restart-pending-before-stop.json`, `restart-after-stop.json`, `restart-resumed-task.json`, `physical-restart-evidence.json` |
| Duplicate, forged, self-approval and stale approval negatives | `E_DUPLICATE`, `E_INVALID_RESULT`, `E_DENIED` and `E_STALE_APPROVAL` respectively | `restart-duplicate.json`, `restart-forged.json`, `first-self.json`, `first-stale.json` |
| Unpaired client and untrusted transport path | TLS terminated before an unpaired client could retrieve artifacts; direct LAN TCP probe timed out | `unpaired-client.json`, `direct-lan-probe.txt` |
| Transport boundary | Mac and Linux were physical machines and native processes; app endpoints crossed SSH-forwarded loopback | `latest.json.transport`, `ssh-tunnel.log` |

No Kubernetes or Flux resource was changed, no public service port was opened, and no direct-LAN path was demonstrated.

## Claims with current evidence

| Claim | Supportable statement | Evidence | Scope / excluded inference |
|---|---|---|---|
| A versioned 0.1 contract exists and typechecks | Manifests, interfaces and payloads are independently named/versioned and semantically validated | current Darwin/Linux typecheck records; contracts tests | Experimental contract only; not an industry standard |
| Manifest requests and grants are distinct and default-deny | Required missing grants fail activation and no policy fallback becomes approval | C09-03/C09-04 paired records | Broker controls host services, not ambient OS authority |
| Mandatory policy is authoritative at protected boundaries | Denial, invalidity, failure or timeout prevents milestone/tool effect according to failure action | C09-05/C09-06/C09-08 paired records | Reviewer semantic quality remains separate |
| A defer creates durable blocked state | A valid defer persists obligation/task identity and blocks transition | C09-07 paired records | Dispatch and network failure modes are bounded by named tests |
| Approval is bound to immutable evidence and attempt | Task, run, milestone, digest, attempt, role and result are checked before consumption | C09-11 paired records | A valid signature does not imply a correct semantic review |
| Transitions and peer tasks are restart-safe locally | SQLite restart preserves the task/digest/attempt and replay cannot apply another protected effect | C09-10 paired records; platform-specific resume tests | No consensus or exactly-once claim |
| The same runtime source executes on recorded Mac and Linux hosts | Same source digest, typecheck pass, conformance pass, identical protected demo event trace | current paired records and `evidence/platform-comparison.json` | Exact revision only; not a general compatibility matrix |
| Linux reviewer/local task state remains separated in durable storage | Shared IDs do not cross-contaminate kernel store and remote task store on native Linux | C09-14 in `evidence/native-linux/vitest.json` | Storage isolation only; not multi-tenant OS isolation |
| Pinned peer transport uses maintained TLS and ES256 | mTLS, certificate-derived `kid`, pinned fingerprint and JWS verification are exercised | peer tests on both current records | Self-signed manual pairing, no SPIRE or audit |
| A bounded Pi `tool:before` veto precedes effects | Destructive action is denied before the executor and records zero effects | C09-06, C09-15 paired demo records | Pinned fixture only, not native Pi-host equivalence |
| Resource budgets are bounded in-process | Queue, concurrency, rate, byte and timeout behavior is tested | C09-13 paired records | No cgroup, fuel, Wasm or hostile-native-code containment |
| Observation cannot veto | Sink failure is isolated and cannot become policy authority | paired observation and contract-boundary tests | Best-effort telemetry only |
| Confined Wasm is explicitly refused | `wasm-component` activation fails rather than silently downgrading | C09-04 paired records | No sandbox or component runtime exists |

## Claims deliberately not supported

| Claim | Current evidence status | Required evidence before enabling the claim |
|---|---|---|
| General Mac/Linux portability | **EXACT REVISION ONLY** | Versioned release matrix across OS versions, architectures, Node versions and filesystems |
| Native Pi-host semantic equivalence | **PARTIAL fixture only** | Actual pinned Pi source in a native host plus differential traces and effect comparison |
| Full A2A, ACP or AHP compatibility | **NOT IMPLEMENTED** | Official protocol vectors, independent clients and negative interoperability tests |
| Production physical network operation | **TUNNELED HISTORICAL RUN ONLY** | Current digest, direct route, firewall/TLS diversity, sustained latency/partition/chaos records |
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
