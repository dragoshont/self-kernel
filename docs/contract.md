# Experimental kernel contract 0.1

- **Contract:** `self.kernel` `0.1.x`
- **Profile used by reference modules:** `milestone-policy.v1`
- **Process protocol:** `self.extension-rpc.v1`
- **Status:** experimental; shape and behavior may change together
- **Normative implementation:** `packages/contracts/src/`
- **Normative mechanism:** `packages/kernel/src/`

## 1. Contract scope

The contract specifies public extension behavior for the following boundaries:

1. policy evaluation before a protected milestone or tool action;
2. bounded reads of immutable snapshots;
3. independent review requests and signed results;
4. authorized tool execution;
5. peer candidate discovery and paired connection;
6. non-authoritative observation.

The contract does **not** standardize model-provider streaming, an entire agent loop, UI behavior, an installer, a marketplace, whole-session migration, or a Wasm execution ABI. A local kernel may omit `ReviewPort`; local policy/tool work still runs, while any defer remains durably blocked with `dispatch_failed` instead of silently degrading to approval.

Where prose and a test disagree, the version-0.1 implementation is the evidence of current behavior, and the corresponding conformance claim must be narrowed or the implementation changed. A private kernel/store object is never part of this contract.

The public `@self/contracts` entry exports the native in-process module types
(`KernelModule`, `ModuleInitContext`, `ModuleServices`, and `CallContext`) and
the structured `KernelError` classes. The reference `@self/kernel` entry
re-exports the same error classes and module types. This permits an extension to
depend on the contracts package without loading the reference implementation;
it does not sandbox trusted native code or imply that a partial host shim
implements every service.

For a custom trusted `ReviewPort`, the reference `Kernel.pairReviewer` facade
also accepts an explicit, out-of-band reviewer identity and fingerprint. It is a
local administrative operation, not a discovery result, extension service,
signature verifier, certificate validator, or network authentication protocol.
The operator must provision the pin and verifier consistently. An identical
active pin is idempotent; conflicting and revoked pins fail closed. The facade
does not re-pair a revoked identity, because doing so could revive old approvals.
Revocation invalidates unconsumed authority at advance. The durable peer store retains revoked certificate fingerprints as tombstones,
so reusing an old certificate cannot revive an approval after a certificate
rotation. Stores created before tombstone support cannot prove which fingerprints
their old single peer row discarded during earlier rotations. Their peer IDs are
therefore retired atomically on open; the operator must provision fresh kernel
identities rather than silently reusing an unknown legacy key history. Upgrade
recovery is to stop the old processes, retain the state as read-only audit
material, generate new worker/reviewer kernel IDs and certificates, exchange the
new public certificates out of band, and update the configured reviewer/worker
IDs before restarting. Do not delete a peer database merely to reuse an old
identity. Pairing does not select a reviewer or issue a `review.request`
capability; reviewer selection and host grants remain separate decisions. This
narrow bootstrap is not a standard onboarding or certificate-rotation protocol.

### Implementing one extension point in another host

Start with an operation your host already owns. For example, “publish the bytes of this reviewed artifact” is testable; “the assistant must behave responsibly” has no identifiable effect to measure. A host need not implement the entire reference kernel to describe one supported operation. It must say which guarantees apply to that operation. Use this checklist when proposing a new adapter:

| Question for the implementer | Evidence to supply |
|---|---|
| What does the extension decide, and who performs the effect? | Name the interface, the native hook or custom tool, the process running the policy, and the code that actually commits the effect. Distinguish an independently implemented host from a client of the reference kernel. |
| What exact object is authorized? | Identify the run, operation, immutable snapshot and attempt. State whether the operation consumes the frozen bytes or reads a mutable workspace. Approval of the former does not authorize later contents of the latter. |
| Can the host refuse before the effect? | Exercise a permitted action, a denied action and a missing mandatory policy. Count executor calls or inspect the artifact itself. Identify alternative paths that can produce the same effect outside this hook. |
| What if the operation is retried or interrupted? | Retry a duplicate, change the snapshot, interrupt before commit, and restart with an obligation pending. Report observed committed effects separately from replies, timeouts and cancellations. |
| What does a consumer need to install or change? | Give the host/API version, adapter and unmodified extension revisions, grants, install steps, and unsupported behavior. A supported observation interface does not imply support for authorization. |

For a narrow tool veto, the key comparison is the same input and observable effect with the extension present and absent. For durable review, add the snapshot, replay and restart cases. For an observer, test that disabling it or making it fail cannot change the decision. This checklist describes how to substantiate a claim; it is not a new wire protocol or a certification of any host.

## 2. Version and compatibility

| ID | Current value |
|---|---|
| API | `self.kernel` |
| API version | `0.1.0` |
| Supported range | `>=0.1.0 <0.2.0` |
| Process protocol | `self.extension-rpc.v1` |
| Peer review protocol | `self.peer-review.v1` |
| Manifest version | `0.1` |

A manifest contract range must both contain the current kernel version and remain a subset of the kernel-supported range. A range or interface the host cannot implement is `E_UNSUPPORTED_CONTRACT`, not an automatic downgrade.

Interface IDs are versioned independently. The 0.1 registry is in `packages/contracts/src/interfaces.ts`.

| Interface | Direction (kernel's view) | Result/meaning |
|---|---|---|
| `policy.evaluate.v1` | extension-provided | `allow`, `deny`, or a durable `defer` obligation |
| `artifact.snapshot.read.v1` | host-provided | bounded read of a specific immutable snapshot |
| `review.request.v1` | host-provided | accept/decline a durable independent review task |
| `review.result.v1` | extension-provided (reserved) | structured result; the prototype accepts signed results through `ReviewPort` |
| `tool.execute.v1` | extension-provided (reserved) | outcome of an authorized action; the prototype uses the kernel executor |
| `peer.service.v1` | host-provided | candidate discovery and authenticated paired connection |
| `observation.emit.v1` | host-provided | non-authoritative telemetry only |

## 3. Manifest

The JSON shape is `ExtensionManifest` in `packages/contracts/src/manifest.ts`. AJV validates the JSON schema in `manifest-schema.ts`; semantic validation additionally checks contract range, interface direction, capability/scope pairs and adapter/runtime consistency.

### Required fields

- `manifestVersion`: exactly `0.1`.
- `id`: unique stable extension ID.
- `version`: semver version of the extension.
- `classification`: `authorization`, `service`, or `observation`.
- `contract`: API, supported range and profile.
- `runtime`: in-process trusted code, trusted local RPC process, foreign adapter, or reserved Wasm component.
- `provides` and `requires`: known interface IDs in the correct direction.
- `permissions`: required and optional declarative capability requests.
- `lifecycle`: supported activation triggers and `reloadDuringRun: false`.
- `failure`: crash, decision-timeout and optional protocol-error action.
- `limits`: decision timeout and maximum concurrent decisions; optional request and RPC response byte bounds. An explicit `maxResponseBytes` must be at most 2 MiB. For manifests that omit it, the response limit is the lower of the declared request limit and the 2 MiB default. `maxMemoryBytes` is reserved and rejected in 0.1 because no OS/runtime memory accounting exists.
- `provenance`: license, pinned source revision and artifact digest.

`classification: observation` cannot provide `policy.evaluate.v1`. A foreign adapter must declare a host, pinned revision and matching supported/unsupported surface. `wasm-component` is accepted in manifest validation only so absence can be reported; activation refuses it with `E_UNSUPPORTED_TRUST_CLASS` in 0.1.

A full illustrative manifest is available in the research document section 6 and the implemented modules under `packages/modules/*/src/index.ts`.

### Registration invariants

1. Validate the manifest before storing it.
2. Reject a duplicate extension ID.
3. Resolve grants, recording all missing required requests.
4. Persist registration state and validation/grant evidence.
5. Do not activate if any required grant is missing.
6. For an RPC process, the process's declared provided interfaces must exactly match the manifest.

Registration is not execution and is not permission grant. Activation is separately observable.
An extension declaring a reserved provider interface fails activation with `E_UNSUPPORTED_SEMANTICS`.

## 4. Capabilities: request, resolution and enforcement

A manifest requests authority with a **capability name** and a **declarative scope**. The host resolves the scope from kernel context and local `CapabilityPolicy` into a concrete `CapabilityGrant`. The reference kernel's default `CapabilityPolicy` is **deny-all**. The CLI and test helpers supply a small explicit policy for the operations they actually need. A module cannot synthesize, widen or persist a grant itself.

Example requests from `packages/contracts/src/capabilities.ts`:

| Capability | Declarative scopes | Concrete meaning |
|---|---|---|
| `artifact.read` | `current-run`, `snapshot` | read immutable snapshot content |
| `artifact.write` | `current-run` | create a snapshot for that run |
| `review.request` | `paired-reviewers` | dispatch to named paired reviewers |
| `review.respond` | `assigned-task` | respond to one assigned task |
| `review.verify` | `paired-reviewers` | verify a result from a paired reviewer |
| `tool.execute` | `workspace` | authorize execution in one workspace |
| `peer.discover` | `trust-domain` | obtain untrusted candidate hints |
| `peer.connect` | `paired-peer` | connect to one paired peer |
| `observation.emit` | `own-events` | emit observations, never decisions |
| `state.write` | `own-namespace` | store extension-owned state |
| `identity.read` | `self` | read host identity |
| `clock.read` | `kernel` | read host clock |

### Required and optional requests

- A denied required request is `missingRequired`; activation fails with `E_CAPABILITY_DENIED`.
- A denied optional request produces no grant but does not prevent activation.
- Required or optional status comes from the manifest array. The legacy `optional` flag on an individual request does not override its array.
- Unknown capability, unknown scope, invalid manifest direction and unresolved context fail closed.
- There are no wildcard grants, implicit trust-domain widening or inherited child grants.
- A grant can expire. An expired grant does not cover a later resource.
- Registration results and the module initialization context contain copies of grants; editing them does not change broker state.

### Resource checks

`CapabilityBroker.check` matches an actual protected resource to a concrete grant. The current-run `artifact.read` grant covers a snapshot only when the snapshot carries the same run ID; it does not cover another run or a bare snapshot lookup. A `paired-peer` grant covers that peer ID only. The reference peer adapter enforces the reviewer's allowlist and trust domain on brokered requests. Clock reads and observation emission also require their corresponding grants.

## 5. Trust classes and isolation claims

| Trust class | 0.1 behavior | Honest authority claim |
|---|---|---|
| `trusted-native` | in-process or same-user RPC subprocess | kernel still dispatches and brokers calls; native code/process retains ordinary OS account authority |
| `foreign-adapter` | code behind a bounded host-API adapter | only the documented translated behavior is enforced; original host privileges are not inherited as a claim |
| `confined-wasm` | reserved; activation rejected | no memory, filesystem, network, fuel or process-isolation claim in 0.1 |

No subprocess is called sandboxed by this contract. Native module authority must be disclosed separately from capability-brokered services.

## 6. Lifecycle

Supported transitions are:

```text
registered -> active -> stopped
           -> failed
failed     -> active only if a future activation succeeds
stopped    -> inactive; reactivation is not promised during the same run
```

Supported triggers are `run.start`, `milestone.propose`, `review.request`, and `manual`. Triggered activation matches `activateOn` exactly; a sweep without a trigger does not activate manual-only modules. Use an explicit `manual` trigger or call `activate()` directly for those modules. Hot replacement and state migration are explicitly unsupported because `reloadDuringRun` must be `false`.

### Activation

Activation fails before module code runs if any required grant is missing. Activation then initializes the module/process, checks declared interfaces, and emits `extension.activated`. Initialization may read its granted services but cannot expand grants.

### Deactivation and shutdown

Shutdown cancels active invocations and deactivates every registered extension. A module must release its subscriptions and spawned work. RPC shutdown sends `$ /shutdown` (without the space in the actual method: `$/shutdown`) and then terminates the process if it does not exit. Cleanup failure must not prevent remaining extensions from being attempted.

### Restart

Kernel-owned runs, snapshots, milestones, obligations, approvals, transitions and events survive restart in SQLite. Extension-local in-memory subscriptions do not. Extensions must not be the sole owner of a pending protected obligation.

## 7. Invocation and errors

Each call has:

- extension ID, interface ID and request ID;
- trace ID and optional idempotency key;
- absolute `deadlineMs`;
- cooperative `AbortSignal`;
- optional run ID.

In-process calls receive a `CallContext`; RPC calls encode the same fields in `RpcCallParams`. Calls are bounded by the manifest's concurrent-decision limit and timeout.

Error codes are a public 0.1 enum in `packages/contracts/src/messages.ts`:

| Code | Meaning |
|---|---|
| `E_UNSUPPORTED_CONTRACT` | manifest/range/interface cannot be supported |
| `E_UNSUPPORTED_SEMANTICS` | foreign surface or operation would change meaning |
| `E_UNSUPPORTED_TRUST_CLASS` | runtime confinement was claimed but is not implemented |
| `E_CAPABILITY_DENIED` | required or concrete capability check failed |
| `E_TIMEOUT` | call deadline elapsed |
| `E_CANCELLED` | caller/run cancellation reached the invocation |
| `E_INVALID_RESULT` | shape, signature payload, binding or role result is invalid |
| `E_STALE_APPROVAL` | result refers to an expired or superseded artifact/attempt/state |
| `E_DUPLICATE` | same ID/delivery/transition was already recorded |
| `E_BUDGET_EXCEEDED` | request, queue, rate or resource budget denied work |
| `E_NOT_ACTIVE` | extension is not active or known |
| `E_DENIED` | authoritative policy/run/authorization denial |
| `E_UNAUTHORIZED_PEER` | identity/trust/role is not paired and authorized |
| `E_INSECURE_TRANSPORT` | reserved for required transport protection that is absent |
| `E_PROTOCOL` | framing, initialization, interface or module failure |

## 8. Deterministic policy ordering

Providers for the same interface are evaluated in ascending numeric `priority`; equal priorities are ordered by extension ID using deterministic string ordering. The same order is used for listing/invocation and trace output.

For a single protected proposal:

1. activate registered providers that are not active;
2. record a failure trace for an unavailable provider;
3. evaluate active providers in order;
4. any `deny` rejects the proposal;
5. any `defer` creates a durable obligation;
6. no denial and no defer produces local approval;
7. multiple obligations must each be satisfied unless the milestone is rejected first.

An observation provider is never evaluated as policy. The manifest validator rejects that classification; the gate defensively refuses it again at invocation.

## 9. Failure actions

`FailureAction` is `deny` or `optional`.

| Failure | `deny` | `optional` |
|---|---|---|
| module crash | protected decision fails closed | failure is emitted/skipped and trace remains visible |
| decision timeout | protected decision fails closed | failure is emitted/skipped and trace remains visible |
| protocol or invalid result | treated through `crash`/`protocolError` policy | only omitted when the manifest explicitly permits optional behavior |

No extension may label itself trusted or convert a failed mandatory module into approval. Manifest classification and failure semantics are host-validated. A required grant failure occurs before activation, independent of the module's declared failure action.

A policy module's own `deny` is explicit authority to block. A transport failure, timeout or invalid response is never interpreted as `allow` for a `deny`-configured provider.

## 10. Policy evaluation and durable review

### Policy input

Milestone input contains run ID, milestone ID, attempt, immutable snapshot reference, worker identity/roles and public context. Tool input contains the same worker identity and a `ToolActionRequest`.

### Policy result

```ts
type PolicyDecision =
  | { kind: "allow"; reason?: string }
  | { kind: "deny"; reason: string; code?: string }
  | { kind: "defer"; reason?: string; obligation: ReviewObligationRequest };
```

A defer is valid only for `independent-review`, role `reviewer`, `count: 1`, a role-exclusion list containing `worker`, an evidence-label list, and an optional positive expiry no longer than one hour. Multi-party thresholds are intentionally rejected in 0.1. Invalid results deny in the protected path.

A defer creates an obligation with task ID, run, milestone, snapshot digest, attempt, required count, role exclusions, evidence labels, peer trust domain, deadline and idempotency key. The run becomes `blocked` while the protected milestone remains `awaiting_review`.

Dispatch failure or a failed-task response from the assigned reviewer does not remove the obligation. It becomes `dispatch_failed` and can be retried by task identity before its deadline. Retrying never advances the milestone. An accepted re-dispatch explicitly clears `lastError`; unrelated state transitions preserve it and a newer failure replaces it. The reviewer reopens an unexpired failed task with the same request and task ID, or rejects an expired one (`docs/two-kernel-demo.md`).

## 11. Review-result binding

A `ReviewResultPayload` must bind all of:

- unique review ID;
- task ID;
- run ID;
- milestone ID;
- snapshot digest;
- review attempt;
- reviewer kernel ID, SPIFFE URI and role;
- verdict, findings and evidence;
- issue and expiry times.

The reference peer signs the canonical JSON payload with ES256 and uses the pinned certificate fingerprint as `kid`. The worker verifies the signature and checks the task's assigned reviewer, SPIFFE ID, role, exclusion rules, current obligation, state, digest, attempt, task, deadline, issue time and expiry. Approval must carry every required evidence label and no blocking finding. If a `snapshot-digest` reference is included, it must match the snapshot under review. The reference reviewer recomputes the manifest digest and hashes the evidence it fetches; this is procedural evidence.

A `reviewId` delivered twice returns `E_DUPLICATE`. A result for a superseded digest, attempt or no-longer-pending review returns `E_STALE_APPROVAL`. An expired result does not close a review whose obligation deadline has not elapsed. A worker/reviewer kernel cannot approve itself.

Verification proves procedural identity and payload binding. It does not prove the reviewer performed correct semantic analysis.

## 12. Protected transitions and idempotency

`advance` is protected. It requires:

1. a live, non-cancelled run;
2. a milestone in `approved` state;
3. every current-attempt obligation satisfied;
4. digest and attempt exactly matching the milestone;
5. at least the required distinct unexpired approvals;
6. an insertion of the transition record.

The transition key contains run, milestone, snapshot digest and attempt. Approval consumption and milestone `advanced` state are committed with the transition record in one SQLite transaction. Repeating the same transition returns `alreadyApplied: true` and never consumes or applies the effect again.

A later snapshot proposal increments the attempt, expires pending obligations from the previous attempt, and leaves their approvals non-qualifying.

## 13. Tool authorization and effect ordering

Tool actions use `policy.evaluate.v1` with `kind: "tool"`. Authorization completes **before** the executor is called. A denial, malformed decision, required failure, unresolved policy or pre-effect cancellation returns `denied`/`cancelled` and records no `tool.effect`.

The default reference executor records an outcome in the transition store; it is not a shell implementation. A configured tool executor is external to this contract and must not assume the kernel can revoke a side effect already committed. Replaying the same `actionId` within the run returns the stored outcome and does not call the executor again.

Pi `tool:before` handlers are limited, structured pre-effect vetoes. Kernel modules may additionally expose a best-effort `afterTool(action, outcome)` observer; it runs only after the durable transition and cannot change, veto or replay it. The Pi adapter's `tool:after` handlers are observed once per applied action (not on idempotent replay), and sync/async observer failures are dropped.

## 14. Artifact snapshots

A snapshot is an immutable, content-addressed manifest plus copied files. Snapshot creation rejects symlinks, path traversal, invalid digests and limits exceeded (`maxFiles`, per-file bytes and total bytes). Serving a file rechecks the manifest path, hash and size; the immutable snapshot path is read-only.

The canonical snapshot identity includes run-independent file references and digest in the reference store; the review binding additionally carries run, milestone and attempt. An unchanged file snapshot may be deduplicated without confusing it with a fresh approval state.

## 15. Cancellation and budgets

### Cancellation ownership

- `Kernel.cancelRun` marks the run cancelled and aborts that run's active and queued host calls. A proposal rechecks durable state before committing; tool authorization rechecks it before invoking the executor.
- `ExtensionHost.cancelAll` aborts registered controllers.
- In-process invocation races the module promise with the signal.
- RPC sends `$/cancelRequest`; a late RPC result is not applied to the cancelled call.
- A semaphore removes a cancelled waiter without granting it a slot.
- `executeTool` checks cancellation before policy and before invoking the executor. Cancellation at either boundary leaves no `tool.effect`.

Cooperative cancellation cannot terminate arbitrary native code inside an in-process module. A malicious or non-cooperative same-user process can continue outside contract control; this is why the trust-class disclaimer is mandatory.

### Budgets

0.1 provides:

- timeout and cancellation wrappers;
- FIFO concurrency semaphore;
- continuously refilled token bucket;
- combined per-request budget for queue, rate and deadline;
- RPC byte size limit;
- artifact file/count/byte limits;
- Pi action-payload byte limit.

A budget rejection does not run the protected effect. `RequestBudget.stats()` provides evidence for accepted, queued, timed-out, cancelled and rate-limited attempts. It is not a claim of OS memory accounting.

## 16. Peer interaction: three separate layers

1. **Discovery:** hints from files/mDNS/manual input; candidate remains `trusted: false`.
2. **Trust/authentication:** explicit pairing pins cert fingerprint and SPIFFE identity; TLS verifies the certificate and expected endpoint.
3. **Authorization:** paired peer must have the worker/reviewer role needed for the route, and the request must match the task/artifact binding.

A discovery result never calls `connect` automatically. An mTLS-authenticated peer without the reviewer role cannot read worker artifacts. The worker further serves only snapshots durably assigned to that peer's review task; merely pairing a reviewer does not grant arbitrary snapshot enumeration. A revoked pairing is denied. Key rotation requires explicit revoke/re-pair rather than silently replacing a pinned key. On the worker side, `A2APeerService` requires the peer registry and gate to share the same durable `Store`, so revocation or role change is rechecked at `advance`, not only at first signature verification.

The prototype peer task API is described in `docs/two-kernel-demo.md`; it is not represented as complete A2A wire conformance.

## 17. Observation

Observation events carry type, time, originating extension, optional run and data. A sink failure must not veto, throw into or replay the protected decision. The JSONL sink catches I/O errors and counts drops; it drops oversize events and stops rotating after reaching its archive limit rather than overwriting old evidence. The counting sink is in-memory evidence.

Observation cannot call a gate transition, approve an obligation or authorize a peer. `classification: observation` cannot provide the policy interface.

## 18. Conformance requirement

Each row in research section 9 needs either:

- an executed named test and trace assertion;
- an executed platform experiment with recorded environment/artifact/trace;
- or an explicit `not executed` entry with the missing prerequisite and a narrowed claim.

See `docs/conformance.md` and `docs/claim-to-evidence.md`. A unit test cannot substitute for a physical two-machine or native-Linux experiment.
