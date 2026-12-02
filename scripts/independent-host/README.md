# A second, mechanism-independent publisher for Self-Kernel 0.1

**Result:** one small TypeScript/Node host consumes the unchanged
`createReviewPolicyModule` and implements its own durable review barrier for
**publishing frozen bytes to a local release catalog**. It is not a coding
harness, a reference-kernel client in disguise, or a kernel sidecar.

**Important qualification:** the publisher/verifier do not import, instantiate
or invoke the reference host, gate, store, broker or verifier. The review
extension now imports its ABI and error class from `@self/contracts`, rather
than the reference kernel; module loading is measured separately below. A run
with `--compare-reference` deliberately loads the reference package as well.
This is clean-room-*style* mechanism work by an agent under the same operator,
not an independent organization, audit, research review or signoff.

## Non-implementer audit follow-up (2026-12-01)

The original passing record **did not cover important counterexamples**. The
operator's non-implementer audit reproduced a genuine signed JSON severity
`["blocking"]` passing a coercive shared enum guard, a timer/microtask race
admitting an overdue synchronous policy result, and sparse findings which
passed in memory but became invalid nulls in durable JSON. The shared public
guard was fixed by the coordinator, not by this host implementation.

The owned fixes now:

- Normalize and **consume the same canonical JSON value** that is validated
  and persisted; also validate the JSON types of the actual signed payload
  bytes before checking byte equality/signature. Reject native sparse arrays
  at every depth, including unknown nested metadata and policy obligations.
  Optional undefined **object** fields are omitted as public `canonicalJson`
  specifies. Explicit nulls in dense unknown metadata remain valid JSON; they
  do not become authority fields. Artifact input arrays must also be dense.
- Reject malformed signed deliveries **before recording a review or closing
  its task**. A corrected, properly signed approval can use the same unrecorded
  review ID, survive reopen, and publish once. Genuine dense/JSON-roundtripped
  approvals are checked across reopen as positive controls.
- Enforce real epoch and monotonic elapsed policy deadlines before invocation,
  after promise settlement, and after decision validation; late exceptions are
  timeouts too. An elapsed/aborted instance is fenced even when no timer callback
  had a chance to run. The injected review clock cannot extend the budget.
  This still cannot preempt arbitrary native CPU work: it denies the overdue
  result when control returns, not forcibly terminate the thread.

The historical post-audit run is **49 host tests + 42 existing gate/boundary
tests = 91 passed, zero failed/skipped**, with scoped no-emit typecheck exit 0.
IH-21–26 name the roundtrip/reopen, real signed enum, sparse/corrected approval,
deep sparse JSON, blocked-thread/frozen-wall-clock deadline and sparse-policy
regressions; IH-18 adds sparse artifact-list rejection. See
[`evidence/audit-regression-2026-12-01.json`](evidence/audit-regression-2026-12-01.json).
This later API-gap revision has its own append-only record and must not be
back-propagated into that historical result.

[`evidence/latest.json`](evidence/latest.json) is preserved byte-for-byte as
the **historical pre-audit 75-test record**, not evidence for these fixes. A
fresh post-audit record is necessary because both host source and the shared
guard changed. The recorder is now append-only and preflights the **built**
public guard, since Node consumes package builds while Vitest aliases source.
No shared package was rebuilt by this agent during the audit follow-up.

No migration or rollback of pre-fix bad approvals/effects was added. An already
closed review cannot be corrected in place; a fresh proposal/attempt and review
ID are the supported path. A publication already committed before the fix is
not undone. At that historical audit revision the public pairing boundary was
still incomplete. The later facade bootstrap and comparison below do not
retroactively change the historical record or establish general host parity.

## Run it (repository root)

Prerequisites: the repository's Node `>=22.19.0`, installed lockfile dependencies
and built public workspace packages. A **fresh checkout** needs `npm ci` and
`npm run build` first. The recorded shared-worktree run reused the existing
build and did not rebuild, edit, stage or commit other packages. No model,
provider credentials, network listener or hosted API is needed.

```bash
# Independent publisher, four behavioral scenarios, disposable state:
node --import tsx scripts/independent-host/demo.ts

# Also exercise the public reference facade and real subprocess crashes:
node --import tsx scripts/independent-host/demo.ts --compare-reference --crash-checks

# Unlike the root tsc -b command, this is a scoped, no-emit typecheck:
node node_modules/typescript/bin/tsc -p scripts/independent-host/tsconfig.json

node node_modules/vitest/vitest.mjs run packages/conformance/test/independent-host.test.ts

# Rerun the no-emit check, new tests, two existing regression suites, demo and
# import probes; choose an UNUSED basename in this fixture's evidence directory:
node --import tsx scripts/independent-host/record.ts --output NEW_RECORD.json
```

`--state-dir NEW_DIRECTORY` retains disposable SQLite/source/pin/result fixtures
instead of deleting them; it refuses an existing directory. No private signing
key is ever written. `record.ts` keeps only sanitized JSON, relative source/test
paths, public fixture bytes and digests, not database files or environment
variables. Its subprocess environment excludes provider tokens and Node
preloads. Random key IDs, task/review IDs, times, signatures and timings will
vary across reruns. Existing records are never overwritten; a name collision
fails before running commands. Coordinate a public-contract rebuild first if
the built-guard preflight reports stale exports; the recorder does not build it.

The recorded environment is Darwin arm64/Node 26.10.0. The evidence records
include actual command exit statuses, assertions, public-input/source digests
and crash checkpoints; use the **post-audit** record for the current host.
This is not a whole-reference-runtime source digest, full-repository test run,
Linux record or cross-platform claim.

## What actually owns the effect?

`host.ts` owns one run and one named operation per database. `propose()` accepts
copied byte arrays, not a mutable workspace path. It creates a `SnapshotRef`,
calls one mandatory policy through `policy.evaluate.v1`, then persists
`approved`, `denied` or `awaiting_review`. A defer persists a task **before**
dispatch; missing/failed dispatch leaves `dispatch_failed`, never approval.
The unchanged module is responsible only for its allow/deny/defer decision.

`publish({ snapshotDigest, attempt })` is the only supported effect entry point.
It independently checks live run state, the exact expected digest/attempt,
pending/satisfied obligation, assigned identity/key, role exclusions, current
pairing, signature, issue/expiry/deadline, required evidence labels and absence
of blocking findings. Only then does it insert the **frozen bytes** into the
`publications` catalog. It does not reread caller/workspace bytes.

The persistence model is deliberately small:

| Table | Meaning |
|---|---|
| `host_state` | One JSON document containing pinned configuration, snapshots, attempts, tasks, accepted signed results and consumption state |
| `publications` | Actual published manifest and base64 file bytes, keyed by operation identity |
| `protected_commits` | One durable protected-commit receipt per publication identity |

An effect count is `COUNT(*) FROM publications`; a protected-commit count is
`COUNT(*) FROM protected_commits`, **not** successful replies, policy calls or
all SQLite transactions. Both inserts, approval consumption and `advanced`
state are in one `BEGIN IMMEDIATE` transaction. A unique operation key hashes
canonical `{runId, milestoneId, snapshotDigest, attempt}`; unrelated caller
status fields cannot change replay identity. Retries return `alreadyApplied`
without a new row/effect. Historical committed receipts can be returned after
revocation/expiry: that replays a past result, not fresh authority or an effect.

This is a real local durable catalog effect, **not** a filesystem export,
remote publication, git commit or shell command. Writing a separate artifact
file or delivering to a remote sink would add another transaction boundary and
requires its own idempotency/outbox design. No such exactly-once claim is made.

### Crash semantics and observed counts

SQLite uses WAL, `synchronous=FULL`, foreign keys and a 1-second busy timeout.
Policy/dispatch awaits are outside transactions; a proposal is durably
`evaluating` first and rechecks the exact attempt before committing its result.
Calls are serialized per publisher instance; SQLite serializes short writes.
Timeout/cancellation never permits an effect; an aborted policy instance is
fenced rather than invoked again while old native work might still run.

`--crash-checks` uses **four fresh processes and three actual SIGKILLs**:

1. Kill with a dispatched review pending: zero effects/commits; task, digest,
   attempt and frozen bytes are durable.
2. Reopen, admit a real signed approval, then kill after catalog/commit/state
   writes **inside the uncommitted transaction**. The writer sees `1/1` there;
   those are explicitly **not durable counts**. Recovery observes `0/0`,
   `approved`, unconsumed approval and the same task binding.
3. Retry, commit once, then kill **after COMMIT but before a normal operation
   reply**. Only a separate crash-checkpoint log is emitted, not the normal
   receipt. The committed effect/receipt and consumed approval survive.
4. Reopen and replay: `alreadyApplied: true`; exactly one catalog row and one
   protected commit, with the original frozen bytes.

Separate tests cover exception rollback, ten concurrent retries, rejection,
same-digest/new-attempt staleness and clean pending restarts. A crash during
`evaluating` is fail-closed but not automatically resumed: a new proposal is
needed. Crashpoints are not exhaustively enumerated. Sudden power loss,
hardware/filesystem lies, multi-host databases, corruption recovery and an
uncoordinated external-system effect were **not tested**.

## Approval verification is independent, but the reviewer is a fixture

`ReviewVerifier` in `verifier.ts` is an explicit trusted-host interface:

```ts
verify(result: SignedReviewResult): ReviewerIdentity;
current(kernelId: string): ReviewerIdentity | undefined;
```

`verify` authenticates the exact canonical payload against a **current** pin;
`current` permits role/key/revocation rechecking at publication. Neither grants
task/evidence/attempt authority: those are separate publisher checks.

`PinnedEs256Verifier` uses Node's P-256/SHA-256 verification and 64-byte JOSE
P1363 signatures. It accepts a deliberately restricted compact JWS: canonical
two-field protected header `{alg:"ES256",kid}`, canonical public-contract
payload and canonical base64url segments. Unknown/critical/header extensions
are not supported. `kid = SHA256(SPKI DER)`. **This differs from the reference
peer's certificate-fingerprint kid**; it is a local pin profile, not reference
mTLS/peer-wire interoperability, a CA validator or general JOSE conformance.

[`signature-fixture.json`](signature-fixture.json) contains a real signed
approval and public SPKI, with its generated private key discarded. IH-05
verifies it with this verifier **and `jose`**, then rejects altered payload and
signature bytes. Its fixed historical timestamps are a signature vector, not
a valid current host approval. Other scenarios generate keys only in memory
and sign currently bound tasks; subprocesses receive only public pins/results.

The signer is scripted and controlled by this test harness, not a real
independent analyst or a model. Non-`snapshot-digest` evidence hashes are
explicit scripted-fixture attestations, not a claim that the reviewer fetched
files or ran tests. The publisher checks required signed labels and exact
snapshot evidence binding, not semantic analysis or the truth of every label.
Distinct pinned key/identity/roles do not establish organizational independence.

Pins/revocations live in this fixture verifier's memory. The caller must supply
the intended current pairing configuration on reopen; the public `pin.json`
used by crash fixtures is bootstrap configuration, **not a durable revocation
registry**. Revocation/key-change-at-commit negatives run within one verifier
lifetime. Persistent pairing administration, certificate renewal and durable
revocation across verifier restarts are not implemented or claimed.

## Unchanged extension: exact dependency and integration surface

The only extension integration is `review-policy.ts` (52 source lines in the
initial record; live measured line counts are in the demo). It calls the public
factory, `init`, `handle`, and `shutdown`; there is no policy fork. At this
revision `init` reads `context.grants`, `handle` reads `call.signal` plus the
public policy input, and no host service is actually called. The manifest
requires `artifact.snapshot.read.v1`, but this extension currently examines
only snapshot metadata. The independent publisher exposes a bounded local
`readSnapshot` method; the shim **does not implement the complete reference
`ModuleInitContext.services` ABI**. It deliberately asserts only the consumed
structural surface. A future extension which starts calling services needs a
versioned bridge change and tests, not a claim of existing compatibility.

The extension entry imports its runtime `KernelError` and type-only
`CallContext`, `KernelModule`, and `ModuleInitContext` from `@self/contracts`.
Measure without opening implementation source:

```bash
node --import tsx scripts/independent-host/dependency-probe.mjs --core
node scripts/independent-host/dependency-probe.mjs
```

Both the core probe and the review extension probe resolve **zero
reference-kernel modules**. The historical audit record at `301814c` instead
resolved 12 kernel files, because that earlier extension imported its error
from the kernel. That historical observation remains valid for that revision.
The probe additionally records the public contracts modules and third-party
package names loaded through their barrel. It measures **resolution/module
loading, not a function-call trace**; it never invokes a kernel mechanism.
The host/verifier import only public `@self/contracts` and Node primitives;
sharing SQLite/crypto primitives is not reuse of the reference store/gate.
The comparison-only `reference-client.ts` is dynamically imported only with
`--compare-reference`. It is not used by the independent path.

Measured surface: one operation/database, one mandatory provider, three consumed
extension methods, one init property, one call property, one public payload
type, two verifier methods, one optional dispatch callback, and three local
tables. Optional observation grants are not issued. No observer, generic
capability broker, module marketplace, RPC host, peer transport or agent loop
was added. Init/shutdown/dispatcher implementations here are trusted fixture
calls, not a generic lifecycle/transport supervisor with comprehensive timeout
or isolation guarantees. Standalone Node consumes built package exports; Vitest's existing
aliases consume source exports. The report hashes the unchanged source entry
and resolved runtime entry separately; hashes are provenance, not executable
integrity enforcement or a claim that a build is reproducible.

## Same-scenario reference comparison

`scenarios.ts` drives the same byte inputs, unchanged extension/config and
assertions through two separate adapters. `reference-client.ts` uses only
`Kernel.open/pairReviewer/createRun/registerModule/proposeMilestone/status/submitReview/`
`advance/events/close` and a custom public `ReviewPort`. It never reaches
through `.store`, `.gate` or `.host` or reuses the reference verifier.

| Scenario | Independent publisher | Reference public-facade adapter |
|---|---|---|
| Module locally allows an out-of-scope milestone | One real catalog publication + commit; replay after reopen is idempotent | One durable milestone transition; replay after reopen is idempotent |
| Module denies insufficient file evidence | Zero effects/commits | Zero protected transitions |
| Required `artifact.read` grant missing | Denied, zero effects/commits | Denied, zero protected transitions |
| Defer + pre-verdict advance + pending restart | Blocked; task/digest/attempt unchanged | Same observed blocked state and binding |
| Submit signed reject after pending restart | `rejected`, zero effects/commits | `rejected`, zero transitions |
| Valid approval and stale/expired/forged/replayed review | Executed, named assertions and counts retained | The same scenario steps and transition counts match |
| Crash matrix | Real subprocess crash controls on the local catalog | Not compared as the same effect |

A verifying `ReviewPort` plus `reviewerIds` alone still does not create the
durable paired-peer record. The driver now provisions it explicitly through
`Kernel.pairReviewer` from its out-of-band fixture identity. The port verifies
the actual ES256 signature independently; the facade is not itself a verifier
or a network pairing protocol. IH-02b deliberately omits pairing and confirms
that the signed result is rejected with no protected transition. The reference
registry permits a new certificate fingerprint only after revocation; it keeps
revoked fingerprints as durable tombstones, so exact-key re-pairing or rollback
to an older certificate cannot revive an approval. A legacy store whose prior
single peer row may have discarded earlier keys has all of its peer IDs retired
atomically on open; the operator must create fresh identities. This tests local
authority lifecycle, not certificate issuance, key rotation operations, or mTLS
parity.

The earlier audit record remains **`INDEPENDENT_PASSED_REFERENCE_PARTIAL`** at
its recorded revision. The new comparison exercises all four scenario paths;
reference catalog counts remain `null`, **not zero or fabricated effects**:
a milestone transition is not this host's publication. The signature fixture
is in-memory ES256, not the reference certificate/mTLS transport. No general
contract conformance, identical effects, or independent organizational audit
is claimed.

## Public specification ambiguities and local assumptions

These are not proposed amendments to the repository's contract.

| Public requirement / gap | Local choice, status and consequence |
|---|---|
| §11 exact task/run/milestone/digest/attempt/identity/role/verdict/time/evidence binding; §12 no effect before approval | **Normative for the exercised boundary.** Independently checked at admission and again at publication; accepted review IDs are unique. |
| §8/§9 mandatory failure cannot become approval | **Normative.** Missing grants fail before init; missing configured provider, invalid result, crash, timeout and cancellation produce no publication. |
| Manifest requests vs concrete grants | **Normative distinction.** Only explicit `artifact.read/current-run` is supported here; other required capabilities/runtimes/provider surfaces and optional-failure policies are refused. This is not a general 0.1 host. |
| In-process `KernelModule`/init/call/services and `KernelError` are in public contracts | **Narrow improvement.** The current extension resolves without kernel modules, but the independent shim still implements only the consumed ABI. |
| `ReviewPort` is an exported reference type, not a self-contained standardized pairing protocol | **Remaining gap.** The facade supports explicit local pinning; verification, transport, key rotation and interoperable reviewer onboarding remain separate. |
| SnapshotRef does not define the complete digest preimage serialization | **Local assumption.** SHA-256 of public `canonicalJson({files})`; paths sorted by deterministic string order; refs contain path/hash/size. Run/operation/time are outside digest, but inside approval/attempt binding. Cross-host digest equality is not claimed. |
| Missing `expiresInMs` and time tolerance are not fixed by public payload types | **Local choices.** Five-minute task TTL by default; max one hour as specified; no clock-skew allowance; issue time must be between task creation and now. Expired tasks remain blocked until an explicit new proposal; no scheduler magically approves them. |
| Host mandatory-provider inventory is not a standardized options type | **Local requirement.** This publisher requires exactly one policy and fails closed if absent. It does not equate no registered reference modules with a failed mandatory module. Missing-provider negative is independent-only; missing required grant is compared. |
| Immutable snapshots vs source ingestion | **Local scope.** Byte-array inputs, copied before any await; normalized relative paths, 16 files, 64 KiB/file, 256 KiB/attempt. No filesystem ingestion/symlink-walk or hostile-workspace-race claim. |
| Reproposal semantics for identical bytes | **Local conservative choice.** Every proposal gets a new attempt/task, even with an unchanged digest; old approval cannot satisfy it. |
| Atomic protected transition vs external effect | **Permitted host-specific implementation.** This catalog's bytes and commit are co-transactional; the reference comparator only measures its public durable event. No remote exactly-once effect inferred. |
| Error ordering and optional header semantics are not fully specified | **Local restricted profile.** Invalid signatures/evidence are invalid results; unknown tasks are invalid, superseded/closed/expired approvals stale, recorded review IDs duplicate. The tests name these choices instead of claiming every reference error order matches. |
| §1 says implementation wins over prose when they disagree | **Conformance limit.** Mechanism internals were not consulted as an oracle, so passing these public-contract scenarios cannot certify full reference conformance. |

### Reading boundary and remaining negatives

Implementation started from `docs/contract.md`, public `packages/contracts/src`
types/helpers and published conformance/claim documentation, then the unchanged
review-policy public entry. Only public facade/type declarations and shared
consumer tests (including the peer-record fixture literal) were used to set up
the comparison. No reference gate/host/store/mechanism implementation source
was opened or copied; no reference test helper was imported. Runtime imports,
compiler resolution, regression execution and an automatically printed error
stack are not evidence of full process isolation and are not represented as
such.

Trusted native code can bypass any host API with its ordinary OS privileges,
write its own database, change the verifier or change code behind a recorded
binding. This host is **not sandboxed**, multi-tenant, hardened against a
malicious same-user process, or an executable-integrity system. The manifest
provenance remains the unchanged extension's unverified reference declaration.
No live model, hosted call, mTLS, physical machine, semantic review-quality
study, broad resource-exhaustion study, independent signoff or production
readiness claim is made. Those are negatives, not untested features quietly
counted as successes.
