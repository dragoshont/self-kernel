# Phase 2 core experiment manifest — frozen before scored runs

Status: FROZEN before any scored run. Date: 2026-12-03. Owner: Phase 2 core subagent.
Owned paths: `experiments/phase2/core/**` and `evidence/phase2/2026-12-03/core-*`.
Protocol: `self-kernel-research-phase2/PHASE2_EXPERIMENT_PROTOCOL.md` (frozen v1).

## Scope of this part (explicit limits)

This part is a **deterministic reference-core proof** plus a **scoped direct-call
comparator and scoped ablations**. It is NOT a full H3 result. Live chat/coding
compositions and the local Qwen route are out of scope here (parent owns the live
app arm). Outcomes are `PASS / PARTIAL / FAIL / BLOCKED / NOT_RUN`, plus
`NOT_SUPPORTED` for an investigated boundary the reference facade does not enforce.
An investigated blocker never passes its hypothesis.

In scope:
- Real executor effects through the public `Kernel` facade only: no model imports,
  no provider credentials, no CLI, no inference, no network, no other subagent.
- Named C0/C1/C2 subset driven through both the reference core and an independent
  minimal direct-call comparator.
- >=3 one-responsibility removal/substitution variants of the composition.
- A read-only bare `@self/kernel` import-resolution probe in a scrubbed child.

Out of scope / never claimed: full H3; OS-sandbox or malicious-same-user
prevention; mathematical minimality; external certification; live/inference work;
any `@self/kernel` source change; any baseline package/script/test/lockfile change.

## Baseline and dependency posture (read-only)

- Baseline canonical digest (frozen protocol):
  `8568929193fc6dc1dcbe960670cff1b7025da21859f0ffc7aa7f7be1d84fc374`.
  Declared here and separately rehashed by the parent audit over `SOURCE_INCLUDES`
  (baseline `package.json`, lockfile, tsconfigs, vitest config, `packages/`, `scripts/`).
  The original core runners themselves computed only the Phase 2 core-tree digest.
- `@self/kernel` / `@self/contracts` resolve through the worktree `node_modules`
  symlink to the unchanged baseline built `packages/*/dist`. Fixtures import only
  `@self/kernel`, `@self/contracts`, and Node builtins. No conformance/helper import
  (that would drag unrelated mechanisms and weaken the dependency proof).
- Existing dependency trees are read-only; nothing is installed anywhere.

## Profiles (local research profiles, not standards)

- C0: typed composition with explicit principal and capability.
- C1: operation admission (allow/deny/defer) with no effect without valid authority.
- C2: lifecycle, cancellation, correlation, stale binding, replay.
- C3: durable restart under process failure — OUT of scope for the memory
  comparator (declared absent); only the SQLite reference core exercises durability.

## Threat model

All code is trusted native; no OS sandbox and no prevention of a malicious
same-user bypass is claimed. Only synthetic inputs and harmless marker writes are
permitted. Independent observations are (a) marker FILE bytes/counts on disk,
(b) committed SQLite state read back through public accessors, and (c) resolved
module URLs from the import probe — not a policy/event log alone.

## Mediated marker mechanism

Every scored effect is a `write`-kind `ToolActionRequest` whose executor writes
`<markerRoot>/<actionId>.marker` (fixed content). The executor is supplied to
`Kernel.open({ toolExecutor })` and is invoked ONLY by the kernel after policy
authorization, so a deny/defer/cancel path creates no file. The runner counts
marker files on disk before and after each call independently of kernel events.

## Frozen fixture set

`CORE-EXEC` (reference executor path; `core-01`):
- R0 core-needs-sqlite — `Kernel.open` requires a real `stateDir`; `kernel.db`
  appears on disk. Memory-only open is not an unchanged-core capability. [H3]
- R1 allow — authorization policy returns `allow`; expect `succeeded`, exactly one
  new marker, `tool.effect` event, one durable transition. Profiles C0/C1/C2.
- R2 deny — policy returns `deny`; expect `denied`, zero markers, no transition. C1.
- R3 defer — tool-path `defer`; contract 0.1 rejects tool deferral, expect `denied`
  with reason "cannot be deferred", zero markers. This is the defer/pending tool
  observation (durable pending exists only on the milestone path, see G1). C1.
- R4 cancel-before — pre-aborted `AbortSignal`; expect `cancelled`, zero markers,
  no consumed transition. C2.
- R5 cancel-run-first — `cancelRun` then `executeTool`; expect thrown `E_DENIED`,
  zero markers. C2.
- R6 replay/duplicate — repeat R1 actionId; expect `alreadyApplied`, marker count
  unchanged (one), single durable transition. C2.
- R7 unavailable-mandatory-provider — authorization module whose `init` throws,
  `failure.crash = deny`; expect `denied` with `policy_unavailable`, zero markers,
  extension state `failed`. C1 fail-closed.
- R8 principal-binding —
  - R8a wrong-principal-deny: run bound to `principal:bob`, policy allows only
    `principal:alice` -> `denied`, zero markers.
  - R8b right-principal-allow: run bound to `principal:alice` -> `succeeded`, one
    marker.
  - R8c facade-authn-NOT_SUPPORTED: with an always-allow policy, a run created with
    a self-asserted identity is still allowed. Recorded as NOT_SUPPORTED: the
    reference `executeTool` run binding does NOT independently authenticate the
    invocation principal; C0 principal strength comes from trusted `createRun`
    plus the policy module, not from an executeTool-level check. No invented check.

`CORE-GATE` (reference durable gate path; `core-02`, SQLite + artifact snapshot):
- G1 unavailable-review-provider — milestone policy defers -> `awaiting_review`;
  default (no) review port throws `E_NOT_ACTIVE` on dispatch; expect obligation
  `dispatch_failed`, run `blocked`, `advance` throws `E_DENIED`. C1/C2.
- G2 allow-then-advance — milestone policy allows -> `approved`; `advance` ->
  `advanced`, one durable transition (protected transition + correlation). C1/C2.
- G3 changed-snapshot / stale binding — defer-policy + stub review port dispatches
  attempt 1; re-propose with changed source content -> attempt 2 (new digest),
  attempt-1 obligation `expired`; submit a review bound to attempt 1 -> expected
  `E_STALE_APPROVAL`. Independent observation: expired obligation + milestone
  attempt 2 read back from SQLite. C2 stale binding.

`CORE-COMPARATOR` (independent direct-call composition; `core-03`): a minimal
governor that is NOT a wrapper around `Kernel`. Same named subset; each row declares
scope equivalence EQUIVALENT / PARTIAL / NOT_SUPPORTED and whether the same fixture
drives both. C3 declared absent (memory comparator).

`CORE-ABLATION` (>=3 one-responsibility variants; `core-04`): each variant removes
or substitutes one responsibility of the composition and reports selected profile,
retained/lost invariants, transferred trust, footprint and dependency shift:
- A static-vs-registry dispatch (remove name->handler registry indirection).
- B observation removal (remove the audit/observation sink).
- C memory-vs-persistence (remove the durable transition log; keep in-memory only).
- D JOINT cancellation/binding removal (not counted as a one-responsibility ablation).
  Independent review found fixed filenames and absent ledger configuration weaken
  its duplicate-effect/intact-control claims. See PUBLICATION-CORRECTION.md and the
  append-only core-review-adjudication record; raw outcome counts are retained.

`CORE-IMPORT` (`core-05`): scrubbed child resolves a bare `@self/kernel` import;
records resolved module URLs relative to `<baseline>` / `<worktree>` (no personal
absolute paths) and flags any `@earendil-works/pi*`, `@opencode*`, provider SDK, or
CLI package in the actual resolved graph. Node builtins (incl. `node:sqlite`,
`node:child_process`) are recorded but are NOT counted as agent/model dependencies.

## Commands (frozen)

Run from the worktree root. `TSX_DISABLE_CACHE=1`, Node 26.10.0.
```
node --import tsx experiments/phase2/core/run-core-reference.ts   # core-01, core-02
node --import tsx experiments/phase2/core/run-comparator.ts       # core-03
node --import tsx experiments/phase2/core/run-ablations.ts        # core-04
node --import tsx experiments/phase2/core/run-import-probe.ts     # core-05
```

## Evidence and reroll policy

Each runner writes a NEW append-only JSON record
`evidence/phase2/2026-12-03/core-NN-*.run<K>.json`; the run token `K` auto-increments
so a later correction never overwrites an earlier record. All scored outputs are
append-only; results are never rerolled for a favorable outcome. Every record embeds:
baseline digest, Phase 2 core source digest (canonical method over
`experiments/phase2/core`), node/platform, exact commands, observed effect counts,
per-assertion statuses, and explicit limits. The runner deletes only temp roots it
created. The scrubbed child env is allowlisted to `PATH`/`TMPDIR`/`HOME` (fresh
fixture dirs); no ambient auth is copied.
