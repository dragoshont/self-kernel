# Server/client adversarial review register

Scope: local MCP development service, unchanged reference kernel, typed HTTP client and native OpenCode stdio bridge. This is project-level cross-context review and deterministic controls, not production-security certification, OS confinement or arbitrary external exactly-once.

Two local Qwen Q5 contexts were used for implementation/review under the operator's existing resource preference; actual helper token/credit totals are unexposed/unknown. No provider/model inference was dispatched for protocol or authority tests. Main/source/research/benchmark worktrees were preserved; no global OpenCode configuration or public push.

## Coordinator controls before the independent pass

The initial service and wire suite passed25 tests, but targeted adversarial controls exposed five real gaps. The private before report retains5/5 failures; the after report has6/6 passes (the extra sixth test is not a replicated pre-fix failure). Reports stay in ignored private cache; only sanitized names/counts enter tracked evidence.

| Finding | Change / sensitivity |
|---|---|
| Cold old approval could survive global revocation when a fresh reviewer was configured | Before open/pair, propagate every globally revoked identity/fingerprint into the cold run's peer state. Actual before count1 transition/1 consumed instead of0; fixed regression gives0 and then permits a genuinely fresh review by the new reviewer. |
| Unmarked nonempty state could be adopted just because filenames looked service-owned | Reject every nonempty unmarked root; validate marker service protocol before permission changes. |
| Registry/core container symlinks could lead to unrelated user files | Reject nonregular files/symlinked DB/sidecars and linked run/artifact/bundle containers before open/write. |
| Clean close could remove a replaced lock | Lock includes a unique lease; release only its own PID/lease, never a replacement file. No stale-lock takeover. |
| Worker/admin credentials could be accidentally equal | Refuse identical role credentials at boot. |
| Unsolicited signed-object keys and expired authority | Strictly accept only defined signed/payload/signature/reviewer/finding/evidence object keys; expiry remains core-enforced. |

The hostile-Host wire test initially used `fetch`, which did not transmit the override as intended. A raw `node:http` request is the correct sensitive probe; Host rejection is before the SDK, not fixed by moving authorization later. Missing stdio dist was a build prerequisite, not an engine failure. Full app builds then HTTP/stdio tests passed. No failed observation was relabeled as a pass.

## Independent reviewer2 findings

Reviewer2 independently reproduced source-suite success,8 concurrent commits yielding1 new transition/1 consumed approval,6 concurrent prepares yielding attempts1–6, and512KiB body rejection/route/role guards. It corroborated7 native MCP tools advertised. It did not read live private credentials or rebuild the live entrypoints.

| ID | Finding | Required disposition |
|---|---|---|
| M1 | Approved evidence labels could include duplicates/unsolicited labels; zero test-trace reference accepted | Require the exact obligation evidence label set, one each, and valid nonzero digest references. External test-trace digest remains a **trusted reviewer attestation**, not service-evaluated test quality. No new test runner or fabricated evidence. |
| M2 | SPIFFE id with a port passed service validation but failed core pairing after persisting the pin | Reject any port/noncanonical raw identity before insertion. Correct pin must be usable in the same root without discarding state. |
| L1 | Concurrency/body/cap limits were incompletely represented in committed tests | Added8-way commit/10-way prepare race, oversized authenticated HTTP body with independent0-transition count, and a resident-cache/LRU boundary. The64-run and100-attempt limits are implemented but not exhaustively boundary-tested. |
| L2 | Eviction deleted a kernel entry before close, potentially losing a failed handle | Close first; delete only on success; retain a failed entry and try another idle candidate. Do not merely swallow the exception and lose ownership. |
| L3 | Client accepted IPv6 while this server serves only IPv4 | Restrict credential egress to the actual literal127.0.0.1 endpoint. |
| L4 | Admin CLI did not validate private connection file/schema | Reuse the private regular-file, protocol/server-id/endpoint schema validator before reading/sending the admin credential. |
| L5 | Old state ownership allow-list was dead/misleading | Remove it; strict unmarked-root rejection is authoritative. |

The digest of reviewer-supplied external evidence cannot prove its contents truthful. Service checks signature, current authority, required labels, exact snapshot/attempt, expiry and consumption. Signing records a reviewer decision; no code-quality or hostile-reviewer claim.

## Live integration facts

The current OpenCode Location connected the project-local stdio bridge; actual MCP tools performed service handshake, start/prepare, unreviewed commit refusal, externally signed synthetic review, first commit and duplicate replay. Independent read-only SQLite saw1 protected transition and1 consumed approval. All7 tools were advertised; HTTP MCP negotiated2025-11-25. Clean HTTP restart/identity/replay and modern/legacy HTTP paths are tested separately. The effect is durable kernel state, not native OpenCode session progression or external file publication.

## Final disposition

All findings above are addressed within this version's stated scope. Coordinator builds of root and app pass. The final app suite passes44 tests in6 files (19 service,3 client,6 wire,6 hardening,8 review-fix,2 CLI); the unchanged reference-root suite passes291 tests in27 files. Each malformed approval in the evidence regression is also checked using a separate read-only SQLite connection for0 approvals/0 consumed/0 advanced transitions before the valid submission.

Reviewer1's targeted follow-up additionally checked sensitivity against the pre-fix local checkpoint:4 fix-coverage tests failed there; after restoring its exact corrected source the complete suite passed. This is a reported local mutation check, not independent scientific replication or a claim that every new test had a pre-fix failure.

The coordinator cleanly stopped the owned original server, verified process exit/lock release, restarted the same state on the reviewed build, preserved server identity/worker credential and reconnected the native project bridge. Actual OpenCode tools performed a **fresh** handshake/prepare/unreviewed refusal/signed review/first commit/replay. The old run also replayed idempotently after restart. Independent SQLite checks confirmed1 transition/1 consumed approval **per fixture run**, not one aggregate transition across all fixture history.

`evidence/server-2026-12-06/live-handshake-02-reviewed.json` preserves observed native receipts, independent SQLite rows, final suite counts and source/test/compiled/lockfile fingerprints frozen before the final native pass and unchanged at recording. These are local integrity checks, not remote/OS attestation. No private state/config/token/key files are part of the source gate; raw failures and original receipt remain preserved separately.

The harness later ended that background process at its120-second timer; exit0 and clean lock release were verified, not presented as uninterrupted uptime. The final detached local relaunch survives its launching shell, has launchd as parent, reconnects the native bridge and returns an idempotent native-tool replay with independent1/1 SQLite counts. `live-handshake-03-detached.json` records this operational correction and unchanged reviewed fingerprints; the full governed-operation receipt02 is not replaced.
