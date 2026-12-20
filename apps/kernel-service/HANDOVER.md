# Local server handover — 2026-12-06

The minimal service and native OpenCode client are working locally. The effect is a durable reference-kernel milestone transition, authorized by an external signed review of an exact snapshot/attempt. It is not governance of every native tool or external file publication.

## Operator entry points

- Branch: `server/2026-12-06-runtime`, based on published main `4f2e40a`, not private corrective-history ancestry.
- Service: `apps/kernel-service/dist/main.js`; loopback HTTP endpoint is recorded in private `.self-kernel-server/connection.json`.
- OpenCode: project-local `self-kernel` MCP entry uses `apps/kernel-service/dist/opencode-stdio.js`; all7 worker tools are available in this Location. No credential value is embedded in project configuration.
- Public reviewer pin and private signing key: reused from the ignored `.self-kernel-reviewer` fixture directory. The server receives only the public pin. Do not commit/share the fixture key, credentials, state, project config or raw diagnostics.
- Startup, signing, revocation and clean stop commands: [README.md](README.md).

The installed CLI is OpenCode2.0.31 and the official MCP SDK is pinned at2.4.0. Query the **explicit project Location** when diagnosing native MCP state; an unqualified CLI listing may address a different Location. Native project configuration reloads live; no OpenCode service restart/global configuration change is required.

## Verified integration

The first real native-tool pass is retained as `evidence/server-2026-12-06/live-handshake-01.json`. It records the actual protocol/nonce/profile handshake, unreviewed commit refusal, signed synthetic review, first commit and exact replay. Independent read-only SQLite saw0 transitions/0 consumed approvals before review and1/1 afterward; duplicate returned `alreadyApplied`. No emitted-event count was substituted for a durable-effect check.

The reviewed build was cleanly restarted on the same state and endpoint, `http://127.0.0.1:53863/mcp`. Server identity and worker credential survived without disclosure; the instance changed, and the native project bridge reconnected. The server is left running as a **detached local process**, not a time-limited harness background command.

The final gate is `evidence/server-2026-12-06/live-handshake-02-reviewed.json` (SHA256 `39d5c7201c028a0dd1f4537771d9ef00ebeb4c387623a4534f845bfd41d1b0e8`). It records a fresh current-build native handshake and governed operation, and preserved idempotency of the earlier run after restart. Each fixture run has exactly1 protected transition/1 consumed approval; these are per-run counts. The earlier receipt and failed controls were preserved, not rewritten. Source/test/compiled/lockfile fingerprints were frozen before the final native pass and checked unchanged afterward; this is local integrity, not OS/remote attestation.

After that successful operation, the harness's120-second background-command timer stopped its server cleanly (exit0/owned lock released). This was not continuous availability and is retained as an operational failure. A detached relaunch, adopted by launchd rather than the harness shell, is independently verified in `evidence/server-2026-12-06/live-handshake-03-detached.json` (SHA256 `8fcc18c5fdb12bb58a0e246731f42598b9d5c717bb4e906ec94198a34968254f`). Actual native tools re-handshook and replayed the reviewed operation without reexecution; SQLite remains1 transition/1 consumed approval, and the reviewed build fingerprints are unchanged.

## Review and security boundary

See [REVIEW.md](REVIEW.md) for the independent review, real before-fix failures and corrections. Exact required evidence labels and nonzero digest references prevent unsolicited/ambiguous review fields; **external test evidence remains the reviewer's signed attestation**. The server does not execute tests or evaluate their truth.

Tokens are static private worker/admin credentials and survive clean restart. Revocation is durable within this root, including cold per-run approval stores, not exported to newly created state. HTTP is IPv4 loopback only, with Host/Origin/body/auth guards. Reviewer/admin minting is not exposed as an MCP tool. Canonical pins, private files, non-symlinked state and an owned PID/lease lock are checked. This assumes trusted native code under one OS user; no hostile-same-user confinement, remote attestation, provider-egress control, production-security certificate or arbitrary exactly-once external effect is claimed.

## Operations and retained work

- Leave the usable local server running; its endpoint is discoverable without displaying credentials. Stop it cleanly with SIGTERM/Ctrl-C, retaining durable state.
- Do not SIGKILL to restart. A crash can leave a stale lock; automatic takeover is deliberately unsupported. Never delete an active instance's lock or discard a registry to "repair" reviewer history.
- Quotas:64 persistent runs,16 cached kernels,100 prepares/run;64 files/128KiB inline content and512KiB HTTP body. There is no run-history deletion/retention API in this version.
- Existing research/evidence, published branches, corrective/benchmark worktrees and operator changes are outside this branch's changes. Original H1 PARTIAL, H2 FAIL, H3–H5 PARTIAL remain unchanged; the local service demonstration does not upgrade those scientific conclusions.
- No public push, new purchase, provider/model trial, global OpenCode setting change or shared dependency write. Two local Qwen Q5 contexts were used under the user's resource preference; helper inference totals are not exposed, and protocol tests themselves dispatch no model.

## Final local gate

- Root and app TypeScript builds: PASS.
- App: **44/44 tests**,6 files (19 service,3 client,6 wire,6 hardening,8 review-fix,2 CLI).
- Reference root: **291/291 tests**,27 files; reference-kernel source unchanged.
- Adversarial findings: addressed; exact evidence set, canonical pin, failed-close ownership, IPv4-only client, private admin connection validation, dead-code removal and concurrency/body/LRU coverage are in the final source. External evidence quality remains explicitly out of scope.
- Native OpenCode MCP: connected,7 tools, protocol/profile/nonce/identity agreement verified; HTTP MCP2025-11-25. Fresh unreviewed refusal → reviewed first commit → idempotent replay, independently checked in SQLite.
- Source and sanitized evidence were initially committed locally on the server branch. Private state, credentials, signing key, generated config and raw diagnostics remain ignored. The original build made no push, global configuration change or shared dependency write; subsequent publication is recorded below.

## Publication update — 2026-12-20

The operator explicitly lifted the local-only constraint and authorized publication. All four implementation/review/evidence commits through `8c2e269` were pushed to `origin/server/2026-12-06-runtime` in [dragoshont/self-kernel](https://github.com/dragoshont/self-kernel). This server and its OpenCode client are in the same repository, under `apps/kernel-service`; the separate local folders are worktrees, not additional repositories. Main and unrelated corrective/benchmark branches were not pushed or merged. The original evidence and local-only build history remain unchanged.

Before publication, the coordinator reran44 app tests and291 reference tests successfully, checked all four new commits for known private values/paths (including repeated percent encoding), and verified that the reviewed source/build fingerprints were unchanged. These are scoped local checks, not a general credential-discovery or production-security guarantee.

To check the running server without displaying credentials:

```sh
node apps/kernel-service/dist/client-cli.js --connection .self-kernel-server/connection.json
```

For clean shutdown of this background instance, read its PID from private `.self-kernel-server/server.lock`, verify the process is this service, then send SIGTERM. Do not publish the lock/config or blindly kill another process. Restart with the same pin/state using the commands in the README; keep port53863 if a stable endpoint is wanted, or use port0 and let the private connection file tell the bridge the new endpoint.
