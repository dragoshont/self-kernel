# Two-kernel authenticated review demo

## What is implemented

`packages/cli/src/main.ts` supports:

- a **loopback demo** with two separate identities, two peer registries, two task/state stores and two mTLS servers;
- a **physical-machine procedure** using `reviewer` and `worker` commands;
- explicit key/certificate pairing, role checks, mTLS artifact retrieval, ES256 signed reviews and a durable worker gate;
- reviewer restart recovery for incomplete task records;
- worker `--resume` for a durable pending obligation in the same run/attempt.

The wire API is a small, custom review-task API. It is inspired by the A2A integration boundary in the research [S39], but it is **not claimed to be full A2A conformance**.

## What has actually been executed

Current paired source digest `97026822…a47b`:

```bash
npm ci
npm run typecheck
npm test
npm run demo -- --state-dir <dedicated-state-dir>
```

The Darwin record ran on macOS arm64/Node 26.10.0; the native-Linux record ran on Linux x86-64/Node 22.23.1. Both passed typecheck and the non-platform-specific scenarios, advanced a signed review once and recorded zero effects for the Pi veto. `evidence/platform-comparison.json` proves the runtime digests and protected event traces match.

Physical historical source digest `e04fda57…0d10`:

- a Mac worker and a native Linux reviewer completed authenticated cross-machine review;
- a second run was stopped while its task was `reviewing` and `result=null`, then resumed on the same task/digest after reviewer restart and advanced once with zero effects;
- duplicate, forged, self-approval, stale and unpaired-client negatives produced the expected results;
- app endpoints used SSH-forwarded loopback, while a direct LAN TCP probe timed out.

See `https://github.com/dragoshont/self-kernel-research/tree/main/evidence/physical-mac-linux/2026-11-29-run1/latest.json` for the bounded physical claim and transport record.

Not demonstrated:

- the current physical run on the current source digest;
- direct LAN Mac-to-Linux connectivity;
- a Linux container run (`scripts/run-linux.sh` remains provided only);
- a full A2A interoperability test;
- reviewer correctness beyond the deterministic procedural evidence validator.

## Prerequisites

- Node 26.10.0 is the recorded reference environment; package metadata requires Node `>=22.5`.
- Run `npm ci` on both machines from the same pinned checkout/lockfile.
- Open only the explicitly selected reviewer and worker ports in the local network firewall.
- Use DNS names or fixed IP addresses included in the generated TLS certificate. The certificate verifier is not disabled.
- For the recorded environment, direct LAN inbound ports were unreachable. SSH `-L`/`-R` loopback forwarding was used, with `advertise-host` and endpoint host `127.0.0.1`. That transport must remain labeled tunneled; it is not direct-LAN or Kubernetes networking evidence.
- Never copy `identity/key.pem`. Exchange only `identity/cert.pem`, peer ID, SPIFFE ID/fingerprint and endpoint.

## 1. Generate identities first

On the worker machine:

```bash
npx tsx packages/cli/src/main.ts identity \
  --state-dir .two-machine/worker \
  --kernel-id worker-1 \
  --roles worker \
  --advertise-host <WORKER_IP_OR_DNS>
```

On the reviewer machine:

```bash
npx tsx packages/cli/src/main.ts identity \
  --state-dir .two-machine/reviewer \
  --kernel-id reviewer-1 \
  --roles reviewer \
  --advertise-host <REVIEWER_IP_OR_DNS>
```

Replace the example addresses. `advertise-host` can be a DNS name as long as the name resolves on both machines. The command prints the certificate fingerprint and SPIFFE URI. Verify these values through the chosen out-of-band channel. This manual step is pairing, not discovery.

Exchange:

- worker → reviewer: `.two-machine/worker/identity/cert.pem`
- reviewer → worker: `.two-machine/reviewer/identity/cert.pem`

Store the exchanged copies outside each identity directory, for example `.two-machine/exchanged/`. Do not place a private key in the exchanged directory.

## 2. Start the reviewer

On the reviewer machine:

```bash
SELF_REVIEWER_STATE="$PWD/.two-machine/reviewer" \
SELF_WORKER_CERT="$PWD/.two-machine/exchanged/worker-cert.pem" \
SELF_WORKER_ENDPOINT="https://<WORKER_IP_OR_DNS>:9443" \
SELF_REVIEWER_HOST="<REVIEWER_IP_OR_DNS>" \
./scripts/two-machine/reviewer.sh
```

The script starts `reviewer-1` on `0.0.0.0:9444` and advertises the reviewer host. It writes `ready.json`, including public identity and endpoint. The reviewer:

1. requires the worker's pinned certificate at TLS;
2. authenticates `requestedBy` as the paired worker;
3. accepts only the exact paired worker artifact origin;
4. authenticates artifact fetches over mTLS;
5. verifies evidence bytes against snapshot SHA-256;
6. signs the result with ES256.

## 3. Run the worker

Prepare a source directory containing at least `test-trace.txt`, for example:

```text
src/main.ts
test-trace.txt
README.md
```

Then on the worker machine:

```bash
SELF_WORKER_STATE="$PWD/.two-machine/worker" \
SELF_WORKER_SOURCE="$PWD/path/to/snapshot-source" \
SELF_REVIEWER_CERT="$PWD/.two-machine/exchanged/reviewer-cert.pem" \
SELF_REVIEWER_ENDPOINT="https://<REVIEWER_IP_OR_DNS>:9444" \
SELF_WORKER_HOST="<WORKER_IP_OR_DNS>" \
./scripts/two-machine/worker.sh --run-id run-two-machine --milestone demo
```

The worker pins the reviewer certificate, then:

1. creates an immutable snapshot;
2. evaluates the required review policy;
3. persists a blocked obligation;
4. dispatches to the paired reviewer;
5. waits for and cryptographically verifies the signed result;
6. checks run/milestone/task/digest/attempt/role/expiry;
7. consumes the approval and applies the advanced transition once;
8. runs a `rm -rf` Pi veto probe and confirms no `tool.effect` exists.

`worker/evidence.json` is the worker-side summary. `worker/kernel/kernel.db` contains authoritative run, obligation, approval and transition state. `worker/observations.jsonl` contains observations. The reviewer has `reviewer/a2a-tasks.db` task state.

## 4. Negative evidence

Before treating the experiment as passed, collect at least:

- an unpaired client handshake failure;
- a forged result with a different key rejected;
- a duplicate delivery rejected;
- an old digest/attempt rejected;
- a worker-role peer denied artifact authorization;
- a pinned-certificate mismatch rejected;
- a `review_reject` marker or missing evidence causing a rejected result;
- a destructive Pi action denied with zero `tool.effect` events.

The conformance suite exercises these mechanisms over loopback. A physical execution must record the same rows again with machine/runtime/network metadata; local results cannot be copied into the physical row.

## 5. Restart while pending

The implementation now recovers incomplete reviewer tasks when `A2AReviewerService` starts, and the worker CLI can resume a durable obligation.

Procedure:

1. Stop the reviewer after task acceptance while it is pending.
2. Stop/restart the worker if desired.
3. Restart the reviewer with the same `SELF_REVIEWER_STATE` and pairings.
4. Run the worker command again with the same `--run-id` and `--milestone`, adding `--resume`.

Expected behavior:

- no new snapshot attempt is created;
- the task ID, snapshot digest and obligation survive;
- the reviewer reprocesses an `accepted`/`reviewing` incomplete task;
- dispatch retries reuse the existing task ID when needed;
- transition remains idempotent after completion.

This recovery path was executed across physical Mac and Linux machines at historical source digest `e04fda57…0d10`, using SSH-forwarded loopback. Its pending/restart evidence is `https://github.com/dragoshont/self-kernel-research/tree/main/evidence/physical-mac-linux/2026-11-29-run1/restart-pending-before-stop.json`, `restart-after-stop.json` and `restart-resumed-task.json`. It is not marked as evidence for the current digest.

## 6. Revocation and replacement

Call `PeerRegistry.revoke(peerId)`, reload the TLS trust bundle, and pair a new certificate only after an explicit operator decision. The 0.1 code rejects active key replacement. Do not overwrite a private key and expect the old pairing to follow it.

The existing prototype uses self-signed pinned certificates and short-lived validity metadata. It is not SPIRE, a CA hierarchy, an automatic rotation service, or an update system.

## Claim boundary

A successful local/physical run proves only:

- the named procedure was enforced;
- the authenticated role returned a bound result;
- the kernel required it at the protected transition;
- the recorded action/effect behavior matched the assertions.

It does not prove the reviewer’s semantic assessment, safety of same-user native code, a confined runtime, full A2A compatibility or cross-platform portability beyond the exact recorded runs.
