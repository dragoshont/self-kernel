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

Current paired run: see the [source digest and platform comparison](../evidence/platform-comparison.json).

```bash
npm ci
npm run typecheck
npm test
npm run demo -- --state-dir .demo-run
```

The Darwin record ran on macOS arm64/Node 26.10.0; the native-Linux record ran on Linux x86-64/Node 22.23.1. Both passed typecheck and the non-platform-specific scenarios, advanced a signed review once and recorded zero effects for the Pi veto. `evidence/platform-comparison.json` proves the runtime digests and protected event traces match.

The current [Experiment B3 record](../evidence/experiments/experiment-b3.json) pairs a macOS reviewer with a native Linux worker. Review and artifact traffic used mTLS; effect delivery to the fixture sink used HTTP. Both used SSH-forwarded loopback. The runner covers 20 normal pairs, 5 after-advance crashes and 5 pending-kill resumes, plus one reject control and 3 setup-kill negatives. Each advance pair produced one distinct sink effect, with executor retries recorded as duplicates. The executor derives the effect outside the kernel's SQLite transaction. Each setup-kill summary records the blocking `artifact_unavailable` finding and the recorder's verification of the reviewer signature. The worker stayed `awaiting_review` with zero advances and zero sink deliveries.

The [historical physical restart run][physical] used a Mac worker and native Linux reviewer at source digest `d70f4dae…01a8`:

- the reviewer process stopped with its durable task `reviewing` and no result;
- the Mac worker hit its own polling timeout while its milestone was still blocked;
- both processes started again, with `--resume` on the Mac. The same task, snapshot and attempt completed, then the worker advanced once with zero effects after the veto;
- missing evidence, duplicate, forged, self-approval, stale and unpaired-client negatives produced the expected results;
- app endpoints used SSH-forwarded loopback, while a direct LAN TCP probe timed out.

[physical]: https://github.com/dragoshont/self-kernel-research/tree/82c3cf5/evidence/physical-mac-linux/2026-11-29-run2

Not demonstrated:

- direct LAN Mac-to-Linux connectivity;
- a full A2A interoperability test;
- reviewer correctness beyond the deterministic procedural evidence validator.

## Prerequisites

- Node 26.10.0 and 22.23.1 are the recorded runtimes; the workspace requires Node `>=22.19.0`.
- Run `npm ci` and `npm run build` on both machines from the same pinned checkout/lockfile.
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
  --advertise-host worker.example.internal
```

On the reviewer machine:

```bash
npx tsx packages/cli/src/main.ts identity \
  --state-dir .two-machine/reviewer \
  --kernel-id reviewer-1 \
  --roles reviewer \
  --advertise-host reviewer.example.internal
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
SELF_WORKER_ENDPOINT="https://worker.example.internal:9443" \
SELF_REVIEWER_HOST="reviewer.example.internal" \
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
SELF_REVIEWER_ENDPOINT="https://reviewer.example.internal:9444" \
SELF_WORKER_HOST="worker.example.internal" \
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

### Reproduce the SSH-forwarded transport

Generate both identities with `--advertise-host 127.0.0.1`. Set both `SELF_*_HOST` and the hosts in both `SELF_*_ENDPOINT` URLs to `127.0.0.1`. Set `SELF_WORKER_LISTEN_HOST=127.0.0.1` for the worker and `SELF_REVIEWER_LISTEN_HOST=127.0.0.1` for the reviewer. Keep this tunnel open from the Mac while running the commands above:

```bash
ssh -NT -o ExitOnForwardFailure=yes \
  -L 127.0.0.1:9444:127.0.0.1:9444 \
  -R 127.0.0.1:9443:127.0.0.1:9443 \
  "${LINUX_SSH_DEST:?Set LINUX_SSH_DEST to the reviewer host}"
```

## 4. Negative evidence

The [current physical record][physical] includes:

- an unpaired client handshake failure;
- a forged result with a different key rejected;
- a duplicate delivery rejected;
- an old digest/attempt rejected after an edit;
- a worker self-approval rejected;
- a `review_reject` marker or missing evidence causing a rejected result;
- a destructive Pi action denied with zero `tool.effect` events.

The loopback suite separately checks that a worker-role peer cannot retrieve artifacts and that a certificate pin mismatch fails. Refer to that suite for those two checks.

## 5. Restart while pending

The implementation now recovers incomplete reviewer tasks when `A2AReviewerService` starts, and the worker CLI can resume a durable obligation.

Procedure:

1. Start the reviewer with `SELF_REVIEW_DELAY_MS=30000` so there is time to observe a pending task.
2. Stop the reviewer after the task reaches `reviewing` and before it records a result.
3. Let the worker time out, then start it with the same `--run-id` and `--milestone`, adding `--resume`.
4. Once the resumed worker is listening, restart the reviewer with `SELF_REVIEW_DELAY_MS=0`, the same `SELF_REVIEWER_STATE`, and the same pairings.

Expected behavior:

- no new snapshot attempt is created;
- the task ID, snapshot digest and obligation survive;
- the reviewer reprocesses an `accepted`/`reviewing` incomplete task;
- dispatch retries reuse the existing task ID when needed;
- transition remains idempotent after completion.

The [current physical record][physical] includes the before-stop, after-stop, timeout and resumed states with timestamps under `latest.json.restart`. When recovering both processes over a tunnel, start the resumed worker before restarting the reviewer so its authenticated artifact endpoint is available.

### Terminal-failed duplicates and review capacity

- A duplicate `POST /a2a/review` whose content matches a `completed`, `accepted` or `reviewing` task is idempotent: it acknowledges without starting a second run. Different content is refused with `409`.
- Polling a failed review makes its assigned, blocked obligation `dispatch_failed`. A retry before the deadline reuses the same task ID and reopens the durable reviewer record (`failed` → `accepted`); the `202` acknowledgement identifies the reopened task. An expired failed task returns `410`, so recovery requires a fresh milestone attempt. The acknowledgement alone never advances the milestone.
- Concurrent reviewer callbacks are bounded by `maxConcurrentReviews` (default 4) and the bound is shared by live admissions and startup recovery. Tasks beyond the bound keep their durably stored `accepted` state, start in FIFO order when a slot frees, and resume from the task database if the process stops first; the `202` ack always means the task is durably stored and scheduled. The task state moves to `reviewing` only when a callback actually starts.
- A timed-out callback still holds its slot until it settles. A trusted callback that ignores cancellation can reduce throughput; its late result is discarded and cannot turn the failed task into an approval.
- A review failure records `error` on the task row. Omitting an error on a state change preserves it, a new failure replaces it, and only recording a completed result clears it explicitly.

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
