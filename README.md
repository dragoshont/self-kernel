# Self-kernel

An experimental TypeScript kernel that checks agent policies before a tool runs or a milestone advances. When policy requires independent review, the kernel keeps the milestone blocked in SQLite until the assigned peer returns a valid signed review for that exact snapshot.

## Quick start

Use **Node 22.19.0 or newer** and npm:

```bash
npm ci
npm run build
npm run demo -- --state-dir .demo-run
```

The demo runs two logical kernels on one machine over mutual TLS. Look for `awaiting_review → approved → advanced` in `.demo-run/evidence.json` and a tool veto with `effectEventCount: 0`. The demo retains its disposable state locally; `npm run evidence` runs typecheck, the conformance suite and the demo, then retains only the evidence.

## Verified behavior

| Experiment | Result |
|---|---|
| [Darwin arm64](evidence/latest.json) | 139 passed, 2 Linux-only checks skipped; typecheck and loopback demo passed |
| [Native Linux x86-64](evidence/native-linux/latest.json) | 141 passed; typecheck, loopback demo and simultaneous local/reviewer work passed |
| [Linux container][container] | 141 passed with Docker 29.5.2 (arm64) and Node 26.10.0; recorded startup, review latency and process resource use |
| [Native Pi differential test](packages/conformance/test/pi-native.test.ts) | Pi 1.7.0 and the kernel adapter loaded the same pinned upstream extension. Both denied the scripted destructive call before the executor and allowed the benign call exactly once. |
| [Native OpenCode SDK](evidence/opencode-native/latest.json) | A native SDK tool matched five standalone and kernel-bridged outcomes. A configured deny stayed final; unavailability, timeout and a malformed reply each blocked the marker effect. This run used a scripted provider. |
| [Installed CLI bridge](evidence/experiments/experiment-a3.json) | OpenCode CLI v2.0.31 loaded the kernel bridge plugin: 24/24 cases passed — nine strict host-enforcement cases and fifteen shared-matrix replays. A gated allow executed a real file effect, a gated deny left the sentinel intact, the ungated control executed the same command, and four transport faults each failed closed with zero effect. Every case records the kernel ledger decision and whether the installed host enforced it; in this isolated run the host enforced all fifteen replays. |
| [Two-machine gated effect](evidence/experiments/experiment-b3.json) | 30/30 advance pairs across a Mac reviewer and Linux worker over SSH-forwarded mTLS: 20 normal, 5 after-advance `SIGKILL`, 5 pending-kill resumes, plus a reject control and 3 setup-kill negatives. Every advance pair produced exactly one idempotency-keyed sink effect; the executor crash retries were recorded as duplicates. In each setup-kill negative the worker died inside the reviewer's delay, so the reviewer's artifact fetch failed; it still recorded a verified signed reject while the worker stayed durable `awaiting_review` with zero advances and zero applied effects. |
| [Physical Mac–Linux restart][physical] (historical source digest `d70f4dae…`) | The Linux reviewer stopped with no result; the Mac worker timed out while still blocked. The resumed run used the same task, snapshot and attempt and advanced once over SSH-forwarded mTLS. |

The current paired [source digest comparison](evidence/platform-comparison.json) uses `dfa1a147cf5ef589b1be89b55991daaef1e6ba1be0b27a2c1f67cca1fafd7a44`. See the [conformance matrix](docs/conformance.md) for the scope of each test.

[physical]: https://github.com/dragoshont/self-kernel-research/tree/82c3cf5/evidence/physical-mac-linux/2026-11-29-run2
[container]: https://github.com/dragoshont/self-kernel-research/tree/ea7731a9e09ef6bd89e4d66bbddace31b44f36d1/evidence/linux-container

## Contract and scope

The experimental [`self.kernel@0.1.0` contract](docs/contract.md) defines extension manifests, capability grants, ordered policy evaluation, cancellation and failure behavior. The peer module uses a custom, A2A-inspired API with explicit certificate pairing. The Pi adapter supports a bounded headless veto profile; the native comparison covers one pinned extension and two scripted cases.

Native modules and same-user subprocesses retain their OS privileges. The project makes no claim of Wasm confinement, full A2A/ACP/AHP interoperability, direct-LAN reachability, or semantic correctness of reviews. See [unsupported capabilities](docs/unsupported.md) and the [research charter](https://github.com/dragoshont/self-kernel-research).

## Reproduce the evidence

`npm run evidence` records typecheck, test and loopback-demo output while omitting the disposable runtime state and private keys. Run the first two commands on their respective hosts, copy the Linux evidence directory to the Darwin checkout, and compare the records:

```bash
SELF_EXECUTION_PROFILE=darwin-local npm run evidence
SELF_EXECUTION_PROFILE=native-linux SELF_EVIDENCE_DIR=evidence/native-linux npm run evidence
npm run evidence:platform -- --darwin evidence/latest.json --linux evidence/native-linux/latest.json
```

See the [two-machine procedure](docs/two-kernel-demo.md) for the physical run and [`scripts/run-linux.sh`](scripts/run-linux.sh) for the Docker route. The [implementation docs](docs/README.md) link the contract, operational guides and evidence.

## Workspace layout

```text
packages/contracts/                  experimental types, schema, versions, capabilities
packages/kernel/                     SQLite state, broker, host, gate, artifacts, budgets
packages/modules/review-policy/       mandatory milestone-review module
packages/modules/peer-a2a/           pairing, mTLS, signed review tasks/artifacts
packages/modules/pi-adapter/         bounded Pi adapters, including native headless tool_call
packages/modules/opencode-adapter/   bounded OpenCode adapter (permission.evaluate veto)
packages/modules/observability/      best-effort JSONL + counting sinks
packages/conformance/test/           row-tagged contract and scenario tests
packages/cli/                        local/physical two-kernel procedures
docs/                                contract, conformance, claims and run procedures
evidence/                            sanitized executed records and claim boundaries
scripts/                             evidence, digest, Linux and two-machine utilities
```

## License

Apache-2.0; the vendored Pi extension retains its [MIT license](packages/conformance/test/fixtures/pi-permission-gate.LICENSE). The npm workspace is private; the packages are distributed as source through this repository.
