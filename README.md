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
| [Darwin arm64](evidence/latest.json) | 112 passed, 2 Linux-only checks skipped; typecheck and loopback demo passed |
| [Native Linux x86-64](evidence/native-linux/latest.json) | 114 passed; typecheck, loopback demo and simultaneous local/reviewer work passed |
| [Linux container][container] | 114 passed with Docker 29.5.2 (arm64) and Node 26.10.0; recorded startup, review latency and process resource use |
| [Native Pi differential test](packages/conformance/test/pi-native.test.ts) | Pi 1.7.0 and the kernel adapter loaded the same pinned upstream extension. Both denied the scripted destructive call before the executor and allowed the benign call exactly once. |
| [OpenCode adapter + cross-harness differential](packages/conformance/test/opencode-native.test.ts) | The same policy, written for Pi and OpenCode, reached identical kernel decisions on a shared matrix; a recorded real OpenCode 2.4.3 run (`@opencode/sdk`, in-process host) matched the adapter's decisions and protected-effect set exactly. The OpenCode SDK is not a CI dependency, so the native engine is captured out-of-band. |
| [Physical Mac–Linux restart][physical] (earlier revision `e04fda57…`) | The Linux reviewer stopped with no result; the Mac worker timed out while still blocked. The resumed run used the same task, snapshot and attempt and advanced once over SSH-forwarded mTLS. |

The current paired [source digest comparison](evidence/platform-comparison.json) uses `cad80272f9f9133f4d7ac4f2689052128a3dc14b6ec4c914c2119bca0cda3d13`. See the [conformance matrix](docs/conformance.md) for the scope of each test.

[physical]: https://github.com/dragoshont/self-kernel-research/tree/main/evidence/physical-mac-linux/2026-11-29-run2
[container]: https://github.com/dragoshont/self-kernel-research/tree/main/evidence/linux-container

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
