# Self-kernel reference implementation

Experimental TypeScript/Node implementation of the research charter in [self-kernel-research](https://github.com/dragoshont/self-kernel-research).

This is a **reference mechanism**, not a production kernel or a security audit. The public contract is `self.kernel@0.1.0` and is intentionally experimental. Native modules and same-user subprocesses are trusted code, not sandboxes. The workspace remains marked private to npm, so publishing this GitHub repository does not publish its `@self/*` packages to the npm registry.

## What is implemented

- versioned extension interfaces, JSON schema/semantic manifest validation and capability grants;
- deterministic policy providers with allow/deny/defer outcomes;
- authoritative durable milestone barrier and idempotent protected transitions;
- immutable content-addressed snapshots and bounded reads;
- signed, pinned-identity A2A-inspired peer review over mTLS;
- mandatory review and bounded Pi foreign-plugin adapter modules;
- non-authoritative observability sinks;
- timeout, cancellation, queue/concurrency and rate-budget primitives;
- local two-logical-kernel CLI demo and physical two-machine review procedures;
- conformance, claim/evidence, unsupported-capability and Wasm evaluation records.

## Executed versus not claimed

Executed and recorded in this repository:

- 106 tests passed on Darwin arm64/Node 26.10.0; 2 Linux-only checks skipped;
- all 108 tests passed on native Linux x86-64/Node 22.23.1;
- identical source digest `5653d41070cb30ab6030d78127364ea8582189e27e1fb484e3080f5a09a5f795`, typecheck success, and matching protected demo event traces;
- a two-logical-kernel loopback authenticated review and Pi pre-tool veto;
- a historical physical Mac↔Linux authenticated review and restart-while-pending run through an SSH tunnel at runtime digest `e04fda57c8c22ada4a08a68bf4f5a3acdaa40ba2da9674895fa062eb4fbc0d10`.

Not claimed:

- general Mac/Linux equivalence beyond the exact source revision and recorded environments;
- full A2A, ACP or AHP conformance;
- a confined Wasm runtime;
- sandboxing of Node subprocesses or hostile native-code containment;
- native Pi-host semantic equivalence (the adapter test uses one pinned local fixture);
- production peer discovery, signing, rotation, marketplace or update infrastructure;
- semantic correctness of an LLM reviewer;
- direct LAN reachability or Kubernetes/Flux exposure in the recorded physical run; it used SSH-forwarded loopback endpoints.

Start with the [implementation documentation](docs/README.md). The research charter, ADR context and long-form evidence analysis live in [self-kernel-research](https://github.com/dragoshont/self-kernel-research).

## Run

Requires Node 22.5 or newer; the recorded reference run used Node 26.10.0 on Darwin arm64.

```bash
npm ci
npm run typecheck
npm test
npm run demo -- --state-dir .demo-run
npm run evidence  # reproducible typecheck/test/demo record
```

The demo creates two logical kernels over loopback mTLS, blocks a milestone pending review, validates a signed snapshot-bound result, advances once, and verifies a Pi pre-tool veto without an effect. It records `localOnly: true` and `physicalMachinesClaimed: false`.

`npm run evidence` records typecheck, test and loopback-demo output while omitting the disposable runtime state and private keys. Run the first two commands on their respective hosts, copy the Linux evidence directory to the Darwin checkout, and compare the records:

```bash
SELF_EXECUTION_PROFILE=darwin-local npm run evidence
SELF_EXECUTION_PROFILE=native-linux SELF_EVIDENCE_DIR=evidence/native-linux npm run evidence
npm run evidence:platform -- --darwin evidence/latest.json --linux evidence/native-linux/latest.json
```

For two physical machines, follow `docs/two-kernel-demo.md` and use `scripts/two-machine/{reviewer,worker}.sh`. `scripts/run-linux.sh` provides a Docker path; its presence is not evidence that the container path has executed.

## Workspace layout

```text
packages/contracts/                  experimental types, schema, versions, capabilities
packages/kernel/                     SQLite state, broker, host, gate, artifacts, budgets
packages/modules/review-policy/       mandatory milestone-review module
packages/modules/peer-a2a/           pairing, mTLS, signed review tasks/artifacts
packages/modules/pi-adapter/         bounded foreign Pi hook adapter and pinned fixtures
packages/modules/observability/      best-effort JSONL + counting sinks
packages/conformance/test/           row-tagged contract and scenario tests
packages/cli/                        local/physical two-kernel procedures
docs/                                contract, conformance, claims and run procedures
evidence/                            sanitized executed records and claim boundaries
scripts/                             evidence, digest, Linux and two-machine utilities
```

## Evidence-first rule

An implementation change is incomplete if its supported claim is not in `docs/conformance.md` / `docs/claim-to-evidence.md`, or if an unimplemented capability is not in `docs/unsupported.md`. Passing one platform test does not support another platform. Raw evidence must record its source digest; an evidence record from another revision is historical, not current.

## License

Apache-2.0. See [LICENSE](LICENSE) and the [upstream dependency license record](https://github.com/dragoshont/self-kernel-research/blob/main/docs/provenance.md).
