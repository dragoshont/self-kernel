# Explicitly unsupported capabilities in experimental 0.1

This list is part of the design boundary. Unsupported does not mean silently approximated: where a manifest, invocation or connection can claim the property, the implementation must reject or report `NOT EXECUTED` rather than convert absence into approval.

## Rejected or refused at runtime

| Capability | Behavior in 0.1 | Failure/evidence |
|---|---|---|
| Confined WebAssembly component | Manifest shape exists, but `ExtensionHost.activate` refuses the runtime | `E_UNSUPPORTED_TRUST_CLASS`; `C09-04` |
| Foreign Pi `message:transform` | Registration surface is read, activation fails if source registers the hook | `E_UNSUPPORTED_SEMANTICS`; pinned unsupported fixture/test |
| Foreign Pi `tool:replace` | Same | `E_UNSUPPORTED_SEMANTICS` |
| Foreign Pi `stream:chunk` | Same | `E_UNSUPPORTED_SEMANTICS` |
| Observation module as policy provider | Manifest and gate reject classification/direction | Invalid contract or defensive `E_PROTOCOL` trace |
| Extension-provided host interface or host-required extension interface in wrong direction | Manifest validation fails | `E_UNSUPPORTED_CONTRACT` |
| Missing required capability | Activation remains failed; policy cannot fallback to allow | `E_CAPABILITY_DENIED`; C09-03 |
| Unknown capability or invalid scope | Manifest validation or broker fail-closed | `E_UNSUPPORTED_CONTRACT` / `E_CAPABILITY_DENIED` |
| Unpaired/revoked peer | TLS or subsequent registry authorization fails | `E_UNAUTHORIZED_PEER`; C09-12 |
| Peer certificate that claims another SPIFFE kernel ID | Pairing rejects | `E_UNAUTHORIZED_PEER` |
| Active peer key replacement | Rejected until explicit revoke and re-pair | `E_UNAUTHORIZED_PEER` |
| Insecure HTTP peer transport | Client requires `https:`; server uses mTLS TLS 1.3 | `E_INSECURE_TRANSPORT` is reserved, but the transport throws before request |
| Extension-provided tool execution and review-result dispatch | IDs are reserved; the prototype exposes separate trusted executor and review ports | Activation rejects such provider declarations with `E_UNSUPPORTED_SEMANTICS` |
| Review for stale run/milestone/digest/attempt/task | Result rejected before approval transition | `E_STALE_APPROVAL` or `E_INVALID_RESULT` |
| Replay/duplicate delivery or same reviewer re-answer | An identical review ID cannot be inserted again; a closed task cannot accept another result | `E_DUPLICATE` or `E_STALE_APPROVAL` |
| Artifact path traversal, symlink, hash or size mismatch | Snapshot/read operation rejects | Error and 404 on peer path; artifact tests |
| Protected tool effect after policy denial/cancellation | Executor is not called and no `tool.effect` is recorded | C09-06 and C09-09 |
| Hot reload during run | Manifest must declare `reloadDuringRun: false` | No schema/runtime path for `true`; not promised |

## Trusted native limitations

- An in-process module has the kernel process's OS authority. Capabilities broker the host services, but they are not an OS sandbox.
- An `rpc-process` retains the OS authority of the spawning account. Cancellation and process separation do not establish hostile-code confinement.
- Arbitrary native code can perform ambient filesystem/network/process operations not visible to the broker. The threat model must not depend on the manifest alone for such code.
- A native module that ignores cooperative cancellation may continue consuming CPU inside the process boundary. The prototype cannot preempt arbitrary in-process native code.
- An external tool effect already committed before cancellation may not be reversible. 0.1 does not promise rollback or exactly-once across an uncoordinated external system.

These are **trusted-native** modules. They are not named “sandboxed.”

## Deferred but not implemented

| Capability | Current limitation | Re-entry evidence |
|---|---|---|
| Wasmtime/Extism/Component Model runtime | No loader, WIT/binding, fuel/epoch, memory, filesystem or host-function runtime | Complete the [Wasm evaluation](https://github.com/dragoshont/self-kernel-research/blob/main/docs/wasm-evaluation.md) on Mac and Linux |
| Full A2A wire/protocol conformance | Custom HTTPS/mTLS review task API only | Interop vectors and official semantics comparison; never infer from peer proximity |
| Agent Card discovery, mDNS pairing or automatic peer install | Discovery hints type exists; demo pairing is manual/out-of-band | Authenticated trust bootstrap and revocation tests; keep discovery hint untrusted |
| ACP client integration | No module or protocol implementation | Scope decision from ACP/AHP/framework comparison |
| AHP session protocol | No protocol implementation; only the kernel's own authoritative store | Two clients/reconnect/order test if adopted |
| VS Code Agent Host integration | No native adapter | Adapter-specific behavior and process authority test |
| Microsoft Agent Framework integration | No connector | Keep framework composition distinct from internal gate contract |
| General Pi-host equivalence | The native comparison covers one pinned headless `tool_call` veto. The bridge refuses interactive UI, input mutation and other native hooks | Differential tests for more extensions and hook semantics |
| Installed-harness fail-closed behavior under arbitrary CPU starvation | The retained A3 recording is isolated: 24/24 cases, and its fifteen shared-matrix replays record host enforcement per replay (15/15 enforced, zero late denies). An operator-observed run concurrent with a container build recorded a kernel deny whose host tool still completed on `matrix-rm_rf_leading`; no retained machine record covers that load condition | A reproducible starvation test with a retained failing record, a host-level fail-closed default, and a fix or an explicit bounded claim |
| General Mac/Linux equivalence beyond the recorded revision | Current digest `dfa1a147…` passed Darwin, native Linux and an Alpine container on Linux; the historical `d70f4dae…01a8` run passed the same three profiles; no broader matrix | Versioned release matrix across OS versions, architectures, Node versions and filesystems |
| Production physical-network operation | The current B3 two-machine run and the historical restart used SSH-forwarded loopback; the direct-LAN probe timed out | A direct route plus firewall, latency, restart and partition evidence |
| Multi-tenant Linux workload isolation | C09-14 records independent local and remote work on native Linux loopback | Multi-process/network/cgroup isolation and adversarial concurrent-load evidence |
| Marketplace, auto-discovery/install, dependency installation | No installer | Provenance/signature/update threat model before introduction |
| Automatic mutable update consumption | No updater | Pinned digests/locks first; TUF policy separately designed [S38] |
| Signed plugin distribution | No signature verification or policy | Use maintained Sigstore/TUF tooling after threat model; signatures do not mean code is benign |
| Real SPIRE workload identity | No SPIRE deployment; manual pinned self-signed certs only | Trust-domain/bundle/rotation experiment |
| CA hierarchy and automatic certificate rotation | Manual 30-day cert pairing path | Explicit renewal/revocation test; do not silently replace pinned key |
| Multi-party reviewer thresholds across independent peers | 0.1 rejects `count` other than `1`; one configured reviewer is dispatched per obligation | Future `count > 1` dispatch/role-distinctness tests across multiple paired reviewers |
| Browser and embedded profiles | No profile implementation | Profile declaration, runtime/transport test and supported resource bounds |
| Whole-session migration or transparent multi-harness continuity | Not defined | Durable protocol/state-migration evidence and cancellation semantics |
| Secret storage or platform keychain integration | Identity key is mode `0600` in a state directory | Platform-specific protected key storage before a stronger claim |
| Revocation of a JWS signer with global CRL/OCSP policy | Local pair record revocation only | Maintained trust bundle/revocation design |
| General remote shell/tool execution | Default tool executor records only; CLI deliberately has no external shell | A real executor with capability, cancellation and idempotency contract |
| Remote peer discovery from mDNS | None | Authenticated candidate-only discovery test |
| Shared or distributed database | SQLite state is local per kernel | Cross-machine consistency protocol if ever required |
| OS-level resource containment / memory declarations | No sandbox/cgroup/rlimit; `maxMemoryBytes` is explicitly rejected by manifest validation | Platform backend implementation and adversarial test |
| Security audit | None claimed | Independent audit of cryptography, SSRF, pairing, file serving, process and update surfaces |

## Not deduced from the current success

Passing the loopback demo does **not** prove:

- same-user native code is safe;
- the reviewer's LLM/analysis is correct;
- the adapter is semantically equivalent to Pi;
- A2A, ACP or AHP compatibility;
- Linux or physical-machine portability;
- full distributed cancellation, consensus or exactly-once semantics;
- signed artifact provenance or safe automatic updates;
- a stable version-1 contract.

For supported mechanisms and their precise evidence, use `docs/conformance.md` and `docs/claim-to-evidence.md` rather than this unsupported list.
