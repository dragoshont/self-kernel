# Phase 2 real Pi summary transplant and native-hook comparator

## Outcome and boundaries

**H1: PARTIAL.** Unchanged installed Pi 1.7.0 `generateSummaryWithUsage` was used by actual Pi `AgentSession.compact()` hooks and OpenCode **SDK 2.4.3** compaction hooks. Captured summary-provider requests, committed host compactions, usage, and the next actual scripted-provider request independently establish nontrivial summary reuse. A separate native Pi **default** compactor control establishes original donor-host use, including split-turn/file-operation behavior.

This is **summary-generation reuse, not full Pi compactor/session-tree replacement**. It is not installed OpenCode CLI 2.0.31 evidence. The parent owns separate installed-CLI blocker records; this fixture never retries that arm. No live model was used. All streams are instrumented deterministic fixtures and all HTTP endpoints are `.invalid`, intercepted in-process.

**H2: no measured incremental reduction.** Both arms use the same donor and exactly the same host fixtures/independent replay. Direct native wiring is 1 file / 565 bytes / 8 lines. The optional contract plus donor adapter is 2 files / 1551 bytes / 36 lines, plus a separate 736-byte / 9-line compile-only conformance file. Shared host projection, host setup, scripted providers, acceptance/replay and donor costs are reported separately, not assigned only to one arm. The synthetic update required **zero consumer adapter edits in either arm**. These observations do not establish causal development time or lifetime maintainability.

## Findings not normalized into passes

- Pi refuses a small nonempty history; OpenCode SDK manually invokes the hook and commits a summary. Both frozen short-history parity assertions fail in the target. An earlier expectation that only long histories can reach this manual SDK seam was too broad; the long seed remains useful but is not a demonstrated necessity for all manual compactions.
- Pi passes a previous summary via `<previous-summary>` and update instructions. The target supplies it as ordinary transcript content, so donor update-protocol parity is **not** established, although repeated actual target compaction does carry the prior marker.
- The donor rejects provider errors, length stops and summary tool calls, but accepts empty text and an aborted stream's text. Empty summaries commit through both hosts.
- Native Pi during-compaction cancellation prevents commit using its own signal check. OpenCode's hook has no native `AbortSignal`. Injected donor-signal cancellation therefore commits in these fixtures. A **separate actual `sessions.interrupt` control** prevents commit in both target arms, but does not automatically abort the donor signal; the fixture releases it afterward. Do not equate these two experiments or claim cancellation propagation.
- Native Pi split-turn merging and read/modified tracking pass default-compactor controls; they were **not transplanted** by the summary-only service. Known Pi custom messages serialize in a native control; an unknown role is silently omitted by the standalone donor. The target custom-role boundary remains unavailable.
- The deep donor path is an installed-version-specific **internal-path dependency**, even though `compact`/`prepareCompaction` are also public root exports. Import probing observes **252 loaded files, 10 coding-agent files, 6 packages, 1,785,407 disk bytes**; it loads Pi session projection and Pi AI, not the coding-agent root entry, AgentSession or interactive UI. This is not dependency-free reuse or a theorem about future paths.
- Upstream summary serialization omits call IDs and result tool names. Update checks preserve the existing call-name/argument and ordered-result representation, **not stronger call-ID binding**.

The final 16-row family matrix, exact source/record hashes, raw observations and status counts are in `transplant-results-01.json`; all earlier failures remain append-only. Offline replay records **64/66** assertions: the two failed assertions are the small-history target mismatch, and retained cancellation/empty-summary gaps are reported separately rather than counted as blanket family passes.

## Frozen protocol and artifacts

- `manifest.json` was recorded before scored runs in `transplant-manifest-01.json`. It retains all 16 protocol families and freezes the narrower scope and synthetic event.
- Canonical original native-hook runs: `transplant-pi-direct-original-03.json`, `transplant-pi-contract-original-02.json`, `transplant-opencode-direct-original-02.json`, `transplant-opencode-contract-original-01.json`.
- The originally specified F01 nonempty-short member was pre-recorded in `transplant-f01-short-prerun-01.json` and executed separately (Pi direct 04 / contract 03; OpenCode direct 03 / contract 02). It did **not** replace the earlier empty fixture or remove failures.
- Native donor default control: `transplant-pi-default-original-02.json`; split-turn/file/custom/pre-cancel controls: `transplant-supplement-01.json`; actual target interrupt: `transplant-native-interrupt-01.json`.
- `transplant-import-resolution-01.json` hashes the dynamically observed donor import closure. Builtins/preloaded tsx helpers and future execution paths are excluded.
- `reuse-staging-01.json` records owned v1/v2 staging and every import-placement rewrite. The original installed donor stays unchanged. `staged/v1` is placement-rewritten, **not unchanged original**; `staged/v2` additionally changes the one cap literal 2000→1024. MIT notice is retained in `staged/LICENSE`.
- Both hosts and both arms executed v1, v2 with ordinary/error/length/tool-call/prior-summary regressions, then v1 rollback. `reuse-maintenance-01.json` independently checks 2000/1024/2000 prefixes, exact truncation counts, unchanged representation, and same-process old-consumer isolation after v2 import.
- `reuse-runtime-01.json` retains warm20 + cold5 raw samples per arm. Scope is deterministic summary invocation, **not whole-host latency**. Warm medians were approximately 0.025/0.0265 ms direct/contract; cold invocation medians 1.47/1.49 ms. Cold process/import times are separate. No significance or advantage claim is supported by these tiny descriptive samples.
- `reuse-cost-01.json` separates donor, contract, adapter, conformance, shared-host and research-harness file/byte/line costs, file intervals, interventions and unknown coordinator usage.

Earlier scored defects are intentionally retained: initial Pi retention budget selected no removable history; initial target error-event shape crashed; the next Pi tool fixtures had an empty tool allowlist and serialized “tool not found.” Their corrections were shared fixture mechanics, not donor edits or favorable outcome filtering. A staging regex syntax error is also retained in `reuse-staging-error-01.json`.

## Commands

Run from the implementation worktree root. Existing dependency trees are read-only; **do not install**. `common.ts` creates owned temporary HOME/XDG directories and scrubs inherited provider/OpenCode secrets before dynamic host imports. `record()` uses exclusive writes; choose a fresh numeric suffix for a new run. Do not overwrite any existing evidence.

```sh
TSX_DISABLE_CACHE=1 node --import tsx experiments/phase2/transplant/run-hosts.ts pi direct original 05 normal long prior error length toolCall
TSX_DISABLE_CACHE=1 node --import tsx experiments/phase2/transplant/run-hosts.ts opencode contract original 03 normal long prior error length toolCall
TSX_DISABLE_CACHE=1 node --import tsx experiments/phase2/transplant/replay.ts 02
node node_modules/typescript/bin/tsc --noEmit --target es2022 --module nodenext --allowImportingTsExtensions --skipLibCheck --strict experiments/phase2/transplant/direct.ts experiments/phase2/transplant/contract.ts experiments/phase2/transplant/contract-adapter.ts experiments/phase2/transplant/contract.typecheck.ts
```

The exact historical command is also embedded in each record. `probe.ts`, `supplement.ts`, `native-interrupt.ts`, `runtime.ts` and `maintenance.ts` each write a fixed `-01` record and intentionally refuse to replace it; use an owned disposable checkout or change the output suffix **before** an additional run. `stage-update.ts` writes staged files exclusively and likewise refuses restaging over existing files. Offline `replay.ts` requires no host/model/network and rechecks raw sanitized provider/state observations, not the stored pass booleans. Capture hashes originally precede common path sanitization; replay separately hashes the exact sanitized raw objects.

No Self-Kernel dependency, `policy.review`, agent delegation, paid API, new subscription, remote host, public push, package installation, baseline edit or shared-module mutation is involved. Trusted fixture code is **not** an OS sandbox, and this compaction service does not mediate arbitrary tools/processes/network/API callers or establish C1/C3 guarantees. Coordinator model tokens/cost and active human time are unknown, not zero.

## Independent-review corrections and source snapshot

The scored source/metrics above are retained at local commit `b92793e` with digest `1e0dc76d…08b5ea`. Later harness typing/statistics corrections have separate final-source provenance; they do not rewrite old records or rerun host/model/maintenance cases. A global no-emit compile needed staged-JS declarations and literal narrowing beyond the earlier direct/contract-only compilation; it now passes.

The original warm20 statistic used the upper middle sample. Append-only `artifact-regrade-and-statistics-01.json` corrects medians to **0.0244585 ms direct / 0.0260415 ms contract**; cold invocation medians are **1.47125 / 1.487709 ms**. Raw samples are unchanged and no significance or whole-host claim is added.

Primary saved-record replay regrades its observations; supplemental/maintenance status tables include copied summaries and must not be called a full independent semantic regrade. The parent's `core-review-adjudication-01.json` also narrows separate core/comparator claims and records stronger executor/artifact/privacy controls. H1 remains PARTIAL and H2's benefit criterion remains unmet.
