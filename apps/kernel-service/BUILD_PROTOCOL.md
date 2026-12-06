# Minimal server/client build protocol

Scope: a local Self-Kernel MCP server, typed client and native OpenCode stdio bridge; one real handshake and review-gated durable operation. New branch/worktree from the published main baseline, not the private corrective history. Preserve all prior source/evidence/main/benchmark worktrees. No push, purchases, provider/model trials, shared dependency writes or global OpenCode configuration changes.

Use the existing locked MCP server/client2.4.0 and installed OpenCode2.0.31; web documentation request was permission-denied and is not bypassed. Installed SDK types/OpenAPI/CLI help are the implementation sources. Root dependencies are read-only links in a private node_modules wrapper; @self links point only at this worktree, so builds do not change the published baseline.

## Server boundary

- Official MCP SDK over loopback HTTP, with legacy/modern compatibility; native OpenCode connects through an official stdio MCP bridge.
- Separate random local worker/admin bearer credentials in ignored private state files; never echo/store credentials in tracked config/evidence. Stdio bridge reads only the newly generated worker credential through its connection file. No provider credential extraction.
- Server-owned run IDs, fixed trusted worker principal and per-run unchanged Kernel sessions (avoid switching an active extension host between runs).
- Inline artifact bundles are strictly bounded safe relative paths; stage only beneath the service's private state. No arbitrary source-directory, shell or publish-to-user-file API.
- Same reference review-policy module; only externally signed ES256 approvals from a configured public pin satisfy review. No worker/self-approval minting tool.
- Commit requires exact current snapshot digest/attempt and delegates the durable transition/consumption to Kernel.advance. Effect is that owned SQLite state transition, not external arbitrary exactly-once publishing or native OpenCode session advancement.
- Admin-only reviewer revocation is durably sticky at service level and propagated/rechecked for current runs. Restart/re-provisioning the same public pin must not revive old authority. Worker token cannot call admin routes.

## Acceptance before completion

Actual HTTP and stdio handshakes, negotiated MCP version and nonce/server/profile agreement; actual installed OpenCode MCP connected/tool discovery. Positive prepare→signed approval→commit observed independently in SQLite with consumed approval; duplicate commit adds no transition. Negative wrong protocol/profile/token/signer/run/digest/attempt/evidence, missing reviewer, stale edit, revoked/re-paired authority, expiry and cancelled run add no protected transition. Clean server restart preserves replay/revocation (not a general process-crash guarantee). Body/path/Origin/Host/size controls and sensitive oracle counterparts. No inference merely to prove the seam.

Keep review keys/caller privileges explicit: trusted local native code/admin bootstrap; not OS confinement, hostile-same-user protection, generic provider-egress mediation, full harness-loop replacement or production security. Final independent adversarial review must check assignment coverage and claim accuracy, not just narrowed prose. Sanitize paths—including percent-encoding—and credentials before any committed evidence. Failures stay versioned and are not rerun for favorable model outcomes.
