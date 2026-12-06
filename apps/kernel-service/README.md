# Local Self-Kernel server + OpenCode client

A small authenticated MCP service built around the existing Self-Kernel review barrier. OpenCode connects through its native local-MCP mechanism using the stdio bridge. The bridge validates the HTTP MCP and service handshake before it exposes any tools.

**Effect boundary:** an approved immutable snapshot/attempt may advance durable kernel state. This does not gate every OpenCode tool, change native session progression, publish arbitrary files, mediate model egress, or provide OS confinement. It is a local development implementation, not an internet-facing production service.

## Start

From the server worktree:

```sh
npm --prefix apps/kernel-service run build
node apps/kernel-service/dist/reviewer-cli.js init --out .self-kernel-reviewer
node apps/kernel-service/dist/main.js --state-dir .self-kernel-server --reviewer-pin .self-kernel-reviewer/public-pin.json --port 3900
```

Keep the server running. The reviewer initializer refuses an existing output directory. On later launches reuse the existing public pin and state; do not regenerate/replace keys silently. Use `--port 0` to select a free loopback port. The server writes its actual endpoint/server identity to private `.self-kernel-server/connection.json`. Worker/admin credentials are separate private files and are never printed. The private reviewer key is **not** passed to the server.

In another terminal:

```sh
node apps/kernel-service/dist/client-cli.js --connection .self-kernel-server/connection.json
node apps/kernel-service/dist/configure-opencode.js --connection .self-kernel-server/connection.json
```

The first command verifies MCP initialization, supported service profiles, nonce echo, the expected local server identity and the advertised tool set. The second uses the installed `opencode mcp add` command to add a **project-only** stdio client, then initializes and verifies that exact OpenCode Location through its native API. It does not alter global settings or embed credentials in the config. Open this worktree as your OpenCode Location; project configuration reloads live. An existing `self-kernel` entry is not silently replaced. An unqualified MCP listing in the installed CLI can address a different Location; it is not proof that this project lacks configuration.

For a fresh checkout install the pinned root and app lockfiles in private dependency trees, then build. This build session consumes existing dependencies read-only through a private wrapper; never run an install into a shared/symlinked dependency tree. MCP client/server versions are pinned at2.4.0; the installed OpenCode target is2.0.31. Available installed types/CLI/OpenAPI were used because web documentation access was denied; no denial was bypassed.

## Tools in OpenCode

| Tool | Purpose |
|---|---|
| `self_kernel_handshake` | Verify service protocol `self.kernel.service/1`, nonce and required C1/C2 profiles |
| `self_kernel_start_run` | Generate a server-owned run with a fixed trusted worker principal |
| `self_kernel_prepare` | Freeze a bounded inline file bundle; create a review task |
| `self_kernel_submit_review` | Submit an externally signed ES256 review; cannot mint a reviewer key |
| `self_kernel_commit` | Advance only the exact current reviewed snapshot/attempt |
| `self_kernel_cancel` | Cancel before any future protected transition |
| `self_kernel_status` | Read run/milestone/task/approval state |

OpenCode may prefix these names with the configured server namespace. A prepare response supplies `runId`, `snapshotDigest`, `attempt`, `state` and the actual pending `task`. Keep those binding values. Missing reviewer, wrong/tampered signer, stale edit, wrong binding, expired/revoked approval and cancelled run must not produce a new protected transition. Exact duplicate commits are idempotent; they do not add another transition or consume another approval.

Inline bundles allow at most64 safe relative-path files and128KiB of UTF-8 content. The HTTP body bound is512KiB; the persistent registry allows64 runs, the kernel cache16 resident runs, and each run100 prepare attempts. These are bounded development quotas, not a run-history deletion/retention API. Arbitrary source-directory/shell/file-read APIs are not exposed. Each run has a separate unchanged Kernel instance, avoiding the reference host's active-run-switch restriction. Only literal IPv4 loopback HTTP is supported; the client refuses IPv6/DNS/remote/redirect credential egress.

## Explicit operator review

Review the **frozen** snapshot and real evidence before signing. Save the actual task as `task.json`. Supply explicit evidence rather than inventing a test result:

```json
[
  { "label": "snapshot-digest", "digest": "<exact task snapshot SHA256>" },
  { "label": "test-trace", "digest": "<SHA256 of the reviewer-inspected test evidence>" }
]
```

```sh
node apps/kernel-service/dist/reviewer-cli.js sign --key .self-kernel-reviewer/private-key.pem --pin .self-kernel-reviewer/public-pin.json --task task.json --verdict approve --evidence evidence.json --out review.json
```

The output path must be new. An approval must have exactly the task's required evidence labels, one each, with nonzero SHA256 references; no unsolicited evidence is accepted. Submit the resulting signed object through `self_kernel_submit_review`, then commit with the matching digest/attempt. The server verifies the signed binding but **does not execute tests or establish that the external `test-trace` digest is truthful**. Signing is an explicit operator decision, not automated quality validation. For stronger threats keep reviewer authority in a separate OS/account/hardware/service boundary; ordinary native code under the same OS user is trusted here.

Admin revocation is separate from the worker MCP surface:

```sh
node apps/kernel-service/dist/admin-cli.js --connection .self-kernel-server/connection.json --reviewer reviewer
```

It validates the private connection file/schema before reading the separate private admin credential and calling the local `/admin/revoke` route. Worker credentials cannot call this route. Revocation is sticky across clean server restart **within this state root**; supplying the same public pin must not revive old authority. There is no revocation export/bootstrap guarantee for a newly created root. Reviewer SPIFFE pins must be canonical, without a port. General key rotation/remote OAuth/TLS/multi-tenant deployment and arbitrary external exactly-once effects are outside this first version.

## Test and stop

```sh
npm --prefix apps/kernel-service test
```

Tests use disposable owned local state and synthetic evidence, not provider/model dispatch. Wire tests check actual MCP over HTTP and stdio; independent SQLite reads—not emitted events—count protected transitions/consumption. The installed OpenCode connection and live handshake receipt are documented separately in the server handover once verified.

Stop a foreground server with Ctrl-C. Clean shutdown closes transports/core sessions and its owned lock while retaining durable state/credentials. SIGKILL/crash may leave a stale lock; automatic stale-lock takeover is deliberately unsupported. Verify the former process is gone before any manual recovery; do not delete private state/locks while another instance is active. Ignore/private state and generated project configuration must not be committed or shared. See [the review register](REVIEW.md) and [local handover](HANDOVER.md) for the verified scope. No public push or global configuration change is performed by this build.
