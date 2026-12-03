# Installed OpenCode compaction-boundary probe v1

Frozen before invocation. This is a new bounded target-boundary experiment, not a repeat of B6/A3 or a complete compaction-parity matrix.

Use the unmodified installed OpenCode CLI 2.0.31 with an unauthenticated, fresh HOME/XDG tree. Install one locally generated plugin through a supported local git package. The plugin's `session.compaction` hook invokes Pi 1.7.0 `generateSummaryWithUsage` from the byte-identical installed donor module with a scripted stream provider. A loopback-only fake OpenAI-compatible provider supplies normal host replies. No real model, Copilot credential, external HTTP endpoint, or user workspace is involved.

Fixture: an old marked user exchange long enough to cross the host's default retention boundary, followed by a recent marked exchange; request manual native compaction, then one subsequent native prompt. Required observations: exactly one matching plugin hook receipt; at least one donor summary stream request that includes the old marker; a committed native compaction entry containing the donor summary; subsequent real host provider request containing that summary. Inspect plugin inventory, API version, source hashes and provider request observations. Failure/no hook/no committed summary is not a pass. Limit one initial setup plus one corrected attempt only for a substantiated infrastructure/recorder defect, retaining originals.

The host still owns its cut point, session state and workflow. This probes unchanged foreign summary-generation reuse through a real installed compaction operation; it does not establish full Pi session-tree/planner parity, native loop replacement, semantic summary quality, or hostile-code confinement.
