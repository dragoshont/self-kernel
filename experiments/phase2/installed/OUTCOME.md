# Installed target boundary outcome

Status: BLOCKED after the two attempts permitted in `PROTOCOL.md`; both records remain retained.

- Attempt 01 submitted one scripted provider request, then the recorder failed by JSON-parsing an empty success response. No installed compaction or donor invocation was claimed.
- Attempt 02 accepted empty success responses, used the known JS package layout, observed the plugin active, and completed two native scripted-provider turns. Its manual `session.compact` API invocation returned HTTP400. There was no compaction-hook receipt and no committed donor summary proved by this attempt.
- The pinned SDK types describe only a session ID and optional fields for compaction. The error body was not retained, so this record does not establish a missing hook, incompatible component semantics, or a specific server validation diagnosis. An empty-body/CLI request-shape issue remains a possible recorder explanation.
- The one corrected attempt limit was honored; no third attempt was made merely to obtain a pass. The independent SDK exploration already establishes a narrower native SDK result, not installed-CLI parity.
- Both isolated host processes stopped and their experiment-owned HOME/XDG directories were removed. Fixture providers used only loopback and scripted outputs; no actual inference or operator provider credential was used.

Source of attempts 01 and 02 is exactly reconstructible with `retained-source.ts`, with SHA-256 assertions. A later source-only privacy-scanner change constructs the public fixture commit email from parts rather than containing an email-shaped literal. No third experiment was run; the latest runner is not claimed to be the original recording source.
