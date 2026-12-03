# Experimental harness typecheck correction

Global Phase 2 no-emit compilation found two staged-JS imports without declarations and a widened literal in a supplemental scripted AssistantMessage. The narrower direct/contract compilation reported by the transplant author had passed; it was not a claim that the entire research harness compiled.

The recorded transplant source/metrics remain exactly available at local commit `b92793e`. After scored collection, add type-only declarations for staged donor modules and narrow the supplemental message's role/stopReason literals with `as const`. The emitted JavaScript behavior and donor JS bytes are unchanged. No scored host/model/maintenance fixture is rerun; historical record hashes are not edited. Derived offline analyses use the retained raw observations, and final source manifest names the newer harness snapshot separately.

Whitespace in placement-staged upstream compaction JS is intentionally preserved to avoid unrelated source edits; Git's whitespace checker may report those inherited lines. It is not silently formatted to change the source identity.
