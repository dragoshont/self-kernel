# Pre-execution profile correction

Before any scored application run or local inference, TypeScript rejected the proposed `fixture.model`/`fixture.marker` tool kinds with TS2322. The public baseline ToolActionRequest union is `read | write | shell`; accepting other kinds using a cast would overstate the public API.

Original draft and protocol are preserved at local checkpoint `0d2acdf`. The corrected composition uses optional application-direct model requests and core-mediated actual file publication (`write` kind): marker, chat response, and coding candidate. This is a declared trust boundary, not a generic model-call enforcement claim. The wrong-principal negative applies to file effects; there is no assertion that the core mediates provider egress. No scored failure was rerolled; the independent acceptance task, model and coding vectors remain unchanged.
