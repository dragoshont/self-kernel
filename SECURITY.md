# Security policy

This is an experimental reference prototype, not a production-qualified kernel or a security-audited sandbox.

## What is safe to discuss publicly

Use GitHub issues for ordinary defects, conformance gaps, documentation errors and reproducible protocol or state-machine failures. Include:

- commit or tag;
- OS, architecture and Node version;
- exact command;
- sanitized output;
- whether the experiment used a container, loopback, physical LAN or another transport.

Remove private keys, tokens, hostnames, LAN addresses, personal SSH destinations and peer certificate paths before posting. Certificate fingerprints and content digests are normally safe to publish, but remove them if they identify infrastructure you do not control.

## Vulnerability reports

Do not open a public issue for a vulnerability that can compromise an honest host, bypass the gate, forge review authority, traverse artifacts, or cause unbounded resource use in the reference transport.

Report it privately through the repository's security-advisory channel. Expect the following response targets:

- acknowledgment within 7 days;
- triage assessment within 14 days;
- patch, mitigation or a clear disclosure plan once a reproduction is confirmed.

The prototype has not received an independent security audit. Native modules and same-user subprocesses are in scope for host-compromise concerns; lack of sandboxing is documented behavior, not a separate vulnerability.
