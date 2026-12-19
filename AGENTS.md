# Radix development guidelines

Read the [roadmap](docs/roadmap.md) first. Keep the public workspace independently buildable. Commit only public code, examples and synthetic fixtures. Exclude customer data, credentials, private implementations and internal links.

The core defines the public API. Document compatibility changes so downstream users can verify them privately. Keep the Rust toolchain and release tags in sync across editions. Public CI must never fetch private repositories.

## Language

English is authoritative for specifications, architecture, roadmaps, acceptance evidence and developer guidance. Write code comments, API documentation, CLI output, logs, error messages, commits, issues and pull requests in English. Default future management interfaces to English and keep display strings localizable.

Maintain `README.zh-CN.md` and the onboarding and deployment guides in `docs/zh-CN/` alongside their English versions. Update both languages when instructions or limitations change. Keep commands, identifiers and expected output identical. Maintain technical specifications in English only.

## Network requirements

- Apply the [address family requirements](docs/ipv6.md) to every network feature. Support IPv4-only, IPv6-only and dual-stack environments independently of commercial extensions or IPv4 fallback.
- Use typed endpoints, addresses and prefixes. Allow multiple endpoints per NAS and zero or more addresses per session. Never use a single IP to identify a device, merge sessions or select a disconnect target.
- Update A08–A11 evidence where affected. Test NAS transport separately from endpoint traffic. Record authorization decisions, protocol acknowledgments and observed connectivity separately. Admission requires hardware evidence. Mark dual-stack isolation or revocation as unknown if evidence for either family is missing.

## Acceptance requirements

Follow the [acceptance matrix](docs/roadmap.md#acceptance-matrix). All five requirements are mandatory.

1. Cover every top-level capability with at least one successful end-to-end test.
2. Exercise at least one failure path for each high-risk capability.
3. Test at least two roles for permission checks, such as authorized and unauthorized callers.
4. Verify recovery or rollback after a failure for every state-changing operation.
5. Add the corresponding end-to-end test and matrix entry in the same change as each new top-level capability.

A new capability without both the test and the matrix update is incomplete. Cite reproducible test paths, cases or sanitized hardware records. Leave unexecuted checks marked as gaps.

Prefer end-to-end and integration tests. Reserve unit tests for dense pure logic, security or data integrity decisions, regression cases and boundary combinations. There is no coverage quota.
