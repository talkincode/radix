# Radix development guidelines

Read the [roadmap](docs/roadmap.md) first. Keep the public workspace independently buildable. Commit only public code, examples and synthetic fixtures. Exclude customer data, credentials, private implementations and internal links.

The core defines the public API. Document compatibility changes so downstream users can verify them privately. Keep the Rust toolchain and release tags in sync across editions. Public CI must never fetch private repositories.

Do not depend on GitHub Actions workflows for development, verification, synchronization, or release readiness. Run builds, test suites, container builds, and acceptance checks locally (using local Linux containers or toolchains when host OS differences apply), and treat GitHub Actions as optional mirror CI rather than a merge or verification blocker.

## Mandatory pre-commit sanitization

This repository is public. Install the [local publication checks](CONTRIBUTING.md#local-publication-checks) in every clone before committing. Run `python3 scripts/check_public.py install` at the repository root and verify `git config --get core.hooksPath` returns `.githooks`. Keep the hooks active for commits, merges, patch application and pushes. Never bypass a check or depend on remote scanning.

1. Before each commit, inspect `git status --short`, `git diff --cached --stat` and `git diff --cached` locally, including names, new files, deletions and generated content. Check the author and committer identities, commit message, branch and tag names. Apply the same review to PRs, issues, release notes and attachments before publishing.
2. Remove passwords, RADIUS shared secrets, tokens, keys, certificates, authorization headers, cookies, enrollment links, database files, configuration exports, captures and raw logs. Keep customer data, private implementation details, internal links, SSH aliases, personal paths and real contact information out of public material. Review screenshots and metadata privately.
3. Replace real IP and MAC addresses, hostnames, serials, identities, port names, session and trace identifiers and site topology with documented examples or run-scoped aliases. Use documentation prefixes and reserved example domains. Keep mappings private. Preserve observed outcomes and gaps under the [hardware evidence rules](docs/a08-evidence-template.md).
4. Run `python3 scripts/check_public.py staged` on the final index. The hooks repeat the check, inspect the message and check outgoing revisions. Stop on a finding, missing dependency or scan error. Sanitize, stage again and repeat the review. Constrain any reviewed fixture exception to its specific purpose and test it. Never suppress a complete directory or print matched content.
5. For material already published, follow [private reporting](SECURITY.md#report-privately). Arrange revocation or rotation of exposed credentials. A later deletion leaves prior versions accessible. Obtain explicit authorization before rewriting shared history.

## Language

English is authoritative for specifications, architecture, roadmaps, acceptance evidence and developer guidance. Write code comments, API documentation, CLI output, logs, error messages, commits, issues and pull requests in English. Default future management interfaces to English and keep display strings localizable.

Maintain `README.zh-CN.md` and the onboarding and deployment guides in `docs/zh-CN/` alongside their English versions. Update both languages when instructions or limitations change. Keep commands, identifiers and expected output identical. Maintain technical specifications in English only.

## Branch lifecycle

- Keep `main` as the only long-lived branch. Start topic branches from the latest `origin/main` and keep each change small enough to review and merge independently.
- Check for overlapping work before editing shared code. Sync with `origin/main` when resuming a branch and before merging. Resolve conflicts early and rerun the affected checks after resolving them.
- Merge into `main` promptly once the change is ready and local verification passes (do not wait for or depend on GitHub Actions workflows). Record the blocker for any branch that must stay open and revisit it when the blocker clears.
- Verify the change is present on `origin/main`, then delete the merged branch locally and remotely. Check linked worktrees before removing them and preserve any uncommitted work. After cleanup, verify that only `main` and branches for active work remain.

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
