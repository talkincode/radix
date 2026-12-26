# Contributing to Radix

Start with the [roadmap](docs/roadmap.md), [architecture](docs/architecture.md) and [development rules](AGENTS.md). The default configuration is a rejection-only lab. Use the [M1 fixtures](docs/m1.md) for certificate authentication. Use [private reporting](SECURITY.md) for security concerns.

## Propose a change

Describe the observed behavior, expected result and smallest reproducible example in English. Include the commit, platform, relevant address families and sanitized test results. Use synthetic fixtures and keep private code, customer information, real credentials and raw captures out of the repository.

Keep the change focused. Explain compatibility and migration effects, especially for public interfaces. Document technical decisions in English. Update the Chinese overview and practical guides when their instructions change.

## Local publication checks

Install Python 3 and the Gitleaks CLI (tested with 8.30.1, `brew install gitleaks` on macOS). From the repository root, activate the local hooks once per clone. If other hooks are active, preserve them and integrate the checks before contributing.

```sh
python3 scripts/check_public.py install
git config --get core.hooksPath
git diff --cached --stat
git diff --cached
python3 scripts/check_public.py staged
```

Expect `.githooks` and a successful check before committing. Follow the [mandatory manual review](AGENTS.md#mandatory-pre-commit-sanitization). Local Git configuration stays in this clone. Editors and Git clients must run the hooks with Python and Gitleaks on their PATH.

- `staged` checks the entire index, including forced additions and partially staged files. The commit and patch hooks also check messages. The push hook checks outgoing commits and annotated tag messages, including intermediate revisions. Fetch the full remote history first.
- `python3 scripts/check_public.py tracked` checks the current HEAD tree. `python3 scripts/check_public.py history` inspects all locally reachable commit trees, commit messages and annotated tags, including deleted file versions. Historical findings remain visible after a cleanup commit. Neither command reads untracked lab files. Review Git identity metadata and publication text separately.
- The scanner processes UTF-8 text and paths locally. It reports rule names and locations without matched text. Keep reports private. Only reviewed binary assets with an exact path and SHA-256 in `scripts/public_assets.sha256` are accepted. Inspect the asset and metadata before updating that list. Check contextual identifiers and diagrams manually.
- Fix findings and retry. Use `python3 tests/public_sanitization.py -v` to exercise the hooks in disposable repositories.

## Verify the change

Use the [pinned toolchain](rust-toolchain.toml). From the workspace root run the checks relevant to your change.

```sh
cargo fmt --all --check
cargo clippy --workspace --locked --all-targets -- -D warnings
cargo test --workspace --locked
python3 crates/radix-store/tests/schema.py -v
cargo run --locked --bin radix-server -- --self-check
```

For network changes run the [M0 checks](docs/m0.md#reproduce-the-checks), [M1 interoperability tests](docs/m1.md#reproduce-the-checks), [M2 network tests](docs/m2.md#reproduce-the-checks), [M3 revocation tests](docs/m3.md#evidence-and-gaps) and [HTTPS enrollment tests](docs/enrollment.md#evidence-and-gaps). Report what ran, which stacks were exercised and any missing hardware evidence. Describe how failures recover.

Every new top-level capability needs an end-to-end test and an [acceptance matrix](docs/roadmap.md#acceptance-matrix) entry in the same change. Cover high-risk failures, allowed and denied roles, and recovery for writes. Keep protocol results separate from observed network access.
