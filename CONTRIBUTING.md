# Contributing to Radix

Start with the [roadmap](docs/roadmap.md), [architecture](docs/architecture.md) and [development rules](AGENTS.md). The default configuration is a rejection-only lab. Use the [M1 fixtures](docs/m1.md) for certificate authentication. Use [private reporting](SECURITY.md) for security concerns.

## Propose a change

Describe the observed behavior, expected result and smallest reproducible example in English. Include the commit, platform, relevant address families and sanitized test results. Use synthetic fixtures and keep private code, customer information, real credentials and raw captures out of the repository.

Keep the change focused. Explain compatibility and migration effects, especially for public interfaces. Document technical decisions in English. Update the Chinese overview and practical guides when their instructions change.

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
