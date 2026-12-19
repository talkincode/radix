# Run Radix on loopback

[简体中文](zh-CN/getting-started.md) · [Overview](../README.md)

Use an isolated Linux lab with Git, rustup, a C toolchain for bundled SQLite and the OpenSSL CLI. Run the examples from the repository root. The first build downloads dependencies.

This exercise tests RADIUS/UDP. The OpenSSL command generates a lab secret. M0 cannot negotiate [hybrid TLS](post-quantum.md).

## Check the build

```sh
cargo run --locked --bin radix-server -- --version
cargo run --locked --bin radix-server -- --self-check
```

The first command prints the binary and core versions. Look for `offline self-check passed` from the second command. It uses synthetic inputs and opens no listeners.

## Start the server

Use a fresh checkout with no existing `radix.toml` or `radix.db`. The [sample](../radix.example.toml) needs IPv4 and IPv6 loopback and free UDP ports 1812 and 1813. For a single address family see [listener configuration](deployment.md#listeners).

```sh
umask 077
cp -n radix.example.toml radix.toml
export RADIX_LAB_SECRET="$(openssl rand -hex 32)"
cargo run --locked --bin radix-server -- --config ./radix.toml
```

Look for a JSON `ready` event on stderr listing both sets of listeners. The database appears beside the configuration file. Press Ctrl+C and check for `stopped` before running the next step.

## Verify a real exchange

Install Python 3 and the FreeRADIUS client tools (`freeradius-utils` on Ubuntu). Run with both loopback families enabled and both ports free.

```sh
cargo build --locked --bin radix-server
python3 tests/m0.py target/debug/radix-server --radclient
```

The test starts its own processes with temporary credentials and a separate database. Expect `Access-Reject` and `Accounting-Response` for each family, then `M0 process checks passed` for each of the three listener configurations. A signed rejection is the expected M0 result.

See [deployment and recovery](deployment.md) for startup errors and [M0 verification](m0.md) for test coverage.
