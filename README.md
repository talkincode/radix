# Radix

[简体中文](README.zh-CN.md) · [Getting started](docs/getting-started.md) · [Roadmap](docs/roadmap.md)

**Self-hosted network access control, built in Rust.** Radix aims to let network administrators enroll a device, grant it access to a VLAN through 802.1X, and revoke that access without interrupting other devices. The first hardware target is a wired MikroTik RouterOS v7 network.

> **M0 is a lab prototype.** Every supported, verified Access-Request receives a signed `Access-Reject`. EAP-TLS, certificate issuance and live admission are still planned. Keep production access ports on your existing service.

## What you can try today

- Run one RADIUS/UDP server on IPv4, IPv6 or both. Register multiple source addresses for one network access server (NAS).
- Verify packet integrity, replay a cached response on retransmission and inspect redacted decisions in SQLite.
- Receive an `Accounting-Response` after the server commits an observation. No live session is created.

## Try it locally

With Git and rustup installed, run these commands from a shell with a Rust build environment. The repository pins the [toolchain](rust-toolchain.toml).

```sh
git clone https://github.com/talkincode/radix.git
cd radix
cargo run --locked --bin radix-server -- --self-check
```

The self-check runs offline after the build. To start a loopback server or test with FreeRADIUS, follow the [quickstart](docs/getting-started.md).

## Documentation

| If you want to… | Start here |
| --- | --- |
| Configure listeners, register a NAS or upgrade SQLite | [Lab deployment](docs/deployment.md) |
| Understand packet handling and reproduce the tests | [M0 behavior and verification](docs/m0.md) |
| Review trust boundaries and identity | [Architecture](docs/architecture.md) · [IPv6 and dual stack](docs/ipv6.md) |
| Review planned hybrid TLS and issuer rotation | [Post-quantum migration](docs/post-quantum.md) · No TLS support in M0 |
| Plan a hardware trial | [RouterOS pilot](docs/routeros.md) · [Acceptance criteria](docs/roadmap.md#acceptance-scenarios) |
| Contribute or report a concern | [Contributing](CONTRIBUTING.md) · [Security](SECURITY.md) |

English is the authoritative documentation language. The [Chinese guides](README.zh-CN.md) cover setup and deployment.

## License

Choose either [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE).
