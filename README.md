# Radix

[简体中文](README.zh-CN.md) · [Getting started](docs/getting-started.md) · [Roadmap](docs/roadmap.md)

**Self-hosted network access control, built in Rust.** Radix aims to let network administrators enroll a device, grant it access to a VLAN through 802.1X, and revoke that access without interrupting other devices. The first hardware target is a wired MikroTik RouterOS v7 network.

> **Isolated labs only.** The default configuration rejects authentication. With explicit EAP-TLS configuration and a registered test certificate, Radix can issue an `Access-Accept`. Linux supplicant and hardware validation are pending. Keep production ports on your existing service.

## What you can try today

- Run one RADIUS/UDP server on IPv4, IPv6 or both. Register multiple source addresses for one network access server (NAS).
- Verify packet integrity, replay a cached response on retransmission and inspect redacted decisions in SQLite.
- [Test certificate authentication](docs/getting-started.md#test-eap-tls) with TLS 1.2, TLS 1.3 and optional hybrid key exchange. Compare two clients sharing an anonymous outer identity.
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
| Check EAP-TLS behavior and limits | [M1 verification](docs/m1.md) · [Post-quantum migration](docs/post-quantum.md) |
| Plan a hardware trial | [RouterOS pilot](docs/routeros.md) · [Acceptance criteria](docs/roadmap.md#acceptance-scenarios) |
| Contribute or report a concern | [Contributing](CONTRIBUTING.md) · [Security](SECURITY.md) |

English is the authoritative documentation language. The [Chinese guides](README.zh-CN.md) cover setup and deployment.

## Protocols and RouterOS manuals

These references cover M0 and planned features. Check the [acceptance matrix](docs/roadmap.md#acceptance-matrix) for implementation and hardware test results.

| Topic | Official references |
| --- | --- |
| RADIUS | [Authentication (RFC 2865)](https://www.rfc-editor.org/info/rfc2865/) · [Accounting (RFC 2866)](https://www.rfc-editor.org/info/rfc2866/) · [Disconnect and CoA (RFC 5176)](https://www.rfc-editor.org/info/rfc5176/) |
| 802.1X | [EAP over RADIUS (RFC 3579)](https://www.rfc-editor.org/info/rfc3579/) · [VLAN assignment (RFC 3580)](https://www.rfc-editor.org/info/rfc3580/) · [EAP-TLS 1.3 (RFC 9190)](https://www.rfc-editor.org/info/rfc9190/) |
| IPv6 | [RADIUS and IPv6 (RFC 3162)](https://www.rfc-editor.org/info/rfc3162/) · [IPv6 access attributes (RFC 6911)](https://www.rfc-editor.org/info/rfc6911/) |
| TLS | [RadSec (RFC 6614)](https://www.rfc-editor.org/info/rfc6614/) · [Hybrid key exchange (RFC 10024)](https://www.rfc-editor.org/info/rfc10024/) |
| MikroTik RouterOS | [RADIUS and RadSec](https://manual.mikrotik.com/docs/authentication-authorization-accounting/radius/) · [Wired 802.1X](https://manual.mikrotik.com/docs/cli-reference/interface/dot1x/server/) · [WiFi security](https://manual.mikrotik.com/docs/cli-reference/interface/wifi/security/) |

## License

Choose either [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE).
