# RouterOS 7.25.3 IPv6 RadSec Interoperability Findings (A08 / A12 — 2026-12-22)

> **Scope note:** This sanitized physical hardware record documents a **RadSec TLS interoperability blocker** observed between MikroTik RB4011 (`RouterOS 7.25.3`) and `radix-server` (`0.1.0-dev.1`, `2116d9f8b31f5ac60de93b0c6a3654c9608ac765`) over pure IPv6 TCP port `2083`. It does **not** weaken Radix's TLS policy.

## Test Configuration (Sanitized)

- **Server:** `radix-server` listening strictly on the server's IPv6 address at TCP port `2083` (`auth_bind = []`, `acct_bind = []`), `post_quantum = "preferred"`, pinned client certificate fingerprint, ECDSA P-256 CA/server/client certificates valid `2026-12-01` to `2027-12-31` (covering both the Linux host clock and the RB4011 clock).
- **Server SAN:** The certificate included the server's IPv6 address and its pilot DNS name. This record omits both values.
- **RB4011 `/radius`:** `service=dot1x`, `protocol=radsec`, `authentication-port=2083`, `accounting-port=2083`. The NAS used a client certificate. The source was the NAS IPv6 address and the destination was the server IPv6 address.

## Observed Wire Behavior

| Check | Result |
| --- | --- |
| `radix-server` (`rustls` + `require_ems = true`) | TCP connected over IPv6, handshake rejected repeatedly with `{"event":"radsec_closed","reason":"radsec_handshake_failed"}` (RB4011 reported `sock data error: Connection reset by peer`) |
| `OpenSSL 1.1.1` mTLS probe (no mandatory EMS) | Handshake succeeded: `TLSv1.2`, cipher `ECDHE-ECDSA-AES256-GCM-SHA384` |
| Raw `ClientHello` inspection (136 bytes) | Extensions present: `supported_groups` (`0x000a`: `x25519`, `secp256r1`, `secp384r1`, `secp521r1`), `ec_point_formats` (`0x000b`), `signature_algorithms` (`0x000d`). **`extended_master_secret` (`0x0017`, RFC 7627): `False`. `supported_versions` (`0x002b`, TLS 1.3): `False`.** No `X25519MLKEM768` group offered. |

## Conclusion & Operational Guidance

1. `radix-server` intentionally enforces `config.require_ems = true` in `crates/radix-server/src/tls.rs` (RFC 7627 Extended Master Secret on TLS 1.2). Because RouterOS `7.25.3`'s RadSec client omits both `supported_versions` (TLS 1.3) and `extended_master_secret` (RFC 7627), the handshake is correctly refused in fail-closed mode.
2. **Do not weaken `require_ems = true` globally.** Keep **A08 RadSec** and **A12 RadSec** marked **incompatible / open** on RouterOS `7.25.3`.
3. For current RouterOS `7.25.3` deployments, use the verified **IPv6-only RADIUS/UDP** transport with `require-message-auth=yes-for-request-resp` and `require_accounting_selectors = true` (see [a08-ipv6-udp-routeros-2026-12-22.md](a08-ipv6-udp-routeros-2026-12-22.md)).
