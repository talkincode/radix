# RouterOS 7.25.3 IPv6-Only RADIUS UDP Transport Evidence (A08 / A11 / A12 — 2026-12-22)

> **Scope note:** This sanitized physical hardware record covers **IPv6-only RADIUS/UDP transport** (zero IPv4 listeners or fallback) between a MikroTik RB4011 (`RouterOS 7.25.3`) and an isolated `radix-server` (`0.1.0-dev.1`, `2116d9f8b31f5ac60de93b0c6a3654c9608ac765`) for wired 802.1X EAP-TLS, accounting, and full-selector `Disconnect-ACK`. It provides partial hardware evidence for **A08** (NAS RADIUS/UDP transport only). IPv6-only **RadSec**, DNS, HTTPS enrollment, and management remain separate checks.

## Test Configuration (Sanitized)

- **NAS transport:** Dedicated ULA `/64` link between the RB4011 and the Linux host (`0.409 ms` avg, `0%` loss).
- **Radix bindings:** The server listened on its IPv6 address for authentication and accounting, registered only the NAS IPv6 address and targeted UDP port `3799` on that address for Disconnect with `require_accounting_selectors = true` (**IPv6-only, no IPv4 fallback**).
- **RB4011 `/radius`:** `service=dot1x`, `protocol=udp`, `require-message-auth=yes-for-request-resp`. The NAS used its own IPv6 address as the source and the server's IPv6 address as the destination.
- **Device A (VLAN `10`):** Debian `13`, `OpenSSL 3.5.10`, wired `wpa_supplicant` with `phase1="tls_disable_tlsv1_3=0"`.
- **Device B (VLAN `20`):** Ubuntu `24.04.3` LTS, `OpenSSL 3.0.13`, wired `wpa_supplicant`, dual-stack survivor.

## Verified Results

The labels beginning with `T-` are trace aliases for this run.

| Phase | Observed Result |
| --- | --- |
| IPv6-only EAP-TLS authentication (`A08` + `A12`) | `auth_traces` `T-stop` (`Accounting-Stop`, `family=6`), `T-challenge-1` to `T-challenge-6` (`challenge`, `family=6`), `T-accept` (`accept`, **`family=6`**, **`TLS1.3`**, **`X25519MLKEM768`**, `mode='preferred'`), `T-start` (`Accounting-Start`, **`family=6`**) |
| Dynamic VLAN assignment (`A05`) | Device A placed in `vlan-id=10` on `dot1x/server/active`; Device B unaffected in `vlan-id=20` |
| IPv6-only full-selector `Disconnect-ACK` (`A08` + `A06`) | Revoked only Device A (`reason=retired`), dispatched signed IPv6/UDP `Disconnect-Request` (Device A's port index and interface name, hyphenated uppercase `calling_station_id` and anonymous outer identity), received verified signed **`Disconnect-ACK`** (`outcome: "ack"`) |
| Immediate removal & dual-stack loss (`A11`) | RB4011 immediately dropped Device A from `dot1x/server/active` (keeping only Device B); subsequent retries hit `reject_revoked` (`T-reject`, **`family=6`**). Gateway probes to Device A: IPv4 **`100%` loss** (`2/2` timeout), IPv6 **`100%` loss** (`2/2` timeout). Device B remained online on IPv4 (`0.344 ms`) and IPv6 (`0.703 ms`) |

## Remaining Gaps

- IPv6-only **RadSec** transport on RouterOS `7.25.3` (TCP TLS 1.3 mutual auth and reverse Disconnect) remains open.
- Physical **A10** (temporary IPv6 address rotation under one active grant while verifying unchanged `Class` on `Interim-Update`/`Stop`) remains open.
