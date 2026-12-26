# RouterOS 7.25.3 Single-Device Revocation & Reauthentication Evidence (2026-12-22)

> **Scope note:** This sanitized hardware record covers **one** wired 802.1X EAP-TLS endpoint behind a MikroTik RB4011 (RouterOS `7.25.3`). It provides partial hardware evidence for **A06** (revocation and reauthentication denial) and **A11** (separate IPv4 and IPv6 loss after revocation). It does **not** establish two-device isolation (**A05**, **A09**), `X25519MLKEM768` hybrid EAP-TLS (**A12**), or NAS-initiated UDP `Disconnect-Request` compatibility under a clean accounting epoch.

## Test Configuration (Sanitized)

- **Authenticator / NAS:** MikroTik RB4011, RouterOS `7.25.3`, RADIUS UDP (`auth` + `acct`, `require-message-auth=yes-for-request-resp`), `/radius/incoming accept=yes port=3799`, `dot1x` server on one access port assigned to dynamic VLAN `20`.
- **Supplicant (Device A):** Linux endpoint (`Ubuntu 24.04.3` LTS, `OpenSSL 3.0.13`), wired `wpa_supplicant` (`-D wired`), EAP-TLS (`TLS1.2 / secp384r1`), dual-stack on VLAN `20` (DHCPv4 + SLAAC IPv6).
- **Server:** Isolated `radix-server` `0.1.0-dev.1` instance (`2116d9f8b31f5ac60de93b0c6a3654c9608ac765`, `post_quantum = "preferred"`, IPv4 RADIUS transport).

## Observations

The labels beginning with `T-` are trace aliases for this run.

| Phase | Authorization / Protocol | NAS State | IPv4 Probe | IPv6 Probe |
| --- | --- | --- | --- | --- |
| Baseline admission | `accept` (`T-accept`, `TLS1.2 / secp384r1`), `Accounting-On` (`acct_status=7`, `T-on`), `Accounting-Start` (`acct_status=1`, `T-start`) | Active in `dot1x/server/active`, `vlan-id=20` | Gateway reachable (`0.343 ms` avg, `0%` loss) | Gateway reachable (`0.628 ms` avg, `0%` loss) |
| Local revocation | `revoke-device --reason retired` → `{"changed":true,"enforcement":"unknown","revoked_certificates":1}` | Session remained active until reauthentication | Not re-probed before reauth | Not re-probed before reauth |
| Operator UDP `Disconnect-Request` | `disconnect-session --transport udp` returned `{"enforcement":"unknown","event":"result","outcome":"ineligible"}` (no datagram dispatched) | Unchanged | Unknown | Unknown |
| Forced wired reauthentication | `reject_revoked` (`T-reject`), `Accounting-Stop` (`acct_status=2`, `T-stop`), retry `reject_revoked` (`T-retry`) | `dot1x/server/active` empty (`[]`) | `100%` loss (`2/2` timeout from gateway and jump host) | `100%` loss (`2/2` timeout from gateway) |

## Key Hardware Finding: RouterOS `Accounting-On` Epoch Ordering

RouterOS `7.25.3` emitted `Accounting-On` (`acct_status=7`, `T-on`) **after** the first `Access-Accept` (`T-accept`) and **before** `Accounting-Start` (`T-start`). In `crates/radix-store/src/enforcement.rs`, `recheck_revoked_session` requires strictly one matching `Accounting-Start` and zero `acct_status IN (7,8)` events with `e.id > accept_trace_id`.

Because `T-on` occurred after `T-accept`, Radix **failed closed** with `outcome: "ineligible"` and sent no UDP `Disconnect-Request`. This behavior is intentionally conservative and should remain fail-closed unless future hardware evidence justifies distinguishing a first-boot `Accounting-On` preceding `Accounting-Start` from a mid-session NAS restart.

## Remaining Gaps

- Re-test UDP `Disconnect-Request` (`ack`/`nak` wire compatibility) after RB4011 has already sent `Accounting-On` *before* a fresh `Access-Accept` + `Accounting-Start`.
- Add a second physical endpoint (Device B on VLAN `10`, OpenSSL `3.5.x` with `X25519MLKEM768`) to complete **A05**, **A06** (B stays connected), **A09**, **A11**, and **A12**.
