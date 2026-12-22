# RouterOS 7.25.3 IPv6 Temporary Address Rotation Evidence (A10 — 2026-12-22)

> **Scope note:** This sanitized physical hardware record covers **temporary IPv6 address addition, use, deprecation, and removal** on an active wired 802.1X EAP-TLS endpoint (Device B, VLAN `20`) behind a MikroTik RB4011 (`RouterOS 7.25.3`) using pure IPv6 RADIUS/UDP transport. It verifies **A10** session continuity and cross-VLAN isolation across client address rotation. Note that `Interim-Update` was not configured on the test port (`interim-update=0s`), so unchanged `Class` on `Interim-Update`/`Stop` remains covered by synthetic tests.

## Verified Results

| Phase | Observed Result |
| --- | --- |
| Baseline | Device B active in `dot1x/server/active` (`vlan-id=20`, session alias `S-B`), dual-stack on VLAN `20` (IPv4 + SLAAC stable + privacy temporary IPv6). Device A active in `vlan-id=10` (session alias `S-A`). |
| Add fresh temporary IPv6 address | Added a new `/64` temporary address inside VLAN `20`'s prefix and waited for DAD. Probe to VLAN `20` gateway succeeded (`0.759 ms` avg, `0%` loss). Probe to Device A's VLAN `10` host IPv6 address returned **`100%` packet loss** (`2/2` timeout). Note: RB4011's own VLAN `10` gateway address responded on `input` because only `forward` drop rules were installed for cross-VLAN isolation. |
| Deprecate & remove temporary address | Set `preferred_lft 0 valid_lft 60`, then deleted the temporary address. |
| Continuity check | Original IPv6 address (`0.410 ms` avg, `0%` loss) and IPv4 address (`0.347 ms` avg, `0%` loss) remained reachable. RB4011 `dot1x/server/active` kept the **identical `session-id` (`S-B`)** with zero reauthentication or port churn. |

## Operational Note

For production RouterOS deployments enforcing strict VLAN separation, add `input` firewall rules in addition to `forward` rules if endpoints in one VLAN must not reach the router's management or gateway IP on another VLAN.
