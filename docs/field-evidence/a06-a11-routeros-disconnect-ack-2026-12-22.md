# RouterOS 7.25.3 Full-Selector UDP Disconnect-ACK Evidence (2026-12-22)

> **Scope note:** This sanitized physical hardware record compares minimal-selector vs full-selector UDP `Disconnect-Request` behavior against MikroTik RB4011 (RouterOS `7.25.3`) `dot1x` on a clean accounting epoch (`Access-Accept` followed directly by `Accounting-Start`, with no intervening `Accounting-On`).

## Key Finding

On MikroTik RouterOS `7.25.3` `dot1x`, **full accounting selectors are required** for `Disconnect-ACK` and immediate port teardown:

| Request Mode | Attributes Included | RB4011 Wire Reply | Immediate NAS Removal | Reauthentication | IPv4 / IPv6 After Dispatch |
| --- | --- | --- | --- | --- | --- |
| Minimal (`require_accounting_selectors = false`) | `NAS-Identifier`, `Acct-Session-Id`, `Proxy-State`, `Message-Authenticator` | Signed **`Disconnect-NAK`** (`outcome: "nak"`) | No (port stayed active until manual reauth) | N/A | N/A |
| Full (`require_accounting_selectors = true`) | Minimal + `NAS-Port` (integer port index), `NAS-Port-Id` (interface name), `Calling-Station-Id` (hyphenated uppercase, synthetic example `"02-00-00-00-00-01"`), `User-Name` (outer identity) | Signed **`Disconnect-ACK`** (`outcome: "ack"`) | **Yes** (`dot1x/server/active` became `[]` immediately with no client-side restart) | Rejected (`reject_revoked`) | **Both IPv4 (`100%` loss, `2/2` timeout) and IPv6 (`100%` loss, `2/2` timeout) blocked** |

## Operational Guidance for RouterOS 7.x

When configuring `[udp_disconnect]` against RouterOS `7.25.3` `dot1x`:
1. Set `require_accounting_selectors = true`.
2. Supply `nas_port` as the integer port index, `port` as the exact interface name, `calling_station_id` in uppercase with hyphens (synthetic example `"02-00-00-00-00-01"`), and `user_name` as the anonymous outer identity.
3. Keep `/radius/incoming accept=yes port=3799` restricted to the Radix server endpoint.
4. Always record protocol acknowledgment (`ack`/`nak`), NAS session removal (`dot1x/server/active`), and independent IPv4/IPv6 endpoint probes separately — Radix leaves local `enforcement` as `"unknown"` after `Disconnect-ACK` until independent observations are recorded.
