# Feature Checklist

Summary of capabilities shipped in `v0.1.0` across `radix` (Public Core) and `radix-ee` (Enterprise Edition), plus open validation items.

## Public Core (`radix`)

| Area | Feature | Status |
| --- | --- | --- |
| **M0 Protocol Foundation** | Reproducible Rust builds, `--version`, `--self-check`, TOML NAS snapshot, IPv4/IPv6/dual-stack UDP Auth/Acct, signed integrity checks, replay protection | Shipped (`v0.1.0`) |
| **M1 Certificate Auth** | EAP-TLS (TLS 1.2 & 1.3), hybrid `X25519MLKEM768` (`preferred`/`required`/`disabled`), fragment reassembly, MPPE key delivery, distinct rejection reasons | Shipped (`v0.1.0`) |
| **M2 Networks & Sessions** | Dynamic VLAN assignment, opaque `Class` grant binding, `accounting_bindings`, multi-family `session_addresses`, RadSec mutual TLS with pinned client cert fingerprints | Shipped (`v0.1.0`) |
| **M3 Enrollment & Revocation** | Off-network HTTPS enrollment & renewal, self-service WebCrypto tickets (QR SVG), `--allow-expired` recovery re-enrollment, issuer rotation (`A13`), durable local revocation, outbox, synthetic & operator UDP/RadSec Disconnect | Shipped (`v0.1.0`) |
| **M4 Management & Console** | Mutual-TLS management HTTPS, current policy reads, versioned VLAN changes & rollback, browser console (English & Simplified Chinese, light/dark/system), managed operators & capabilities, Passkeys, access investigation, pagination | Shipped (`v0.1.0`) |
| **M5 Deployment & Recovery** | Schema v1–v17 migrations, `prune-retention`, `checkpoint`, `backup`, `restore-check`, `record-observation`, local TLS approval (`tls-review`/`tls-approve`), non-root Linux container image | Shipped (`v0.1.0`) |
| **M6 Optional Operations** | Dedicated read-only MCP stdio adapter (`mcp-stdio`) strictly limited to viewer tokens | Shipped (`v0.1.0`) |
| **Multi-Branch Core (Phase 1)** | Schema v17 per-NAS roaming VLAN overrides (`nas_device_policies` / `nas_policy_history`), multi-NAS `[[udp_disconnect]]` / `[[radsec_disconnect]]` routing, NAS-scoped `audit-search --nas ID` | Shipped (`v0.1.0`) |
| **Fleet Sync Core (Phase 2)** | Keyless `FleetSyncSnapshot` export/import primitives (`export_fleet_snapshot_as` / `import_fleet_snapshot_as`) with monotonic tombstones and atomic audit rollback | Shipped (`v0.1.0`) |

## Enterprise Edition (`radix-ee`)

| ID | Capability | Commands | License Feature | Status |
| --- | --- | --- | --- | --- |
| **E01** | Directory offboarding & profile sync | `directory-apply`, `directory-batch-apply`, `directory-profile-sync` | `directory_offboarding` | Shipped (MVP CLI) |
| **E02** | Managed credentials | `managed-invite` | `managed_credentials` | Shipped (MVP CLI) |
| **E03** | High-availability fencing | `ha-fence-check` + `before_start` guard | `ha_fencing` | Shipped (MVP CLI + Guard) |
| **E04** | Multi-site dual-stack policy bundles | `site-policy-verify`, `site-policy-apply`, `site-reconcile` | `site_management` | Shipped (MVP CLI) |
| **E05** | Compliance evidence reporting | `compliance-export` (`json`/`csv`), `site-fleet-reconcile` | `compliance_reporting` | Shipped (MVP CLI) |
| **E06** | Offline Ed25519 site licensing | `license-verify` (never blocks Core `--config`) | N/A | Shipped |
| **E07** | Keyless multi-branch fleet sync | `fleet-bundle-export`, `fleet-bundle-verify`, `fleet-bundle-import` | `site_management` | Shipped (MVP CLI) |

## Open Items (Post-`v0.1.0`)

- Dual-stack mTLS automated sync and report-collection daemon (replacing manual/scheduled bundle delivery).
- RouterOS RadSec TLS 1.3 / RFC 7627 EMS interoperability (blocked on upstream RouterOS `7.25.3`).
- Full Linux `verify_core.py` regression pass for Schema v17 (`m0.py` requires Linux `127.0.0.2` loopback; `enforcement.py` requires `revocation_driver` rebuilt for v17).
- Multi-branch physical hardware validation for `A05–A11` across site-to-site tunnels and autonomous sites.
