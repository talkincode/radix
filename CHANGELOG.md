# Changelog

All notable changes to `radix` are documented in this file.

## [0.1.0] - 2026-12-23

### Added
- Initial public release of the `radix` workspace (`radix-policy`, `radix-radius`, `radix-store`, `radix-server`).
- Core M0–M6 capabilities: dual-stack IPv4/IPv6/single-stack UDP & RadSec, EAP-TLS with hybrid `X25519MLKEM768` key exchange, off-network HTTPS enrollment & self-service WebCrypto tickets, issuer rotation, durable local revocation & operator UDP/RadSec Disconnect, mutual-TLS management HTTPS, bilingual browser console with Passkeys, SQLite WAL backup/checkpoint/restore verification, and read-only MCP stdio adapter.
- Multi-branch Core Phase 1: Schema v17 `nas_device_policies` / `nas_policy_history` per-NAS roaming VLAN overrides, multi-NAS `[[udp_disconnect]]` / `[[radsec_disconnect]]` routing, and NAS-scoped `audit-search --nas ID`.
- Multi-branch Core Phase 2: keyless `FleetSyncSnapshot` export/import primitives (`export_fleet_snapshot_as` / `import_fleet_snapshot_as`) with monotonic tombstones and atomic audit rollback.
- mdBook documentation site (`book.toml`, `docs/SUMMARY.md`, `scripts/build_docs.sh`, `.github/workflows/docs.yml`) covering system architecture, glossary, logical flows, feature checklist, and operations manual.
- Release automation (`scripts/release.sh`, `.github/workflows/release.yml`).
