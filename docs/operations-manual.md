# Operations Manual

This manual covers day-to-day installation, configuration, multi-branch operations, backup/recovery, and troubleshooting for `radix-server` and `radix-ee`.

## 1. Quick Build and Self-Check

```sh
cargo build --release --locked --bin radix-server
./target/release/radix-server --version
./target/release/radix-server --self-check
```

For Enterprise Edition:

```sh
cargo build --release --locked --bin radix-ee
./target/release/radix-ee --version
./target/release/radix-ee --self-check
```

## 2. Minimal Dual-Stack Configuration (`radix.toml`)

```toml
database = "radix.db"
auth_bind = ["127.0.0.1:1812", "[::1]:1812"]
acct_bind = ["127.0.0.1:1813", "[::1]:1813"]

[[nas]]
id = "hq-sw1"
enabled = true
endpoints = ["192.0.2.10", "2001:db8::10"]
secret_env = "RADIX_HQ_SECRET"
```

Keep secrets (minimum 16 bytes) in environment variables only:

```sh
export RADIX_HQ_SECRET='replace-with-strong-random-secret'
radix-server --config radix.toml
```

For IPv6-only or IPv4-only deployments, keep only that family's entries in `auth_bind`, `acct_bind`, and `endpoints`.

## 3. Multi-Branch Hub Configuration (`[[udp_disconnect]]` / `[[radsec_disconnect]]`)

On a Hub node serving multiple thin branches over dual-stack WireGuard/IPsec tunnels, configure an array of per-NAS disconnect targets. For RouterOS v7 wired 802.1X ports, always enable `require_accounting_selectors = true`:

```toml
[[nas]]
id = "branch-a"
enabled = true
endpoints = ["10.200.1.2", "fd00:200:1::2"]
secret_env = "RADIX_BRANCH_A_SECRET"

[[nas]]
id = "branch-b"
enabled = true
endpoints = ["10.200.2.2", "fd00:200:2::2"]
secret_env = "RADIX_BRANCH_B_SECRET"

[[udp_disconnect]]
nas = "branch-a"
nas_identifier = "BranchA-GW"
bind = "10.200.0.1:0"
endpoint = "10.200.1.2:3799"
require_accounting_selectors = true

[[udp_disconnect]]
nas = "branch-b"
nas_identifier = "BranchB-GW"
bind = "10.200.0.1:0"
endpoint = "10.200.2.2:3799"
require_accounting_selectors = true
```

Each `[[udp_disconnect]]` or `[[radsec_disconnect]]` entry names exactly one registered, enabled NAS. Requests whose `nas` field has no entry return `ineligible` and never fall back to another branch. RadSec control sockets must be distinct after normalizing `.`, `..` and absolute spellings. The [multi-NAS Disconnect E2E](../tests/multi_nas_disconnect.py) routes simultaneous requests to two synthetic branches over UDP and RadSec in isolated IPv4-only, IPv6-only and dual-stack namespaces. It uses loopback aliases that exist only inside those namespaces and does not replace hardware tunnel evidence.

## 4. Operator Bootstrapping and Daily CLI

All operator tokens are supplied via **redirected standard input** (never on the command line).

```sh
# Bootstrap initial local admin token (output redirected to a private file)
umask 077
radix-server local-operator-bootstrap --database radix.db --id admin-1 > admin.token

# Provision user and device with default VLAN 20
radix-server provision-user --database radix.db --id alice --username alice < admin.token
radix-server provision-device --database radix.db --id laptop-1 --user alice --vlan 20 < admin.token

# List, inspect, set, clear and roll back per-NAS VLAN overrides for one device
radix-server nas-policy-list --database radix.db --device laptop-1 < viewer.token
# Same list limited to NAS IDs containing "branch", plus recent override history
radix-server nas-policy-list --database radix.db --device laptop-1 --nas branch < viewer.token
# Older override revisions after the newest 100 (skip the 100 newest matching revisions)
radix-server nas-policy-list --database radix.db --device laptop-1 --history-offset 100 < viewer.token
radix-server nas-policy-get --database radix.db --nas branch-a --device laptop-1 < viewer.token
radix-server nas-policy-set --database radix.db --nas branch-a --device laptop-1 \
  --expected-version 0 --vlan 120 < admin.token
radix-server nas-policy-clear --database radix.db --nas branch-a --device laptop-1 \
  --expected-version 1 < admin.token
# Restore the VLAN recorded by revision 1 as a fresh revision (after a clear, use --expected-version 0)
radix-server nas-policy-rollback --database radix.db --nas branch-a --device laptop-1 \
  --expected-version 2 --restore-version 1 < admin.token

# Search overlapping branch IPv4 space scoped to one exact NAS
radix-server audit-search --database radix.db --address 192.168.10.0/24 --limit 20 --nas branch-a [--offset 100] < admin.token
```

The same exact NAS scope works in the console Diagnostics page (**Search traces**, optional **Switch or access point (optional)** field) and in the read-only MCP `audit_search` tool (optional `nas_id` argument). MCP results still omit `nas_id`, so compare the returned trace IDs with the CLI or HTTPS results when you need to confirm which branch matched.

```json
{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"audit_search","arguments":{"address":"192.168.10.0/24","limit":20,"nas_id":"branch-a","offset":100}}}
```

# Revoke a device durably across all issued certificates
radix-server revoke-device --database radix.db --device laptop-1 --reason lost < admin.token

# Record independent enforcement observations
radix-server record-observation --database radix.db --cert CERT_ID --device laptop-1 \
  --kind disconnect_reply --outcome ack --transport udp --source operator --observed-at UNIX_TS < admin.token
```

## 5. Keyless Fleet Snapshots in Core

Core can move public identity, device, certificate and revocation records between stores without signing keys:

```sh
# HQ: export a private keyless snapshot (never overwrites an existing file)
radix-server fleet-sync-export --database hq.db --out fleet-snapshot.json < viewer.token

# Branch: import atomically with monotonic tombstones
radix-server fleet-sync-import \
  --database branch.db --snapshot fleet-snapshot.json [--default-vlan 20] < admin.token
```

Export requires the `Audit` capability, so a viewer token is enough. Import requires both `RevokeDevice` and `ChangePolicy`. The file format is `radix-fleet-sync-v1` and carries no private keys, invitations or contact details. The file is not signed, so transfer it over a trusted channel. Replaying a snapshot is idempotent, and an older snapshot cannot re-enable a user or device that the branch disabled locally. See the [CLI E2E](../tests/fleet_sync.py).

## 6. Multi-Branch Sync and Reconciliation (`radix-ee`)

Set offline license environment variables (Core `--config` never requires these):

```sh
export RADIX_EE_LICENSE=/etc/radix/site.lic
export RADIX_EE_LICENSE_PUBKEY=/etc/radix/license.pub
```

```sh
# HQ: export Ed25519-signed keyless fleet bundle (no private keys or contact PII)
radix-ee fleet-bundle-export \
  --database hq.db --out fleet-seq-42.json --signing-key fleet.pkcs8.hex \
  --site-id hq --sequence 42 --allowed-sites site-sh,site-gz < viewer.token

# Branch: verify and atomically import (monotonic tombstones enforced)
radix-ee fleet-bundle-verify \
  --bundle fleet-seq-42.json --bundle-key fleet.pub --site-id site-sh --min-sequence 42
radix-ee fleet-bundle-import \
  --database branch.db --bundle fleet-seq-42.json --bundle-key fleet.pub \
  --site-id site-sh --min-sequence 42 < admin.token

# HQ: reconcile autonomous branch checkpoint reports and thin branches
radix-ee site-fleet-reconcile \
  --database hq.db --manifest fleet-manifest.json --reports-dir /var/lib/radix/reports < admin.token
```

## 6. Backup, Checkpoint, and Safe Recovery

```sh
# Produce consistent online backup and checkpoint manifest
radix-server checkpoint --database radix.db > checkpoint.json
radix-server backup --database radix.db --out /backups/radix-2026-12-23.db < admin.token

# Verify backup integrity and freshness against latest checkpoint before restoring
radix-server restore-check --database /backups/radix-2026-12-23.db --manifest checkpoint.json
```

Before starting a standby/replica EE node, verify revocation watermarks:

```sh
radix-ee ha-fence-check --database replica.db --fence-manifest checkpoint.json < admin.token
```

## 7. Troubleshooting Quick Reference

| Symptom | Likely Cause | Action |
| --- | --- | --- |
| `incompatible package ... and core ...` | `radix-ee` workspace version does not match pinned `radix` version | Run `scripts/core_sync.py` and align workspace versions and release tags. |
| `Disconnect-ACK` observed but traffic continues | Missing accounting selectors on RouterOS v7 wired 802.1X | Enable `require_accounting_selectors = true` and verify exact `nas_port`, `calling_station_id`, and `user_name`. |
| `reject_no_policy` on roaming device | Device lacks `device_policies` default or matching `nas_device_policies` override | Verify policy entry and active user/device status before retrying. |
| `fleet-bundle-import` reports `revoked_protected > 0` | Older bundle tried to re-enable a locally disabled user/device | Expected fail-closed behavior; export a newer monotonic sequence from HQ. |
| `site-fleet-reconcile` reports `stale_report` or `unknown` | Branch report is older than `max_stale_secs`, missing, or has unresolved observations | Restore branch reporting path and record missing `nas_session_removal` / probe observations. |
| `EAP-TLS` fails across WireGuard/IPsec tunnel | Post-quantum hybrid handshake exceeds tunnel path MTU | Keep `fragment_size` at `800–900` bytes under `[eap_tls]`. |
