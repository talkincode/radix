# Deploy Radix in a lab

[简体中文](zh-CN/deployment.md) · [Quickstart](getting-started.md) · [Packet behavior](m0.md)

[The sample](../radix.example.toml) starts in rejection-only mode. Use an isolated lab and a dedicated directory with restricted access. Keep private keys, configuration, databases and logs out of Git.

## Optional certificate authentication

Use the [automated lab](getting-started.md#test-eap-tls) first. To enable EAP-TLS on all authentication listeners, add this table to a private copy of the configuration. Restart after changes. Paths resolve relative to the configuration file.

```toml
[eap_tls]
ca_file = "ca.pem"
cert_file = "server.pem"
key_file = "server.key"
post_quantum = "preferred"
fragment_size = 900
timeout_secs = 30
```

Supply a single PEM client CA, the server certificate chain and its matching unencrypted PEM key. Require explicit `serverAuth` and `clientAuth` purposes on their respective leaf certificates. Configure clients to verify the server name and CA. Only directly issued client certificates are supported. Revocation checks use the local database. No OCSP stapling, CRL distribution, resumption or automated enrollment is available.

The last three values show defaults. [Key exchange modes](post-quantum.md#key-exchange-policy) are `preferred`, `required` and `disabled`. The fragment data limit is 256–1200 bytes. The exchange lifetime is 1–300 seconds. Check `ready.eap_tls` in the startup event. Invalid settings prevent readiness.

Authorization requires a registered certificate fingerprint and device policy. See [synthetic enrollment](../tests/m1_lab.py) for the fixture format. To disable new admissions, remove `[eap_tls]` and restart. This does not disconnect live devices.

## Listeners

For UDP, `auth_bind` and `acct_bind` each need at least one concrete unicast socket address. Use distinct address and port pairs within each transport. IPv6 listeners accept IPv6 only.

| Mode | `auth_bind` | `acct_bind` | Lab NAS `endpoints` |
| --- | --- | --- | --- |
| IPv4 | `["127.0.0.1:1812"]` | `["127.0.0.1:1813"]` | `["127.0.0.1"]` |
| IPv6 | `["[::1]:1812"]` | `["[::1]:1813"]` | `["::1"]` |
| Dual stack | `["127.0.0.1:1812", "[::1]:1812"]` | `["127.0.0.1:1813", "[::1]:1813"]` | `["127.0.0.1", "::1"]` |

Use brackets around IPv6 literals with ports. Radix excludes wildcard listeners, port zero, IPv4-mapped IPv6 and IPv6 link-local endpoints requiring a scope. The listeners are local server addresses. NAS endpoints are the sender's source IPs.

## Register a NAS

Add one `[[nas]]` table per network access server. The first four fields are required.

| Field | Meaning |
| --- | --- |
| `id` | Unique stable alias of 1–64 ASCII letters, digits, dots, underscores or hyphens. Visible in traces. |
| `enabled` | Set to `false` to disable the registration. |
| `endpoints` | Unique UDP source IPs without ports. Use `[]` for a RadSec-only NAS. Equivalent IPv6 spellings collide, even for disabled registrations. |
| `secret_env` | Name of the environment variable holding this NAS's secret. Use a different random secret per NAS, at least 16 bytes after trimming. Only enabled entries require a value. |
| `radsec_fingerprint` | Required for RadSec. Unique SHA-256 digest of the NAS leaf certificate in DER format, as 64 hexadecimal digits. |

Edit the file and restart to change the snapshot. The server binds every listener, migrates SQLite, commits the NAS configuration in a transaction and emits `ready`. TOML is authoritative for UDP sources. Omitting a NAS disables it and preserves its history. An address claimed in a packet cannot authenticate its sender.

## Optional RadSec transport

RadSec authenticates the NAS over mutual TLS. Enable `[eap_tls]` separately for device authentication. Add this table to the configuration, adjusting the TCP listeners for the available address families.

```toml
[radsec]
bind = ["127.0.0.1:2083", "[::1]:2083"]
ca_file = "nas-ca.pem"
cert_file = "radsec-server.pem"
key_file = "radsec-server.key"
post_quantum = "preferred"
```

Use the same PEM and certificate purpose requirements as above. Configure the NAS to verify the RadSec server name and CA. Set the key exchange mode independently for each TLS layer.

For each RadSec NAS, add `radsec_fingerprint = "<digest>"` inside its `[[nas]]` table. Replace `<digest>` with the 64 hexadecimal digits printed by this command.

```sh
openssl x509 -in nas.pem -noout -sha256 -fingerprint | cut -d= -f2 | tr -d ':'
```

At least one pinned NAS must be enabled. Keep a stable, private `secret_env` value for local session digests even though RadSec uses the fixed RADIUS value `radsec` on the wire. To run RadSec only, set the top-level `auth_bind = []` and `acct_bind = []` and every NAS's `endpoints = []`. To keep UDP active, retain its listeners and the source IPs for each UDP peer. There is no automatic fallback. Check the TCP listeners in the `radsec` field of the `ready` event.

## VLAN and accounting

An EAP-TLS `Access-Accept` includes the policy VLAN (1–4094) and an opaque `Class`. Have the NAS echo that value unchanged on each accounting request. A matching Start binds a grant to the NAS and `Acct-Session-Id`. Interim-Update can add addresses and prefixes, and a matching Stop ends the session. An `Accounting-Response` confirms a committed observation even if no grant matched. See [M2 verification](m2.md). VLAN enforcement and endpoint connectivity remain unverified on hardware.

## Upgrade and recover

The `database` path is relative to the configuration file unless absolute. Stop writers and take a consistent SQLite backup before upgrading. Include every required legacy NAS in the new configuration. Migration 002 converts single addresses to endpoints. Invalid or ambiguous legacy addresses roll back the migration. Correct the records and retry. Migrations 003 and 004 add EAP-TLS grants, transport evidence and accounting bindings even if TLS is disabled.

If reverting the binary, restore a compatible database snapshot and reconcile all later revocations before restoring access. Never point an old writer at the upgraded schema.

| Symptom | Check |
| --- | --- |
| No `ready` event | Check TOML field names, enabled NAS secrets, duplicate addresses or fingerprints and TLS files. For `bind_failed`, check that the local address exists and the configured port is free, then restart. |
| `drop` with `unknown_source` or `disabled` | Compare the observed sender with the active source registrations. Restart after edits. |
| `drop` with `storage` | Check directory permissions, free space and SQLite writer contention. Fix the cause, then retry. An uncommitted observation receives no acknowledgment. |
| Signed `Access-Reject` | Expected with the sample. With EAP-TLS enabled inspect the latest redacted decision in `auth_traces`. |
