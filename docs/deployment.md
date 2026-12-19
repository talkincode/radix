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

Migration 003 upgrades SQLite to version 3 even without TLS. Existing records need an explicit certificate fingerprint and device policy before authorization. See [synthetic enrollment](../tests/m1_lab.py) for the fixture format. A grant records the selected VLAN. Router enforcement remains unverified. To disable new admissions, remove the table and restart. This does not disconnect live devices.

## Listeners

`auth_bind` and `acct_bind` each need at least one concrete unicast socket address. Use distinct address and port pairs. IPv6 listeners accept IPv6 only.

| Mode | `auth_bind` | `acct_bind` | Lab NAS `endpoints` |
| --- | --- | --- | --- |
| IPv4 | `["127.0.0.1:1812"]` | `["127.0.0.1:1813"]` | `["127.0.0.1"]` |
| IPv6 | `["[::1]:1812"]` | `["[::1]:1813"]` | `["::1"]` |
| Dual stack | `["127.0.0.1:1812", "[::1]:1812"]` | `["127.0.0.1:1813", "[::1]:1813"]` | `["127.0.0.1", "::1"]` |

Use brackets around IPv6 literals with ports. M0 excludes wildcard listeners, port zero, IPv4-mapped IPv6 and IPv6 link-local endpoints requiring a scope. The listeners are local server addresses. NAS endpoints are the sender's source IPs.

## Register a NAS

Add one `[[nas]]` table per network access server. Set all four fields.

| Field | Meaning |
| --- | --- |
| `id` | Unique stable alias of 1–64 ASCII letters, digits, dots, underscores or hyphens. Visible in traces. |
| `enabled` | Set to `false` to disable the registration. |
| `endpoints` | One or more unique source IPs without ports. Equivalent IPv6 spellings collide, even for disabled registrations. |
| `secret_env` | Name of the environment variable holding this NAS's secret. Use a different random secret per NAS, at least 16 bytes after trimming. Only enabled entries require a value. |

Edit the file and restart to change the snapshot. The server binds every listener, migrates SQLite, commits the NAS configuration in a transaction and emits `ready`. TOML is authoritative for UDP sources. Omitting a NAS disables it and preserves its history. An address claimed in a packet cannot authenticate its sender.

## Upgrade and recover

The `database` path is relative to the configuration file unless absolute. Stop writers and take a consistent SQLite backup before upgrading. Include every required legacy NAS in the new configuration. Migration 002 converts single addresses to endpoints. Invalid or ambiguous legacy addresses roll back the migration. Correct the records and retry.

If reverting the binary, restore a compatible database snapshot and reconcile all later revocations before restoring access. Never point an old writer at the upgraded schema.

| Symptom | Check |
| --- | --- |
| No `ready` event | Check TOML field names, enabled NAS secrets and duplicate addresses. For `bind_failed`, check that the local address exists and the UDP port is free, then restart. |
| `drop` with `unknown_source` or `disabled` | Compare the observed sender with the active source registrations. Restart after edits. |
| `drop` with `storage` | Check directory permissions, free space and SQLite writer contention. Fix the cause, then retry. An uncommitted observation receives no acknowledgment. |
| Signed `Access-Reject` | Expected with the sample. With EAP-TLS enabled inspect the latest redacted decision in `auth_traces`. |
