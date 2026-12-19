# Deploy Radix in a lab

[简体中文](zh-CN/deployment.md) · [Quickstart](getting-started.md) · [Packet behavior](m0.md)

M0 rejects every supported authentication request that passes integrity checks. Keep the service in an isolated lab. Start from [radix.example.toml](../radix.example.toml). Place the configuration and database in a dedicated, writable directory with restricted access. Keep local configuration, databases, logs and secrets out of Git.

M0 accepts RADIUS/UDP only. Leave TLS policy settings out of the configuration. [Hybrid key exchange and issuer rotation](post-quantum.md) are planned for later milestones.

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
| Signed `Access-Reject` | Expected in M0. The server cannot grant network access yet. |
