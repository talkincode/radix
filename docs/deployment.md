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

Supply a PEM bundle of 1–8 direct client CAs with distinct keys, the server certificate chain and its matching unencrypted PEM key. Require explicit `serverAuth` and `clientAuth` purposes on their respective leaf certificates. Configure clients to verify the server name and CA. Only directly issued client certificates are supported. Revocation checks use the local database. No OCSP stapling, CRL distribution, or session resumption is available.

The last three values show defaults. [Key exchange modes](post-quantum.md#key-exchange-policy) are `preferred`, `required` and `disabled`. The fragment data limit is 256–1200 bytes. The exchange lifetime is 1–300 seconds. Check `ready.eap_tls` in the startup event. Invalid settings prevent readiness.

Authorization requires a registered certificate fingerprint and device policy. See [synthetic enrollment](../tests/m1_lab.py) for the fixture format. To disable new admissions, remove `[enrollment]` and `[eap_tls]` and restart. This does not disconnect live devices.

## Approve TLS changes

Approval is optional for a new database. First initialize or upgrade the database to v12 on an isolated host with the default setting and [provision an administrator](m3.md#provision-a-lab-operator). Preserve a private copy of the last working TLS files. Set `require_tls_approval = true` at the top level of the staged TOML, before the first table. Keep the same database path and provide the same NAS environment as at startup.

An enabled viewer or administrator can review the proposed modes and certificate fingerprints on a trusted host. Both commands validate the configuration and load the TLS keys without starting listeners. Protect the files and command environment. Never give untrusted callers direct access to the keys or database.

```sh
target/debug/radix-server tls-review --config ./radix.toml < data/operator.token
```

Check the [policy details](post-quantum.md#local-approval) and verify the intended trust changes independently. Set `VERSION` to the returned `approved_version` (initially `0`) and `DIGEST` to the reviewed `candidate_sha256`. Use the administrator token for approval.

```sh
target/debug/radix-server tls-approve --config ./radix.toml --expected-version "$VERSION" --sha256 "$DIGEST" < data/operator.token
```

The first approval makes matching mandatory for this database. Removing the flag prevents startup. The command records approval and audit together and returns `restart_required=true`. Stop the old process, restart with the reviewed files and verify `tls_approval_version` in the `ready` event. Existing connections retain their old policy until shutdown. Reconnect and check the negotiated group.

On an error or lost output, run `tls-review` again before retrying. Compare `approved_sha256` and the version with the intended change. To roll back, stage the earlier files against the current database, approve the reviewed digest at the current version and restart. Repeat approval whenever the TLS policy changes, including when disabling a service. Check existing revocations after recovery.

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

RouterOS 7.25.3 failed the [RadSec trial](field-evidence/a08-a12-ipv6-radsec-routeros-2026-12-22.md). Its ClientHello omitted TLS 1.3 negotiation and TLS 1.2 Extended Master Secret. Keep EMS required. For this wired profile the [IPv6 RADIUS/UDP trial](field-evidence/a08-ipv6-udp-routeros-2026-12-22.md) used `require-message-auth=yes-for-request-resp` and `require_accounting_selectors = true`.

RadSec authenticates the NAS over mutual TLS. Enable `[eap_tls]` separately for device authentication. Add this table to the configuration, adjusting the TCP listeners for the available address families.

```toml
[radsec]
bind = ["127.0.0.1:2083", "[::1]:2083"]
ca_file = "nas-ca.pem"
cert_file = "radsec-server.pem"
key_file = "radsec-server.key"
post_quantum = "preferred"
```

RadSec requires exactly one NAS CA in PEM format. Use the same leaf certificate purpose requirements as above. Configure the NAS to verify the RadSec server name and CA. Set the key exchange mode independently for each TLS layer.

For each RadSec NAS, add `radsec_fingerprint = "<digest>"` inside its `[[nas]]` table. Replace `<digest>` with the 64 hexadecimal digits printed by this command.

```sh
openssl x509 -in nas.pem -noout -sha256 -fingerprint | cut -d= -f2 | tr -d ':'
```

At least one pinned NAS must be enabled. Keep a stable, private `secret_env` value for local session digests even though RadSec uses the fixed RADIUS value `radsec` on the wire. To run RadSec only, set the top-level `auth_bind = []` and `acct_bind = []` and every NAS's `endpoints = []`. To keep UDP active, retain its listeners and the source IPs for each UDP peer. There is no automatic fallback. Check the TCP listeners in the `radsec` field of the `ready` event.

## VLAN and accounting

An EAP-TLS `Access-Accept` includes the policy VLAN (1–4094) and an opaque `Class`. Have the NAS echo that value unchanged on each accounting request. A matching Start binds a grant to the NAS and `Acct-Session-Id`. Interim-Update can add addresses and prefixes, and a matching Stop ends the session. An `Accounting-Response` confirms a committed observation even if no grant matched. See [M2 verification](m2.md). VLAN enforcement and endpoint connectivity remain unverified on hardware.

## Enroll and renew a device

Enable `[eap_tls]` first. [Provision a lab operator](m3.md#provision-a-lab-operator) and [a device with a policy](enrollment.md#provision-a-test-device). Add this optional table and restart. Use a dedicated disposable P-256 issuing CA already in the EAP trust bundle and its matching unencrypted PEM key. Never use a production root key. Bind only the required families on the isolated bootstrap network. Check `ready.enrollment`. Omitting this table disables HTTPS enrollment and renewal.

```toml
[enrollment]
bind = ["127.0.0.1:18443", "[::1]:18443"]
cert_file = "https.pem"
key_file = "https.key"
issuer_file = "ca.pem"
issuer_key_file = "ca.key"
post_quantum = "preferred"
```

On the endpoint, generate a fresh request in a private working directory. Keep the key on that device. Use new filenames for each key. Run the shell examples with tracing off and stop on any error.

```sh
umask 077
mkdir -p data
openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -sha256 \
  -keyout data/device.key -subj /CN=lab -outform DER -out data/device.csr
openssl dgst -sha256 data/device.csr
```

On the administrator host, obtain only the CSR and verify its digest with the intended owner through a trusted channel. Replace `lab-a` with the exact device ID. The invitation lifetime must be 1–3600 seconds. Redirect both streams as shown and deliver only the invitation file to the endpoint through a private channel.

```sh
umask 077
digest="$(openssl dgst -sha256 -r data/device.csr | cut -d' ' -f1)"
target/debug/radix-server invite-device --database radix.db --device lab-a \
  --csr-sha256 "$digest" --ttl-secs 600 < data/operator.token > data/invite.token
```

On the endpoint, use the actual service name and trusted HTTPS CA. In this example `radix.test` resolves to the lab listener and matches the server certificate. `ca.pem` is the device issuer certificate. Keep both tokens out of command arguments and logs.

```sh
umask 077
printf 'Authorization: Bearer %s\n' "$(cat data/invite.token)" | \
  curl --fail --silent --show-error --http1.1 --cacert https-ca.pem \
    --header @- --header 'Content-Type: application/pkcs10' \
    --data-binary @data/device.csr --output data/device.der \
    https://radix.test:18443/v1/enroll
openssl x509 -inform DER -in data/device.der -out data/device.pem
openssl verify -purpose sslclient -CAfile ca.pem data/device.pem
```

For renewal, keep the current credential. Repeat the key and invitation steps with `next.key`, `next.csr` and `renew.token`. Present the current certificate and key over mutual TLS.

```sh
umask 077
printf 'Authorization: Bearer %s\n' "$(cat data/renew.token)" | \
  curl --fail --silent --show-error --http1.1 --cacert https-ca.pem \
    --cert data/device.pem --key data/device.key \
    --header @- --header 'Content-Type: application/pkcs10' \
    --data-binary @data/next.csr --output data/next.der \
    https://radix.test:18443/v1/renew
```

Convert and verify `next.der` as above with the new issuer. Verify EAP-TLS before retiring the old trust. After a lost response, use the same invitation, exact CSR, current credential and issuer before the invitation expires to recover the same certificate. An expired or revoked credential cannot renew. See [failure recovery and issuer rotation](enrollment.md#recovery-and-trust-changes).

If DNS recovers but issuance returns HTTP 503, verify the invitation, issuer and audit history before retrying. The isolated test aborts the receipt write and checks that the invitation is still usable. Retain the current credential until the replacement is verified.

In the [isolated rotation test](ipv6.md#isolated-system-resolver), only the device signer and EAP trust change. Keep the same database. Leave management and RadSec trust settings unchanged. If you restore the previous EAP trust bundle, verify both revoked credentials still fail full authentication. Check B’s VLAN and accounting binding separately. Verify endpoint connectivity independently.

## Revoke one device

Start the service once to initialize or upgrade `radix.db`. Radix has no default administrators. [Provision a lab operator](m3.md#provision-a-lab-operator) with the `admin` role and restrict OS access to the database and token. Anyone with direct database write access can change operator roles.

Replace `lab-a` with the exact ID of an enrolled test device. Check the ID before running the command. Revocation permanently invalidates every certificate bound to that device. Choose `lost`, `compromised` or `retired` and supply the 64 hexadecimal token digits through redirected standard input.

```sh
target/debug/radix-server revoke-device --database radix.db --device lab-a --reason lost < data/operator.token
```

After commit, Radix disables the device and denies new authentication. The JSON field `revoked_certificates` counts newly revoked certificates. On a retry with no changes, `changed` is `false`. Live enforcement remains `unknown` because the command queues enforcement work without sending a Disconnect request.

To attempt immediate removal on a compatible NAS, configure the [UDP control endpoint](m3.md#send-one-udp-disconnect) and run `radix-server disconnect-session --config radix.toml` from a trusted local controller. For a [RadSec control socket](m3.md#send-one-radsec-disconnect), configure `[radsec_disconnect]` and run `radix-server disconnect-session --config radix.toml --transport radsec` under the daemon's operating system user. The socket requires an existing daemon-owned directory with mode `0700`. The exact Accounting Start must have committed on the active pinned RadSec stream. After restart, an Interim-Update on a new connection cannot restore the old control path. Treat `unavailable` as a reason to stop and check the current binding independently.

If the RadSec daemon stops during a request, record the pending result as `unknown`. A later command may report `unavailable` while the daemon is down. Before clearing a stale socket, confirm the old daemon has exited and the path still identifies its socket in the private directory. Leave an unexpected file or replacement socket untouched. After restart, discard the old observation. If the NAS shows B on the same session ID, stop even if accounting still shows A. See the [crash rehearsal](m3.md#interrupted-radsec-command).

If a [Start or Stop lacks Class](m3.md#accounting-without-class-before-dispatch), check the NAS and session digest against the latest inventory. An open binding alone cannot authorize a Disconnect. During [recovery](m5.md#restore-after-a-report-without-class), compare the individual reports even when the trace counter and revocation queue match.

If the same NAS reports `Accounting-On` or `Accounting-Off` after observation but before dispatch, discard the observation. Do not retry the old claim over another transport. Reconcile current NAS inventory with the grant and record accounting and endpoint traffic separately. See the [synthetic peer exercise](m3.md#nas-accounting-changes-before-dispatch).

For [two NAS devices](m3.md#accounting-events-on-two-nas-devices) that advertise the same NAS-Identifier, check the registered source, opaque session ID and grant together. Verify the other NAS independently. A Disconnect-ACK does not close the accounting record. Check for a matching Stop and measure endpoint traffic on each family separately.

During a DNS outage, check the established RadSec connection separately from name resolution for new connections. The [isolated lab](m3.md#reverse-radsec-during-dns-loss) keeps the original pinned stream open. After DNS recovery, check the grant and accounting status for each device, even if both reported the same address. An ACK alone cannot establish session closure or loss of access.

When a [RadSec reply arrives after reassignment](m3.md#radsec-replies-after-a-change-of-owner), record it against the original request. Compare the new Start and grant with the NAS inventory before any further action. Keep endpoint access unknown until independently observed.

After a [RadSec timeout](m3.md#radsec-timeout-while-dns-is-silent), record the result as `unknown`. Check the original stream and the NAS inventory independently. After restart, discard the old observation. A signed Interim on a new connection does not restore control of the original session. Stop if the NAS reports a different grant, even when the old accounting entry is still open.

If [DNS fails after session reuse](m3.md#offline-history-after-session-reuse), compare the local MCP viewer’s trace IDs and closure flags with the HTTPS history after recovery. MCP omits the NAS alias. Check each binding against the NAS inventory independently before acting on a late Stop.

When [UDP control runs during DNS loss](m3.md#udp-disconnect-across-a-single-stack-link), check the configured source and the registered NAS endpoint on the same address family. A timeout leaves enforcement `unknown`. Discard the old observation and obtain a fresh session inventory. If the grant has changed, stop. Verify accounting and endpoint traffic separately even after a matching ACK.

For the [single-stack rehearsal](m6.md#pending-searches-during-session-reuse), compare the offline viewer’s trace IDs and closed flags with the first recovered HTTPS search. Only HTTPS includes the NAS alias. A fresh accept for B without an Accounting Start must leave its existing session and address history unchanged.

Both commands require an administrator token and a fresh independent NAS observation. A validated `ack` or `nak` describes the protocol reply. A timeout leaves the result `unknown` and requires a fresh observation before a separate attempt. Confirm the affected session and both clients' traffic independently.

In the [UDP restart lab](m3.md#late-udp-replies-after-restart), treat a late ACK or NAK as unrelated to the new command. Before retrying, compare the current grant with the independent NAS inventory. If B now owns the slot, stop even if the audit history still lists A as open.

If B starts using a session ID while a [UDP reply is pending](m3.md#udp-session-reuse-before-the-reply), associate any matching ACK with the original request for A. Recheck the current owner before further action. Before restoring a backup, verify each NAS, session token and grant together. Two swapped session tokens can pass SQLite integrity checks and leave the grant count unchanged.

A session can change hands [while the datagram is queued](m3.md#udp-session-reuse-before-nas-processing). The synthetic NAS checks every selector. The Radix grant is absent from the UDP request. If the NAS can reuse all transmitted identifiers or its matching rules are unknown, stop and verify ownership independently.

For [RadSec session reuse](m3.md#radsec-session-reuse-before-timeout), record which TLS stream carried each Start. If a command returns `unknown`, refresh the NAS inventory. Stop if the grant changed. A different stream with the same certificate cannot take over a pending request. Discard late ACK and NAK replies. After restart, a fresh Interim alone cannot restore the control stream. Record `unavailable` separately from a NAS rejection. Check accounting and endpoint traffic separately.

A [verified backup](m3.md#radsec-restore-before-the-next-start) may still show A after the NAS has assigned the session to B. Before any retry, compare a fresh NAS observation with the exact grant and session. Stop on a mismatch. Reconcile the delayed Start with both address histories and check B’s other bindings independently.

For the [verified wired RB4011 profile](routeros.md#verified-wired-disconnect), set `require_accounting_selectors = true` and supply the matching port, caller and username evidence in both controller frames.

Run the [revocation tests](getting-started.md#test-local-revocation) only in a disposable lab. The read-only driver rechecks administrator access, device, NAS, grant and session digest. Repeat the observation after a timeout or ambiguous ownership. If the NAS reports a different grant, stop even when local accounting still points to A. Never use a late ACK to close a new attempt. After a restart, discard previous observations. A new accounting Start can invalidate an observation even when all port selectors still match. The [Disconnect tests](m3.md#synthetic-disconnect-evidence) use synthetic UDP peers and a reused RadSec connection on temporary loopback ports. No destination is configurable. Replies leave the outbox pending and live connectivity unknown.

In the [virtual VLAN exercise](getting-started.md#test-virtual-vlans), compare NAS inventory, accounting and resource receipts independently after restart. In `ack_only`, A still owns the session. In `revoked`, the synthetic inventory has lost A but its bridge port still forwards traffic. Even after the harness removes the port, CLI and MCP history must show A as revoked and open until Stop. Check B on both families throughout. Record physical NAS state and endpoint traffic separately.

For [bidirectional UDP](ipv6.md#bidirectional-udp), check the resource and endpoint logs separately. Verify that A cannot receive on either IPv6 address or IPv4 after bridge removal. Require continued delivery both ways for B. UDP 18081 is confined to the disposable namespaces.

If [Stop fails to commit](ipv6.md#traffic-after-a-failed-accounting-stop), keep the open accounting record separate from observed forwarding. Before retrying control, check the current NAS inventory and exact grant. An empty slot suppresses another Disconnect. Verify the original and rotated IPv6 flows separately at the resource and confirm B still has IPv4 and IPv6 access.

In the [bridge restore lab](m5.md#restore-with-live-virtual-traffic), compare the backup with the independent checkpoint before starting a separate copy. A backup can contain all revocations and still lack B’s replacement Start. Check the current NAS inventory separately. If B’s second session ended during downtime, reconcile only that binding and verify B’s original connections at the resource.

For a wired RouterOS trial, [check the record offline](getting-started.md#check-a-wired-routeros-pilot-record). Keep the authorization decision, Disconnect reply, NAS observations and each family's traffic results separate. [Review the evidence](routeros.md#offline-record-checks) before accepting any hardware result. Verify A's target binding, B's unchanged session and delivery on each existing flow before revocation. Compare the four distinct decision traces with the private originals. Only a full EAP-TLS exchange with `reject_revoked` for A and a fresh `accept` for B meets the reauthentication check. Record other denials as `reject_other`. A timeout cannot establish denial. Synthetic records cannot establish hardware admission.

The [single-stack tests](getting-started.md#verify-each-stack-without-fallback) exercise loopback DNS and the system resolver over an isolated virtual link. Resolver settings are private to the test namespaces. Keep the single DNS server and `attempts:1 timeout:2` in this lab. A dropped reply must block the write without a second lookup. After recovery the client retries with the same invitation, policy version or pending console confirmation. The test reuses a confirmation only when lookup failed before connecting. If delivery is uncertain, check the audit log and device state first.

If small DNS replies work but truncated replies fail, check TCP 53 as well as UDP 53 between the lab client and its DNS peer. With the `TC` flag set, the client repeats the same question over TCP on the original address family. A missing or wrong-family TCP answer must leave the invitation, policy and revocation state unchanged. Verify the server name again on the resulting TLS connection. In the isolated lab, check `DNS SERVFAIL resolver results` for `EAI_AGAIN` on UDP. A TCP retry can return `EAI_NONAME` or `EAI_AGAIN`. Both must stop the operation without switching families. Check the audit and outbox before retrying the pending confirmation.

Distinguish a failed lookup from a write failure. In the [console recovery test](ipv6.md#console-recovery-after-dns-failure), an HTTP 503 after the injected outbox failure consumes the confirmation. Check the audit and revocation state, then review again. Replaying that confirmation returns HTTP 409.

Check the DNS response code and TCP frame length before changing any records. In the isolated test, `NXDOMAIN` means the name is absent. For `REFUSED` (RCODE 5), check whether the resolver permits the client’s query on both UDP and TCP. An empty `NOERROR` response has no matching data. A TCP connection that closes before the advertised length is a transport failure. The resolver error alone may not distinguish these cases. After restoring DNS, verify the same A or AAAA query succeeds and check the existing RadSec binding before sending Stop.

After DNS recovers, read the current policy version and audit history before retrying a VLAN change or rollback. In the isolated audit failure test, HTTP 503 leaves both unchanged. Retry the original version only after verifying that result. On HTTP 409, read the policy again.

For the [isolated RadSec test](ipv6.md#isolated-system-resolver), keep TCP 18208 inside the lab. Check the server name and NAS certificate pin independently. Check both the transport and EAP TLS groups in the audit response. If DNS fails before reconnect, verify the open bindings before retrying the exact accounting Stop. Do not infer endpoint connectivity from a reported address or a closed binding.

In the isolated resolver lab, choose **UTC** in **Audit** and filter to the minute of the device disable event. The previous and following minutes must exclude that event. After DNS recovers, compare the shared address and prefix with A’s second address. Only the first two searches should include B. A closed grant or a fresh authorization decision alone cannot establish loss of endpoint traffic.

If Radix restarted while DNS was unavailable, sign in again and check the audit log and current device status before preparing a new review. A DNS timeout alone does not tell you whether a previous request committed. In the [isolated restart test](ipv6.md#restart-during-a-dns-outage), expect HTTP 403 with the old session and HTTP 409 if the same confirmation is submitted after sign-in. Verify B’s grant and VLAN 20 separately.

## Audit and policy management

An enabled [lab operator](m3.md#provision-a-lab-operator) with role `viewer` or `admin` can search the current database locally, even with management HTTPS disabled. Supply an IPv4 or IPv6 address or an aligned CIDR prefix and a limit of 1–100.

```sh
target/debug/radix-server audit-search --database radix.db --address 2001:db8:10::/64 --limit 20 [--nas branch-a] [--offset 100] < data/operator.token
```

The JSON array lists matching grants, newest first. An empty array means no matching observations. Reused addresses can match multiple devices. Never use a search result alone to identify a device or infer connectivity. After a crash, `revoked=true` and `closed=false` can coexist even after peer removal. Recheck the current NAS binding before any retry. A newer Start can close the old accounting binding without a Stop.

For remote access, add a separate TCP listener on an isolated management network and restart. Use a single dedicated operator CA, distinct from device and NAS CAs. Each `/v1` request requires both a directly issued `clientAuth` certificate and a local operator token. Check `ready.management`. Omit this table to disable management HTTPS.

```toml
[management]
bind = ["[::1]:19443"]
ca_file = "operator-ca.pem"
cert_file = "management.pem"
key_file = "management.key"
post_quantum = "preferred"
```

This IPv6 loopback example assumes a `serverAuth` certificate for `radix.test` trusted through `https-ca.pem`. Keep the operator key and token private. Disable shell tracing before running the command.

```sh
printf 'Authorization: Bearer %s\n' "$(cat data/operator.token)" | \
  curl --fail --silent --show-error --http1.1 --noproxy '*' \
    --resolve 'radix.test:19443:[::1]' --cacert https-ca.pem \
    --cert data/operator.pem --key data/operator.key \
    --header @- --header 'Content-Type: application/json' \
    --data '{"address":"2001:db8:10::/64","limit":20}' \
    https://radix.test:19443/v1/audit/search
```

To read one device’s current configuration, keep the same TLS settings, token and headers. Change the path to `/v1/policy/get` and the body to `{"device":"lab-a"}`. An enabled `viewer` or `admin` can read a result such as `{"vlan":10,"policy_version":1}` before the first grant. Unavailable devices or inconsistent revisions return 409.

Only an enabled `admin` can [change or roll back a VLAN](m4.md) over HTTPS. Verify the device ID and current policy version before writing. If the version conflicts, check the current policy before retrying. Rollback restores a previous VLAN under a new version and preserves revocations. Changes apply at the next full authentication. Existing NAS sessions may remain connected.

In multi-branch deployments, pass an optional `"nas_id"` field to `/v1/audit/search` to scope overlapping address space to one NAS, and pass an optional `"offset"` integer (0 to 1000000, default 0) to skip newer matching traces and page through older history (also available as CLI `--offset N` and MCP `audit_search` `offset`). The same exact NAS scope is available in the browser console and through the read-only MCP adapter. On the console Diagnostics page, the **Search traces** address form has an optional **Switch or access point (optional)** field (`nas`). Leave it empty to search every NAS as before. Enter one exact registered NAS ID to list only that NAS's matching grants; the result summary names the NAS, and previous and next pages keep the scope. A malformed NAS ID (empty after trimming is treated as no filter; otherwise anything other than 1 to 64 ASCII letters, digits, `_`, `-` or `.`) returns HTTP 400 with a prompt and no results. The search stays read-only and still requires the diagnostics capability, a valid CSRF token and the console origin. Enabled `viewer` or `admin` operators can inspect per-NAS overrides with `/v1/policy/nas/get`, and an enabled `admin` can create, update or remove them with `/v1/policy/nas/set` and `/v1/policy/nas/clear`. An enabled `admin` can also restore the VLAN of an earlier recorded revision of the same NAS override with `/v1/policy/nas/rollback` (`nas_id`, `device`, `expected_version`, `restore_version`). While an override is active, `expected_version` must be its current revision and `restore_version` an earlier revision. After a clear, pass `expected_version` 0 to re-create the override from any recorded revision. The restored VLAN is always stored under a fresh revision, so grants issued under the restored or any later revision never become valid again. The response returns the restored `vlan` and the new `policy_version`. Restoring the current revision or a later one returns 400; a stale `expected_version`, an unrecorded revision, or a revision recorded only for another NAS returns 409. Each rollback writes a `nas_policy_rolled_back` audit record, and an audit failure rolls the change back.

An enabled `viewer` or `admin` can list the registered NAS devices with the active per-NAS override of one device, together with the most recent override revisions, through the read-only `/v1/policy/nas/list` route. Send `{"device":"lab-a"}` and optionally `"nas"`, a literal case-sensitive NAS ID substring, and `"limit"`, from 1 to 100 (default 100), which bounds both the NAS list and the history. The optional `"history_offset"`, from 0 to 1000000 (default 0), skips that many newer matching revisions so older history pages can be read. The reply has the same fields as the local `nas-policy-list` output except the device ID, which management replies never repeat: `nas_filter`, `nas` (each with `nas_id`, `nas_enabled` and `override`), `truncated`, `history_offset`, `history_truncated` (`true` when older matching revisions exist after this page), and `history` (newest first, each with `nas_id`, `policy_version`, `vlan` and `state` of `active`, `superseded` or `cleared`). A missing device, an empty or malformed `nas`, a `limit` outside 1–100, a negative, fractional, string or out-of-range `history_offset`, `nas_id` or any unknown field returns 400; unknown or disabled tokens return 403. The route never writes, and deployments with more than 100 NAS devices can reach every NAS through a narrower `nas` filter.

The same overrides are available from the local CLI and the browser console. The CLI reads an operator token from redirected stdin:

```sh
radix-server nas-policy-list --database radix.db --device lab-a < viewer.token
radix-server nas-policy-list --database radix.db --device lab-a --nas branch < viewer.token
radix-server nas-policy-get --database radix.db --nas branch-a --device lab-a < viewer.token
radix-server nas-policy-set --database radix.db --nas branch-a --device lab-a --expected-version 0 --vlan 120 < admin.token
radix-server nas-policy-clear --database radix.db --nas branch-a --device lab-a --expected-version 1 < admin.token
radix-server nas-policy-rollback --database radix.db --nas branch-a --device lab-a --expected-version 2 --restore-version 1 < admin.token
```

Pass `--expected-version 0` to create an override. After a clear, creating it again continues from the highest recorded revision. In the browser console, open **Policies** for a device. The **Per-NAS VLAN overrides** panel lists each registered NAS with its override or the device policy it falls back to. Operators with the Change policies permission review and then apply a new override, an update or a clear. The **Per-NAS override history** adds an **Action** column for these operators, with **Review restore** on every revision except the one currently in effect. Restoring uses the same review and one-time confirmation, pins the override revision shown on the page, and records the restored VLAN as a new revision. After a clear, restoring re-creates the override. Each change is checked against the displayed revision and recorded in the audit log.

`nas-policy-list` also returns `history`, up to 100 immutable `nas_policy_history` revisions for the device, newest first. By default these are the 100 most recent revisions. The optional `--history-offset N` (0 to 1000000) skips the `N` newest matching revisions, so revisions older than the newest 100 remain reachable, for example to find a `restore_version` for `nas-policy-rollback`. The reply echoes the offset as `history_offset` and sets `history_truncated` to `true` when older matching revisions exist after the returned page. An offset beyond the end returns an empty `history`. Each revision is marked `active` (currently applied), `superseded` (replaced by a later revision) or `cleared` (the override was cleared while it was active). The optional `--nas SUBSTRING` keeps only NAS IDs that contain that literal, case-sensitive substring, in both the NAS list and the history. Without a filter the NAS list stops at the first 100 registered NAS devices and sets `truncated` to `true`; use a filter to reach any other NAS. `nas_filter` repeats the filter, or `null` when none was given.

The console panel offers the same filter as **Filter NAS by ID**. It lists at most 100 matching NAS devices and shows **Per-NAS override history** below the table, in English and Simplified Chinese, 100 revisions per page. When older revisions exist, **Older revisions** opens the next older page, and **Newer revisions** returns toward the newest page. Both links keep the device and the NAS filter, and a review started from an older history page returns to that page after commit. Filtering only reads; a review started from a filtered view returns to the same filter after commit.

The read-only MCP adapter adds a `nas_policy_inspect` tool with required `device` and `limit` (1 to 100) arguments and optional `nas` substring and `history_offset` (0 to 1000000) arguments. It returns the same `nas`, `truncated`, `nas_filter`, `history_offset`, `history_truncated` and `history` fields as `nas-policy-list`, but never echoes the device ID. It opens the database read-only for each call, accepts only an enabled viewer token in the private token file, like `audit_search`, rejects unknown or duplicate argument names, and cannot change policy.

## Enable the browser console

Configure a dedicated HTTPS listener for managed operator accounts. Use a server certificate valid for the exact hostname operators open in their browsers. The example uses the IPv6 loopback address. For IPv4 use `127.0.0.1:19444`. For dual stack list both listeners. On a separate management network, replace the example hostname and addresses with that network’s values.

```toml
[console]
bind = ["[::1]:19444"]
origins = ["https://radix.test:19444"]
cert_file = "console.pem"
key_file = "console.key"
rp_id = "radix.test"
```

For Passkeys, use one exact HTTPS origin and its DNS hostname as `rp_id`. Omit `rp_id` to use passwords alone. Use the lowercase host, bracket an IPv6 literal and omit `:443` for the default port in each origin. Origins have no path or trailing slash. The `/v1` API remains on `[management]` with its client-certificate and bearer-token authentication.

If you already require TLS approval on a v8 or v9 database, upgrade with the currently approved settings first. Then stage and approve the new dedicated console configuration through the existing TLS approval workflow.

Start the service once to open and upgrade the database. Check `ready.console` for the dedicated listener addresses, then provision the first administrator from a trusted host. Use a password of 15–128 characters. Supply it as a single line from a private file or another trusted standard-input source. Keep it out of command arguments and shell history.

```sh
target/debug/radix-server operator-bootstrap --database radix.db --username admin < data/operator-password
```

Open `https://radix.test:19444/console/` and sign in with the username and password. Select the account name at the top right to open **Operator settings** and confirm the current password to enroll a Passkey. Later sign-ins can use the username and Passkey. In **Operators** (visible to administrators only), an administrator can create separate operators, select `viewer`, `operator` or `admin`, assign individual capabilities, disable an account and reset its password. A new account or administrator reset requires a password change at the next sign-in. A reset revokes that account’s existing Passkeys and sessions. Use **Operator settings** to change your own password or remove an authenticator. The interface supports English, Simplified Chinese, and light, dark or system appearance.

Console timestamps and filters default to local time. Select **UTC** in **Audit** or a custom access search to switch both. The choice applies across the current tab when browser storage is available. With JavaScript disabled, use UTC. Search URLs always use UTC.

Records are paginated. In **Audit**, select the number of records per page and optionally filter by start and end times. Both endpoint minutes are included. Paging returns to the start of the results and preserves the filters and result window. Apply the filters again to start at page one and see new entries. Returning from a detail restores the source page.

For administrator recovery on the trusted host, use the same password input convention. Recovery replaces the password for an existing managed administrator and revokes its previous Passkeys and sessions.

```sh
target/debug/radix-server operator-recover --database radix.db --username admin < data/operator-password
```

### Token console on management HTTPS

To use the existing operator certificate and token instead, keep `[management]` and configure `[console]` with origins only. The example matches the management listener above.

```toml
[console]
origins = ["https://radix.test:19443"]
```

Restart and check `ready.management`. Make the browser resolve `radix.test` to the management listener and trust the server CA. Install the operator client certificate and its private key in the browser or its platform certificate store, then open `https://radix.test:19443/console/`. A missing or untrusted client certificate can prevent the sign-in page from loading. At **Sign in**, enter the existing local operator token.

If the sign-in form never appears, check server trust, the exact origin and the operator certificate before retrying a token. The [Chrome lab](getting-started.md#test-the-browser-console) limits automatic selection to the test origin, issuer and subject inside a private mount namespace. Keep its generated credentials and policy out of deployed profiles.

An enabled `viewer` can inspect records and search **Diagnostics**. An enabled `admin` can also review and confirm VLAN changes and rollbacks under **Policies**, CSR-bound invitations under **Credentials**, and local device revocation under **Enforcement**. The enrollment listener handles certificate issuance and renewal. The console checks for a valid existing certificate before reviewing and confirming a renewal. If all certificates on an active, unrevoked device have expired, an administrator can explicitly enable recovery re-enrollment in **Credentials** (or via `invite-device --allow-expired`) and let the device redeem the invitation once over `/v1/enroll`. Use **Audit** to check a write after an error or a lost reply before starting a new review. Review confirmations expire after five minutes and are single-use. Copy a newly created invitation token from its result page and deliver it privately to the intended device owner.

The sign-in form refreshes in place after five minutes while visible. When you return to the tab or start signing in, the browser also checks for expiry or a server restart. Your entries stay in the form. If another tab has signed in, you go to the console home. Without JavaScript, submitting an expired form opens a fresh sign-in page. Enter your credentials again there. If a Passkey prompt expires, start a new one. The console never resubmits credentials automatically.

Refreshing the form does not extend a signed-in session. Sign in again after 15 minutes of inactivity, four hours of absolute session age, or a server restart. To disable browser access, remove `[console]` and restart. The `/v1` management API stays available when `[management]` remains configured. Keep the local operator recovery path for outages. Inspect live NAS state and each endpoint address family separately after a revocation. Use the host procedures for Disconnect, TLS approval and backup recovery. See [console workflows and limits](m4.md#browser-console).

## Upgrade and recover

The `database` path is relative to the configuration file unless absolute. Stop writers and take a consistent SQLite backup before upgrading. Include every required legacy NAS in the new configuration. Migration 002 converts single addresses to endpoints. Invalid or ambiguous legacy addresses roll back the migration. Correct the records and retry. Migrations 003 and 004 add EAP-TLS grants, transport evidence and accounting bindings even if TLS is disabled. Migration 005 adds local operators. Migration 006 adds hashed invitations and issuance receipts containing public certificates. Migration 007 records each device’s current policy as the starting point for rollback. Migration 008 adds TLS approvals and audit references. Migration 009 adds operator account and Passkey records. Migration 010 adds managed operator levels and grants while preserving existing access. Startup with required approval can upgrade an existing v8 or v9 database after validating the approved TLS digest. Initialize a new database without requiring approval. Upgrade all readers and writers together. Local operator commands require the current schema. Back up and restrict access to these records.

Keep a separately protected local administrator credential. If both HTTPS listeners are down, use the local revocation command on the host. Follow the [outage rehearsal](m5.md#independent-local-operator) to recover management and verify revocations and policy versions before restoring enrollment. Check backup freshness against independent records.

The [two-link rehearsal](m5.md#separate-management-link) keeps management reachable while enrollment is disconnected. Run it with synthetic credentials only. The namespaces share temporary files, so the test cannot establish credential isolation across hosts.

If reverting the binary, restore a compatible database snapshot and reconcile all later revocations and policy changes before restoring access. Never point an old writer at the upgraded schema.

| Symptom | Check |
| --- | --- |
| No `ready` event | Check TOML field names, enabled NAS secrets, duplicate addresses or fingerprints and TLS files. For `bind_failed`, check that the local address exists and the configured port is free, then restart. |
| `drop` with `unknown_source` or `disabled` | Compare the observed sender with the active source registrations. Restart after edits. |
| `drop` with `storage` | Check directory permissions, free space and SQLite writer contention. Fix the cause, then retry. An uncommitted observation receives no acknowledgment. |
| Signed `Access-Reject` | Expected with the sample. With EAP-TLS enabled inspect the latest redacted decision in `auth_traces`. |

## Isolated container test

Use a disposable Linux runner with access to its local Docker Engine. Install the Rust toolchain, C build tools, `musl-tools` and Python 3. Build natively on x86_64 or ARM64.

```sh
TARGET="$(uname -m)-unknown-linux-musl"
rustup target add "$TARGET"
env "CC_$(printf %s "$TARGET" | tr - _)=musl-gcc" cargo build --release --locked --target "$TARGET" --bin radix-server
python3 tests/measure.py "target/$TARGET/release/radix-server"
python3 tests/container.py "target/$TARGET/release/radix-server"
```

The first test requires GCC, OpenSSL development headers and pkg-config. It measures startup, time from invitation to the first signed acceptance, and process memory through 17 sequential authentications outside Docker. It then samples resident memory and the reported high-water mark while eight separate sessions await their final ACK and after completion. Leave UDP 18120–18121 and TCP 18443 free.

In each `M5 server measurements` line, check `idle_kib`, `after_kib`, `pending_ack_kib` and `completed_kib` in that order. Each sample requires `0 < VmRSS <= VmHWM`. The largest observed `VmHWM` is `max_observed_hwm_kib`. A phase in `hwm_decreases` means its approximate reading fell since the previous sample. Keep the raw values for comparison. These samples cannot establish capacity.

The container test packages only the static program, isolates the network and runs as a non-root user. It checks invalid settings, directory permissions and persistence across restarts. If `::1` is absent, IPv6 and dual-stack binds remain gaps. The test removes the image and temporary data. RouterOS containers and wireless need separate trials.

Use the SQLite backup API for a consistent snapshot and restore to an empty directory first. Check for later revocations, operator privileges and policy changes against independent trusted records. Before reopening the console or enrollment, compare managed operator revisions and capabilities, Passkey registrations, pending invitations and issuance receipts with trusted records kept separately. SQLite integrity checks and matching audit entries can both pass with an extra permission or a missing invitation. The [operator restore test](../tests/operator_console.py) checks these two cases using an in-memory reference. Keep the database and reference private.

In the [isolated startup exercise](m5.md#boot-a-verified-copy-without-dns), verify the configured database path and confirm that only the recovered copy receives new authentication records. Compare **Open bindings** with the NAS inventory. Keep **Online now** unconfirmed until you have independent traffic observations.

For schema v11 and later, compare [device profiles](m5.md#device-profiles-after-restore) by device ID, including name, type and revision. Identical labels can belong to separate devices. Check the ID on the review page before confirming a revocation.

Compare table, index, view and trigger definitions with a trusted reference for the same schema revision. In particular, check `queue_revocation` and the unique index `accounting_active`. A matching version number and current audit rows alone cannot verify either definition. If a copy stops early or the target has a database, `-wal`, `-shm` or `-journal` file, preserve those files together for diagnosis and retry in a fresh private directory. Keep admission closed until the copy and its contents have been verified. The [lab checks](m5.md#schema-and-copy-failures) run in the test harness.

Before reopening admission, compare the `auth_traces` entry in `sqlite_sequence` against an independent record for the intended backup. Check the row count, SQLite storage type and value. The highest remaining trace ID can be lower than the last allocated ID. If the counter differs, keep the copy offline and recover from a verified snapshot. Do not reset it to `MAX(id)`. See the [restore exercise](m5.md#authtrace-ids-after-restore).

Before startup, compare the NAS enabled state and each saved endpoint with a trusted record. Startup rebuilds UDP sources and can hide a backup mismatch. Reconcile the NAS, exact session ID and grant with a fresh independent observation before any control attempt. Keep admission closed if ownership is uncertain. The [restore lab](m5.md#restore-after-session-reuse) uses an in-memory reference that the daemon does not have.

Check [Accounting-On and Accounting-Off history](m5.md#restore-after-nas-accounting-events) against an independent record, including the registered NAS and transport family. Two copies can agree on the revocation queue, open grants and last allocated trace ID while blocking different control requests. If the events differ, keep the copy offline. Discard pre-restore observations and treat a timeout as `unknown` even if a late reply arrives.

A backup can contain every revocation and still accept a retired viewer token. Before starting MCP, verify the reader’s credential digest against a separately protected current record. The test harness rejects its stale copy before creating a destination database. The service cannot determine backup freshness. Keep admission disabled when freshness is uncertain. See [M5](m5.md).

### Native retention and checkpoint backup

Keep `backup`, `checkpoint` and `--restore-to` outputs in private directories (`umask 077`) with no pre-existing destination files or SQLite sidecars (`-wal`, `-shm`, `-journal`). Pass an enabled local administrator token on redirected standard input; viewer tokens are rejected without mutating state.

```sh
umask 077
# Preview bounded retention cleanup, then prune old unreferenced history while keeping active bindings and revocations.
target/debug/radix-server prune-retention --database data/radix.db \
  --trace-max-age-secs 2592000 --address-max-age-secs 2592000 --invitation-max-age-secs 86400 --dry-run < data/admin.token
target/debug/radix-server prune-retention --database data/radix.db \
  --trace-max-age-secs 2592000 --address-max-age-secs 2592000 --invitation-max-age-secs 86400 < data/admin.token

# Create an online WAL backup + checkpoint manifest, or refresh an external freshness checkpoint.
target/debug/radix-server backup --database data/radix.db --output backup/radix-snapshot.db < data/admin.token
target/debug/radix-server checkpoint --database data/radix.db --output backup/latest.checkpoint.json < data/admin.token

# Verify against the externally retained freshness checkpoint before restoring to an empty path.
target/debug/radix-server restore-check --backup backup/radix-snapshot.db \
  --checkpoint backup/latest.checkpoint.json --restore-to recovered/radix.db < data/admin.token

# Record independent post-revocation observations without conflating protocol replies and traffic loss.
target/debug/radix-server record-observation --database data/radix.db \
  --device lab-a --cert cert-id --kind disconnect_reply --outcome ack \
  --transport udp --source lab-nas-v4 < data/admin.token
target/debug/radix-server record-observation --database data/radix.db \
  --device lab-a --cert cert-id --kind endpoint_ipv4_probe --outcome blocked \
  --source probe-v4 < data/admin.token
```

## Optional read-only MCP access

This feature is off by default. On a trusted Unix host, [provision a dedicated viewer token](m6.md#provision-a-dedicated-viewer) in a regular file with mode `0400` or `0600`. Symbolic links are rejected. Have a trusted launcher run the following command from the lab working directory and expose only its standard streams to the client.

```sh
target/debug/radix-server mcp-stdio --database radix.db --token-file data/viewer.token
```

The `audit_search` and `nas_policy_inspect` tools are available. Each call requires the `viewer` role. Administrator tokens are refused. Clients may retain query addresses and results. Withhold database, credential file and shell access from clients. Replacing the token file alone leaves an existing process authorized while its original digest remains valid. After restoring a database, verify the viewer’s current authorization before reconnecting clients. After committing a new digest, confirm that the old process loses access and restart the MCP child with the matching file. Administrators review and apply policy changes separately over HTTPS. Stopping the child leaves the access service running. Unavailable storage returns a generic error. Repeat the query after recovery. MCP cannot read or change the device-wide current policy; `nas_policy_inspect` reports configured per-NAS overrides only.

When disabling a viewer in the lab, check a pending `audit_search` on the existing child as well as a fresh HTTPS search. Expect a generic MCP denial and HTTP 403. After re-enabling the viewer, compare trace IDs and the `closed` and `revoked` fields on both interfaces. A shared address can return several grants. Use the session binding to verify ownership. Neither search proves loss of connectivity.

During [rotation with DNS offline](m6.md#viewer-rotation-during-dns-loss), check the old token on the running reader and the restored copy. When DNS returns, require HTTP 403 for that token and verify the replacement viewer’s prefix history. Repeat after service restart.
