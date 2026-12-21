# Run Radix on loopback

[简体中文](zh-CN/getting-started.md) · [Overview](../README.md)

Use an isolated Linux lab with Git, rustup, a C toolchain for bundled SQLite and the OpenSSL CLI. Run the examples from the repository root. The first build downloads dependencies.

The sample runs the rejection-only UDP service. The optional EAP-TLS lab below creates its own configuration, keys and database.

## Check the build

```sh
cargo run --locked --bin radix-server -- --version
cargo run --locked --bin radix-server -- --self-check
```

The first command prints the binary and core versions. Look for `offline self-check passed` from the second command. It uses synthetic inputs and opens no listeners.

## Start the server

Use a fresh checkout with no existing `radix.toml` or `radix.db`. The [sample](../radix.example.toml) needs IPv4 and IPv6 loopback and free UDP ports 1812 and 1813. For a single address family see [listener configuration](deployment.md#listeners).

```sh
umask 077
cp -n radix.example.toml radix.toml
export RADIX_LAB_SECRET="$(openssl rand -hex 32)"
cargo run --locked --bin radix-server -- --config ./radix.toml
```

Look for a JSON `ready` event on stderr listing both sets of listeners. The database appears beside the configuration file. Press Ctrl+C and check for `stopped` before running the next step.

## Verify a real exchange

Install Python 3 and the FreeRADIUS client tools (`freeradius-utils` on Ubuntu). Run with both loopback families enabled and both ports free.

```sh
cargo build --locked --bin radix-server
python3 tests/m0.py target/debug/radix-server --radclient
```

The test starts its own processes with temporary credentials and a separate database. Expect `Access-Reject` and `Accounting-Response` for each family, then `M0 process checks passed` for each of the three listener configurations. A signed rejection is the expected M0 result.

See [deployment and recovery](deployment.md) for startup errors and [M0 verification](m0.md) for test coverage.

## Test EAP-TLS

On Ubuntu 24.04 install the following lab dependencies. Leave UDP ports 18120–18121 and 18130–18131 free on loopback. The scripts create and delete temporary certificates.

```sh
sudo apt-get install eapoltest openssl libssl-dev pkg-config gcc
cargo build --locked --bin radix-server
python3 tests/m1.py target/debug/radix-server
python3 tests/eapol.py target/debug/radix-server
```

A must authenticate and B must be denied. If the linked OpenSSL lacks `X25519MLKEM768`, the first script reports a gap. Use `--require-hybrid` on a capable build to make this mandatory. See [M1 verification](m1.md) for the socket-free alternative and evidence limits.

## Test VLAN assignment, accounting and RadSec

Use the Linux dependencies above with IPv4 and IPv6 loopback available. Leave UDP ports 18120–18121 and TCP port 18208 free. Each script creates its own enrollment records.

```sh
cargo build --locked --bin radix-server
python3 tests/m2.py target/debug/radix-server
python3 tests/radsec.py target/debug/radix-server
```

The UDP lab checks VLANs 10 and 20, address rotation, late reports and recovery after a failed write. In the RadSec lab, A is the pinned NAS and B is the enrolled device. A must fail device authentication. The lab checks server verification and accounting over the same TLS connection.

For RadSec hybrid offers, use Python linked to OpenSSL 3.5 or later and add `--require-hybrid` to the last command. Older versions report a gap by default. See [M2 verification](m2.md) for evidence limits. RouterOS enforcement and endpoint traffic still require a hardware trial.

## Test local revocation

Reuse the Linux dependencies and both loopback families above. The tests use UDP ports 18120–18121 and TCP ports 18208 and 18644 and create temporary operators and devices in isolated databases.

```sh
cargo build --locked --bin radix-server --example revocation_driver
python3 tests/m3.py target/debug/radix-server
python3 tests/enforcement.py target/debug/radix-server
python3 tests/udp_disconnect.py target/debug/radix-server
python3 tests/radsec_disconnect.py target/debug/radix-server
```

Look for `Duplicate Disconnect and delayed ACK preserved B after session reuse`. The synthetic NAS gives B the old session ID before B’s accounting Start arrives. The test delivers A’s original request twice and checks that the delayed ACK cannot complete a different attempt.

The same test also kills the driver and server after the peer removes A. Expect `Post-removal crash preserved B and separated revocation from closure`. After restart, a fresh observation must stop a retry before B’s Start reaches accounting.

Look for `IPv4 fresh traces denied both A credentials and matched B's VLAN 20 grant.` and the corresponding IPv6 line. The test checks each session owner after each exchange, including the two separate attempts with A’s original and renewed credentials.

The second test uses temporary loopback ports for synthetic UDP and RadSec peers. It checks that B retains its session across restarts, late events, session ID reuse and lost replies. Look for `Synthetic Disconnect: paired loopback UDP`, `Synthetic Disconnect: reused RadSec over loopback TCP` and `Hardware removal and endpoint traffic remain unknown.`

The third test runs the [operator UDP command](m3.md#send-one-udp-disconnect) on IPv4 and IPv6 loopback. Keep UDP ports 18146–18147 free. It tests ACK, NAK, timeout and refusal before dispatch. Expect `IPv4 restart and reassignment preserved B without a second Disconnect` and the same message for IPv6. The [single-stack runner](#verify-each-stack-without-fallback) repeats this test without a fallback route.

The [two-NAS case](m3.md#accounting-events-on-two-nas-devices) in the third test requires both loopback families at once on UDP ports 18146–18147. Expect `Accounting status 7 blocked only lab. Both B bindings survived restart.` and `Accounting status 8 blocked only other. Both B bindings survived restart.` The single-stack runner skips this case.

Check for `IPv4 late UDP ACK and NAK left fresh attempts unknown and B's history intact` and the corresponding IPv6 line. The peer holds two replies across restart. Compare the shared address history before and after the delayed accounting updates.

In the same run, look for `IPv4 B took both UDP slots before timeout and ACK. Restore preserved all three bindings.` and its IPv6 counterpart. In the [pending reply test](m3.md#udp-session-reuse-before-the-reply), B keeps its original session and gains two more. Check that the recovered CLI and MCP viewer each list five grants per shared address, including the two closed grants for A.

Expect `IPv4 Synthetic NAS rejected both queued UDP requests. One NAK lost, one verified.` and the IPv6 counterpart. In the [queued request test](m3.md#udp-session-reuse-before-nas-processing), B takes each session ID before the synthetic peer reads the request. Check that neither retry sends another packet and all three B bindings survive restore.

The fourth test runs the [operator RadSec command](m3.md#send-one-radsec-disconnect) on IPv4 and IPv6 loopback. Leave TCP port 18644 free. It checks reverse Disconnect ACK, NAK, loss, roles and accounting. Expect `RadSec restart refused stream inheritance and preserved both B bindings` after each loopback address. The isolated runner repeats the check with the other address family unreachable.

Also leave UDP ports 18120–18121 available for the [NAS accounting test](m3.md#nas-accounting-changes-before-dispatch). In the fourth test, look for `Accounting-On over udp blocked both pending Disconnects. B retained both grants.` and `Accounting-Off over radsec blocked both pending Disconnects. B retained both grants.` with both `IPv4` and `IPv6` prefixes. Check that neither path sends a new Disconnect and that both B bindings survive the late reports after restart.

For [reports without Class](m3.md#accounting-without-class-before-dispatch), expect `Start without Class over udp blocked both pending Disconnects. B retained both grants.` and `Stop without Class over radsec blocked both pending Disconnects. B retained both grants.` on both families. Verify that B’s report permits both attempts for A and A’s report blocks them even after restore.

The fourth test also kills its own Radix child after the synthetic NAS removes A but before an ACK or Stop. It checks the stale socket, restarts with the original database and presents B’s new ownership before B’s delayed Start. Expect `RadSec daemon crash left the result unknown. Fresh inventory protected B.` The test uses a private temporary directory. No manual socket cleanup is needed.

On each loopback, look for `RadSec timeout and late ACK preserved both B sessions on the surviving stream and after restart` and `RadSec timeout and late NAK preserved both B sessions on the surviving stream and after restart`. The [three-stream test](m3.md#radsec-session-reuse-before-timeout) uses one synthetic NAS. B takes A’s session ID before timeout. Each delayed reply must leave the other request unresolved. After restart, check the obsolete grant, the old observation and both B bindings independently.

After each delayed reply case, expect `RadSec restore protected all three B bindings across delayed Start and late A events`. In the [restored copy](m3.md#radsec-restore-before-the-next-start), check four traces before the Start and five afterward. Both A grants must end closed and revoked.

The test checks permissions, rollback, safe retries and reauthentication over an existing RadSec connection. After a forced restart, both certificates for device A must fail authentication while device B under the same account must succeed. See [how to revoke one device](deployment.md#revoke-one-device) for the command and its limits.

## Test enrollment and rotation

Use the same lab dependencies. Leave TCP port 18443 and UDP ports 18120–18121 free, along with TCP port 18208 for RadSec. The tests create disposable signing keys, invitations and device keys. Do not use production credentials.

```sh
cargo build --locked --bin radix-server
python3 tests/enrollment.py target/debug/radix-server
python3 tests/m3.py target/debug/radix-server
```

Check for `Enrollment, renewal, rollback, retry and revocation passed` on all three stacks, then `Equal serials, issuer retirement, trust rollback and final ACK revocation passed`. Add `--require-hybrid` to the enrollment command with Python linked to OpenSSL 3.5 or later. See [deployment](deployment.md#enroll-and-renew-a-device) and [evidence limits](enrollment.md#evidence-and-gaps).

## Test audit search and policy rollback

Keep both loopback families available with UDP ports 18120–18121 and TCP ports 18208 and 19443 free. The tests create temporary operators, certificates and databases.

```sh
cargo build --locked --bin radix-server
python3 tests/diagnostics.py target/debug/radix-server
python3 tests/management.py target/debug/radix-server
```

The first test checks address reuse and distinguishes the NAS transport from endpoint addresses. The second reads current policy without prior grants, then checks HTTPS credentials, permissions, revision conflicts and VLANs after rollback. Expect `Current policy lookup without grants and after rollback passed`. Add `--require-hybrid` to the management command with Python linked to OpenSSL 3.5 or later. See [lab setup](deployment.md#audit-and-policy-management) and [M4 verification](m4.md).

## Test the browser console

Use the EAP-TLS lab dependencies and both loopback families. Keep UDP 18120–18121 and TCP 18443 and 19443 free. The test creates temporary credentials and databases for the console and related enrollment and authentication checks.

```sh
cargo build --locked --bin radix-server
python3 tests/console.py target/debug/radix-server
```

Expect `Console pages, roles, workflows and recovery passed` for each IPv4, IPv6 and dual-stack listener configuration. To open the console in a browser with your own lab credentials, follow [Enable the browser console](deployment.md#enable-the-browser-console).

To test native client certificate selection, use a disposable Linux runner with Google Chrome, `libnss3-tools`, OpenSSL, `iproute2` and `sudo` for namespace setup. Run as a non-root user with a working Chrome sandbox.

```sh
bash tests/isolated-resolver.sh target/debug/radix-server --browser
```

Expect `IPv6 Chrome mTLS passed. Missing certificate denied. Fresh profile recovered.` The IPv4 run prints the same line with `IPv4`. Chrome opens the sign-in page directly using a temporary profile and a static hostname mapping. A separate HTTPS client checks disabled, viewer and administrator tokens. No revocation is applied. Run the [system DNS test](#verify-each-stack-without-fallback) separately.

For managed operator access, delegated capabilities and record pagination on the separate console listener, run the operator console test after the existing token-based test.

```sh
python3 tests/operator_console.py target/debug/radix-server
```

On each stack, expect `Restore rejected extra audit access and a missing invitation. Operator roles preserved.` The test checks two inconsistent copies before starting the service on a fresh restore. It signs in as a diagnostics-only viewer and an administrator, then checks that a disabled operator cannot sign in.

To try managed operators in a browser, configure the dedicated listener from [Enable the browser console](deployment.md#enable-the-browser-console) and bootstrap a local administrator. Use **Operators** to create separate operators and assign their capabilities. Select your account name and use **Operator settings** to enroll a Passkey with a trusted authenticator.

Start with **Devices needing attention** on **Overview**. Check the reason, suggested action and valid certificate count at the top of a device. Leave retired devices disabled. If all certificates have expired, have an administrator verify the device and reissue a certificate. A previous approval or an unclosed session cannot confirm that the device is online. Times follow the browser unless you select UTC in Audit or a custom access search. Without JavaScript, use UTC.

If an employee has no IP address, select the switch and time in **Overview**. Expand a record to inspect the result. With JavaScript enabled, a custom range with only a start time searches that minute. Select a confirmed device to compare its configured VLAN, granted VLAN and recorded session addresses.

## Test TLS approval

Use the enrollment lab dependencies, both loopback families, Python linked to OpenSSL 3.5 or later and free UDP 18120–18121 and TCP 18208, 18443 and 19443 ports. The test uses temporary databases and credentials.

```sh
cargo build --locked --bin radix-server
python3 tests/tls_approval.py target/debug/radix-server --require-hybrid
```

Expect `TLS roles, audit rollback, retry and RadSec restart policy passed`, `Stale TLS approval backup rejected by harness and managed restart passed` and `Approved issuer replacement, retirement, rollback and persistent revocation passed` on all three stacks. See [how to approve TLS changes](deployment.md#approve-tls-changes). A restart is required for activation.

## Rehearse an upgrade and restore

Use the EAP-TLS lab dependencies and both loopback families with UDP ports 18120–18121 and TCP ports 18443 and 19443 free. The exercise uses temporary directories and synthetic credentials.

```sh
cargo build --locked --bin radix-server
python3 tests/recovery.py target/debug/radix-server
python3 tests/independent_recovery.py target/debug/radix-server
```

Check for `Restart denied both A credentials and authorized B on VLAN 20` on all three stacks. The second exercise revokes through a local administrator while both HTTPS services are down. Expect `Offline revocation, stale restore refusal and authenticated policy rollback passed`. The test checks freshness against an independent record. Endpoint connectivity requires a hardware trial. See [M5](m5.md).

The first exercise also prints `Disabled NAS and missing IPv4 or IPv6 sources rejected before restore`. Run `python3 tests/udp_disconnect.py target/debug/radix-server` with UDP 18146–18147 free for [session recovery](m5.md#restore-after-session-reuse). Expect `stale ownership refused, restored CLI and MCP retained all three B grants` for both loopbacks. The test uses a synthetic peer and starts its own read-only MCP clients.

The same UDP test runs [two-NAS recovery](m5.md#restore-after-nas-accounting-events) with both loopback families enabled. Expect `Status 7 restore rejected two backups. Late NAK ignored. Stop retry closed only A on other.` and `Status 8 restore rejected two backups. Late NAK ignored. Stop retry closed only A on lab.` Verify both B bindings and compare the four CLI and MCP traces. Only the CLI includes the NAS alias.

In the [same restore exercise](m5.md#schema-and-copy-failures), use a temporary filesystem that supports hard links. Expect `Schema drift rejected. Interrupted restore retried without replacing the verified database.` The harness interrupts the copy after one page, checks that no partial database remains and tests three leftover SQLite files separately. It retries with a clean destination and verifies that another restore cannot overwrite it.

In the first exercise, look for `Restore rejected five trace counter changes. B retained the reused session after restart.` The [AuthTrace test](m5.md#authtrace-ids-after-restore) leaves a gap in the trace history. After recovery, B takes over A’s session ID via IPv4. Both operator roles should see B first for the shared addresses and only A for A’s rotated address, even after late IPv6 accounting reports.

For [native Linux measurements](deployment.md#isolated-container-test), expect `Memory regression checks passed. Decreases retained and invalid samples rejected.` before the authentication runs. Then check for one `M5 server measurements` line per stack with `accepts` equal to 17 and `overlap_accepts` equal to 8.

## Test read-only MCP and outage recovery

Use a Unix lab host with the management test prerequisites. Keep TCP 19443 and UDP 18120–18121 available on both loopback families.

```sh
cargo build --locked --bin radix-server
python3 tests/operations.py target/debug/radix-server
```

Check for `Read-only MCP, role changes, independent policy approval and outage recovery passed`. Also expect `Recovered MCP viewer rotation, rollback and restart passed` and `Pre-rotation backup refused. Restored MCP reader accepted only the new viewer token.` on each stack. The exercise interrupts its own MCP child and makes a separate reader’s copy unavailable. It checks that authentication and independent management continue and the reader sees the latest revocation after recovery.

Look for `Pending MCP searches rechecked viewer access and returned B after session reuse.` on each stack. The test sends the final newline after the viewer is disabled and expects a generic denial. After access returns, a second search spans a failed accounting write and retry. Check that B appears first and A remains closed and revoked in [both search interfaces](m6.md#pending-searches-during-session-reuse).

## Verify each stack without fallback

Use a disposable Linux runner as a non-root user with sudo. Install iproute2, util-linux, procps, GCC, OpenSSL 3.5 or later with development headers, pkg-config and `/usr/bin/python3` linked to OpenSSL 3.5 or later. The resolver test expects glibc, `/var/run` pointing to `/run`, veth support and permission to create network, mount and PID namespaces. All three scripts drop privileges before running Radix and its clients.

```sh
cargo build --locked --bin radix-server --example revocation_driver
bash tests/isolated-loopback.sh target/debug/radix-server
bash tests/isolated-resolver.sh target/debug/radix-server
bash tests/isolated-recovery.sh target/debug/radix-server
```

The first script checks [loopback](ipv6.md#isolated-loopback) with the other address family unreachable. The second uses the [system resolver](ipv6.md#isolated-system-resolver) across a private virtual link. The DNS peer deliberately drops one reply for each of enrollment, renewal, renewal retry after restart, VLAN change, rollback, console revocation, audit log filtering, address search and RadSec reconnect. Two lookups also time out in each of seven scenarios covering reverse RadSec control, replies after a change of owner, timeout and restart, late accounting reports, UDP control, issuer retirement and startup from backup. Allow about 46 seconds per stack for the 23 DNS timeouts. The script restores DNS after each failure sequence. Expect `Missing records, wrong-family answers and DNS timeouts blocked writes. Recovery passed.` on each stack. The HTTPS client checks a viewer diagnostic search and denied writes, then retries an administrator’s pending confirmation. Expect `Console revocation committed once. B stayed active. Live enforcement unknown.` This checks stored state.

The second script also sets the DNS truncation flag on selected UDP replies. Check the separate UDP and TCP counts for each stack. Every truncated reply must trigger exactly one TCP query to the same peer for the same record type. Expect `Truncated DNS recovered over TCP. Empty and wrong-family TCP answers blocked operations.` A viewer’s VLAN change still returns HTTP 403 after successful resolution. In `DNS SERVFAIL resolver results`, add the error counts for each transport. Expect nine failures per transport. Check for `UDP and TCP DNS SERVFAIL blocked operations. Same-family retry passed.` on each isolated link. The pending revocation must commit once after recovery and return HTTP 409 on replay.

On each stack, check `DNS NXDOMAIN resolver results` for nine `EAI_NONAME` errors on UDP and nine on TCP. In `DNS short TCP frame resolver results`, expect nine failed TCP retries in total. The peer closes one byte before the end of each address. Expect `NXDOMAIN and incomplete TCP replies blocked all nine operations. Same-family recovery passed.`

Check `DNS REFUSED resolver results` for nine failures on each transport per stack. Expect `DNS REFUSED blocked all nine operations on UDP and TCP. Same-family recovery passed.` Verify the pending confirmation commits only once after resolution recovers.

Look for `IPv6 Second outbox insert rolled back after DNS recovery. Fresh review committed once.` and the corresponding IPv4 line. A wrong-family TCP answer prevents submission. After DNS recovery the lab aborts the second outbox insert. Expect HTTP 503, then 409 on replay. Only a fresh review may commit. Check both credentials and B’s active status.

Expect `IPv6 VLAN change and rollback each committed once after DNS and audit recovery.` and the IPv4 counterpart. On each link, confirm a viewer cannot roll back the policy. For both writes, check HTTP 503 on audit failure, one successful retry and HTTP 409 on replay.

The second script generates two device CAs with the same name and different keys. It renews A under the second CA, restarts the server, then repeats the request to simulate a lost response. After revocation it removes and restores trust in the first CA. Expect `Issuer rotation preserved ownership. Retry returned the same certificate. Trust rollback kept A revoked.` B must still authenticate on VLAN 20 and retain its UDP accounting session.

On each isolated link, check for `IPv6 Enrollment and renewal each recovered one receipt after DNS failure.` or the IPv4 equivalent. Both receipt writes first fail with HTTP 503. Verify one receipt per successful retry and identical certificate bytes on replay.

Keep a private executable temporary directory available for the OpenSSL test client. The second script also runs EAP-TLS and accounting over the isolated UDP link. It looks up the exact UTC minute of revocation and compares the histories of A and B by host and prefix after a session ID is reused. Expect `Both A credentials denied. B retained the reused session. Audit history matched after DNS recovery.` Browser certificate selection and endpoint connectivity need separate observations.

The [restart check](ipv6.md#restart-during-a-dns-outage) keeps DNS silent while the first issuer is retired. On each stack expect `DNS outage spanned restart. Stale review denied. MCP and HTTPS agreed on B's session.` The test discards the fresh review for synthetic B.

The same lab resolves `radix.test` for every RadSec connection. The synthetic NAS tries a wrong server name and an unpinned certificate, then uses its pinned credential. DNS failures during reconnect must leave both of B’s bindings open. Expect `RadSec reconnect recovered after DNS failure. Stop closed only B's RadSec binding.` The opposite-family address in the audit result is synthetic accounting data.

For the [reverse request test](m3.md#reverse-radsec-during-dns-loss), leave the original RadSec connection open. The script verifies that new connections cannot resolve the server, a viewer cannot send a request and the admin receives a NAK followed by an ACK on a separate attempt. Expect `RadSec Disconnect used the original stream during DNS loss. B kept its binding.` After DNS recovery, verify in the audit history that only the matching Stop closes A’s first session.

In the [two-stream test](m3.md#radsec-replies-after-a-change-of-owner), look for `IPv6 RadSec ACK and NAK after reuse preserved B through DNS loss and restart.` and its IPv4 counterpart. Compare four records over MCP and HTTPS. Each revoked grant must close before its corresponding reply arrives.

For A’s second session, the [timeout test](m3.md#radsec-timeout-while-dns-is-silent) restarts the service while DNS remains silent. Expect `RadSec timed out during DNS loss. B kept its session and took over A's ID after restart.` on each stack. Compare the three offline records with HTTPS after reconnect. Once B reuses the session ID, both B grants should be open and both A grants closed and revoked. The test then closes B’s two synthetic RadSec sessions.

For [offline history after session reuse](m3.md#offline-history-after-session-reuse), expect `Offline MCP and recovered HTTPS matched four traces. Each Stop closed only its own B grant.` on each stack. The first matching Stop must leave B’s original session and A’s separate UDP session open.

The second script also tests [UDP control across the virtual link](m3.md#udp-disconnect-across-a-single-stack-link). The synthetic NAS binds UDP 3799 inside the client namespace. No host port is needed. Expect `IPv6 UDP Disconnect crossed the veth during DNS loss. Late NAK ignored. B retained the reused session.` and the same line beginning with `IPv4`. Verify that the first recovered HTTPS search lists B’s open grant before A’s closed grant.

On each link, also expect `IPv6 pending MCP search matched HTTPS after UDP session reuse and fresh EAP.` or the corresponding `IPv4` line. The reader starts a prefix query before restart and finishes sending it after the late accounting reports and fresh authentication. Verify that the unstarted grant for B never replaces its active session.

Expect `IPv6 Same-name devices stayed distinct. Restore rejected four profile changes.` and its IPv4 counterpart. Check [the two review pages](m5.md#device-profiles-after-restore) by device ID. Only A should be revoked. Confirm B still receives VLAN 20 after restart.

For the [startup from backup](m5.md#boot-a-verified-copy-without-dns), expect `IPv6 Verified copy booted without DNS. A stayed disabled and B kept its binding.` and the IPv4 counterpart. Check the new decisions in `recovered.db` and confirm the original database still matches the checkpoint.

Look for `IPv6 Pending MCP read denied after rotation. Retired viewer stayed blocked over HTTPS.` and the IPv4 counterpart. The [rotation check](m6.md#viewer-rotation-during-dns-loss) denies the unfinished query, rejects the stale backup and compares the replacement viewer’s results on the live and restored databases.

The third script drops the enrollment link and restarts Radix. An operator on a [separate management link](m5.md#separate-management-link) restores B’s VLAN. Expect `Restart preserved revocation. Invitation replay denied after link recovery.` for IPv4 and IPv6.

## Test virtual VLANs

Use the same disposable Linux environment as above with kernel bridge VLAN filtering and the iproute2 `bridge` command. The script creates an isolated bridge and four endpoint namespaces. It drops privileges before starting Radix, the simulated NAS and all probes.

```sh
cargo build --locked --bin radix-server
bash tests/isolated-vlans.sh target/debug/radix-server
```

A keeps its original TCP connection across IPv6 rotation. Expect `IPv6 rotation preserved one grant through a failed update and a late report.` The synthetic NAS withholds a signed UDP NAK on IPv6 loopback. After the CLI times out the harness kills its own server. Expect `Both devices passed traffic while Radix was offline. Stale observation rejected.`

After restart, the delayed NAK must leave a new attempt unknown. Check both endpoints in `nak` and `ack_only`. Expect `IPv6 UDP ACK verified. A still owns the session and both devices pass traffic.` The harness then removes A from the synthetic inventory. Expect `Synthetic NAS removed A. Accounting still open. Retry suppressed.` Both devices must still pass traffic during `revoked`.

Only the harness removes A from VLAN 10. Follow the `removed`, `stop_failed` and `late` results for both families. New IPv6 probes from A use the rotated address first and then the deprecated original. Only B should reach its resource over existing and new TCP connections and UDP. Expect `Late accounting preserved both B bindings and dual-stack isolation.` Expect `Virtual dual-stack isolation and removal passed. Hardware results remain unknown.` See the [traffic checks](ipv6.md#isolated-virtual-vlans) for the evidence required at each step.

In the [failed Stop exercise](ipv6.md#traffic-after-a-failed-accounting-stop), check five TCP receipts for A and four for B during `ack_only`. A holds one IPv4 connection and two IPv6 connections, one per address. In `removed`, `stop_failed` and `late`, expect zero TCP and UDP receipts for A, four TCP and two UDP receipts for B. The service is offline during `stop_failed`. After restart expect `Stop rollback survived restart. Retry closed only A without another Disconnect.`

The [restore exercise](m5.md#restore-with-live-virtual-traffic) keeps the same bridge and sockets. In `restore_pending` the server is offline. In `restored` it runs from a verified copy. In each phase require zero TCP and UDP receipts for A, four TCP and two UDP receipts for B. Check for `Verified restore closed only B's reused slot. Original flows survived on both stacks.`

Read the [bidirectional UDP counts](ipv6.md#bidirectional-udp) separately from the fresh probes. Expect `ack_only fixed-port UDP receipts A=3 B=2 R10=3 R20=2` and `restored fixed-port UDP receipts A=0 B=2 R10=0 R20=2`. Both resources initiate traffic independently on UDP 18081.

## Check a wired RouterOS pilot record

The checker uses only the Python 3.11+ standard library. It runs offline without contacting devices or changing their configuration. From the repository root, create a private template in a POSIX shell. The subshell refuses to overwrite an existing file.

```sh
mkdir -p data
(umask 077 && set -C && python3 tools/routeros_pilot.py --template > data/pilot.json)
```

Fill in [one run](routeros.md#offline-record-checks) using anonymous numeric aliases for ports, grants and sessions. Keep unknown values as `null`. Exclude private identifiers, credentials and packet captures. Never commit real records.

For each device and family, verify delivery on the same open connection before (`held_before`) and after (`held`) revocation. Check new connections separately in `fresh`. Record the observed `port`, `grant` and `session` under `revocation.target` just before control and `revocation.survivor` afterward, before reauthentication. Expect A and B respectively. Older records without these observations leave A06 and A11 `unknown`. Never fill gaps from the expected result.

After testing traffic, run full EAP-TLS again on both devices. Assign four distinct numeric aliases (1–65535) to the initial and new decision traces in `initial_trace` and `reauth_trace`. Record `full_eap`, the server’s `reauth_decision` and the endpoint’s `reauthenticated` result separately. Expect `reject_revoked` for A and `accept` for B. A `timeout` or missing evidence leaves A06 and A11 `unknown`. Do not copy raw trace IDs.

```sh
python3 tools/routeros_pilot.py < data/pilot.json
```

Exit code `0` means the record is consistent. A contradiction returns `1` even with missing observations. Invalid input returns `2`. A blank template or an incomplete record without contradictions returns `3` with affected results marked `unknown`. Synthetic evidence cannot establish hardware admission. Hardware results require human review.
