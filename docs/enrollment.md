# M3 enrollment and issuer rotation

**Isolated lab only.** The optional [HTTPS listener](deployment.md#enroll-and-renew-a-device) issues direct client certificates for pre-provisioned devices. The endpoint generates the key and sends a signed request. A local administrator approves the exact request digest for one device. Renewal also proves possession of a current credential for that device. The [revocation path](m3.md) covers all of its issuers.

## Provision a test device

Back up the database. Start the service once to initialize or upgrade it to schema v12. [Provision a local administrator](m3.md#provision-a-lab-operator) and run the host provisioning commands to create an owner and a device with its initial VLAN policy without manual SQL edits.

```sh
umask 077
target/debug/radix-server provision-user --database radix.db --id lab-owner --username lab-owner < data/operator.token
target/debug/radix-server provision-device --database radix.db --id lab-a --user lab-owner --vlan 10 < data/operator.token
```

Alternatively, an enabled browser `admin` can create owners, toggle owner status and provision devices directly in the Console **Devices** page.

Use a dedicated disposable issuing CA and a separate HTTPS server key. Restrict the configuration, private keys, tokens, database, WAL and backups to trusted accounts. Direct access to the database or signing key is privileged. Never load an offline root key into the service. The lab uses an online PEM key, without hardware-backed storage. Clients must trust the server certificate independently and verify its name.

## Authorize a signing request

1. On the endpoint, generate a fresh P-256 key and DER PKCS#10 request as shown in [deployment](deployment.md#enroll-and-renew-a-device). The private key stays on that device.
2. Verify the owner, device and SHA-256 digest of the exact DER request through a trusted channel. Neither the subject nor the source address establishes ownership. Never approve a digest from an unverified request.
3. Use [`invite-device`](../crates/radix-server/src/admin.rs) with an enabled local administrator token on redirected stdin. Redirect stdout to a private file. Success returns 64 lowercase hexadecimal digits and LF. Deliver this invitation only to the intended endpoint. It expires in 1–3600 seconds. A device with any prior certificate normally requires mTLS renewal. When every prior certificate for an active, unrevoked device has strictly expired, an administrator can explicitly authorize recovery re-enrollment with `--allow-expired` (or in the Console **Credentials** page) and redeem it once over `/v1/enroll`.
4. Redeem the invitation over HTTPS. Verify the returned leaf against the intended issuing CA and check that it matches the endpoint key before installing it. Exercise EAP-TLS before retiring any old trust.

The [signer](../crates/radix-server/src/issuer.rs) accepts ECDSA P-256 with SHA-256. It verifies the CSR signature and uses only the public key. The profile sets `CN=Radix Device`, `CA:FALSE`, digital signature and client authentication. Validity ends after 30 days or when the issuing CA expires, whichever comes first. The CA must be current, have critical CA basic constraints and permit certificate signing. Its PEM key must match. Separate each service's private keys.

## HTTPS contract

| Request | Required proof |
| --- | --- |
| `POST /v1/enroll` | No TLS client certificate. Present the invitation and exact approved DER CSR for a device without a previous credential. |
| `POST /v1/renew` | Present a fresh invitation and approved CSR plus a trusted, valid, registered and unrevoked TLS client credential for the same owner and device. |

Use HTTP/1.1 with `Host`, `Authorization: Bearer <invitation>`, `Content-Type: application/pkcs10` and a single `Content-Length`. Send raw DER. The [handler](../crates/radix-server/src/https.rs) allows one request per connection, up to 32 headers, 8192 header bytes and 8192 body bytes. No chunking, compression, upgrade, `Expect` or session resumption. Enrollment has 16 connection slots across its listeners. Handshake, request, queued response and write each have a ten-second timeout. TLS errors can close the connection before HTTP. A redacted `enrollment` event records the response decision, address family, TLS version, negotiated group and mode. It cannot prove receipt or network admission.

| HTTP result | Meaning and recovery |
| --- | --- |
| 200 | The response body is the committed DER leaf with type `application/pkix-cert`. |
| 400 | Check the route, framing, headers and request size. |
| 403 | Check the invitation, exact CSR, signer, current roles, device, owner and renewal credential. Denials do not consume an unused invitation. |
| 503 or lost reply | Resolve the failure and retry the identical request under the same signer while the invitation remains valid. Check the issuance record before replacing an expired invitation. |

## Recovery and trust changes

[Migration 006](../crates/radix-store/migrations/006_enrollment.sql) adds invitation digests and durable issuance receipts. [The transaction](../crates/radix-store/src/enrollment.rs) checks the approving administrator, owner, device, policy and renewal identity before signing. It commits the new immutable certificate binding, fingerprint, public DER receipt and audit event together. A request with the original token, digest, proof and issuer can recover the same bytes until expiry while permissions and credentials remain valid. An issued CSR cannot be signed again through another invitation. A failed CLI output after commit can leave an undisclosed invitation valid until expiry. A new invitation for the same CSR cannot duplicate a committed issuance.

EAP-TLS and HTTPS renewal share the configured client trust bundle. Each issuer ID is the lowercase hexadecimal SHA-256 digest of its DER certificate. [TLS verification](../crates/radix-server/src/tls.rs) checks the direct signature against each candidate. Distinct keys may use the same subject. Duplicate keys, ambiguous signers, mismatched appended roots and intermediate client chains are refused. Only the selected valid issuer can authorize a peer. RadSec keeps its independent single NAS CA.

With [local TLS approval](post-quantum.md#local-approval) enabled, review and approve each changed configuration before restarting, including any rollback.

1. Add the replacement CA to `eap_tls.ca_file` and restart with overlapping trust. Verify existing clients. Distribute any required server trust separately.
2. Switch `enrollment.issuer_file` and `issuer_key_file` together and restart. Renew one device, confirm the new issuer, unchanged owner and VLAN, then migrate the others. A renewal leaves the previous credential valid until expiry, revocation or trust retirement.
3. Remove the old CA and restart. Check that old credentials fail and new credentials still work. To recover, restore the last valid trust and signer files and restart against the current database. A trust rollback must preserve disabled devices and revocations. Avoid restoring an old database to change trust.

Only trusted host administrators should be able to change files and restart the service. The local operator role governs invitations and revocations. It does not grant filesystem permissions. [Management HTTPS](m4.md) covers diagnostics and VLAN changes. Invitation delivery and recovery after losing every valid credential remain open.

## Evidence and gaps

[M3 Linux CI](https://github.com/talkincode/radix/actions/runs/50490200144) passed enrollment and renewal over IPv4, IPv6 and dual-stack loopback, including the separate hybrid negotiation job.

Use the [Linux instructions](getting-started.md#test-enrollment-and-rotation) for loopback. On a host without sockets, build the test drivers and exercise the same HTTPS, EAP and RadSec handlers.

```sh
cargo build --locked --bin radix-server --examples
RADIX_TEST_PIPE=1 python3 tests/enrollment.py target/debug/radix-server --require-hybrid
RADIX_TEST_PIPE=1 python3 tests/m3.py target/debug/examples/packet_driver --cli target/debug/radix-server
```

| Scenario | Pipe evidence | Remaining gap |
| --- | --- | --- |
| A01, A07 | [Enrollment](../tests/enrollment.py) checks signed issuance, EAP authentication, expired invitations, signature failure, mismatched CSR, disabled admin, viewer, wrong device, write rollback, restart replay and revocation. | Off-network bootstrap and independent recovery during an outage |
| A08, A12 | The HTTPS peer verifies service identity and tests all three modes with both synthetic address families. A wrong name or disallowed key exchange cannot complete issuance. | [Isolated DNS tests](ipv6.md#isolated-loopback) cover a lab peer. Off-host DNS, off-network HTTPS and hardware NAS paths remain open |
| A04, A11, A13 | [Renewal](../tests/enrollment.py) changes issuer while preserving ownership. [Rotation](../tests/m3.py) tests identical issuer names and serials, trust retirement, restoration, final ACK denial and restart after revocation. [Approval](../tests/tls_approval.py) checks authorized rotation and denied changes. | Actual NAS removal and existing and new traffic for both families |

A separate disposable Linux 7.3.4+ aarch64 guest ran the musl server on IPv4 loopback with a temporary Rust client. It received a signed UDP rejection and accounting acknowledgment, enrolled and renewed over HTTPS, recovered byte-identical results on retry and received HTTP 403 after device revocation. The five HTTPS exchanges negotiated TLS 1.3 X25519MLKEM768 in preferred mode. This smoke check did not run the full Linux suite or test IPv6. Use the checked-in [HTTPS suite](../tests/enrollment.py) to repeat the flow on a dual-stack Linux host.

The synthetic tests used Rust 1.91.0, rustls 0.23.49, aws-lc-rs 1.18.1 and OpenSSL 3.5.10 and 4.1.1. A09 isolation and A11 live revocation remain unknown. Use the [hardware plan](routeros.md) to collect independent evidence.
