# Post-quantum migration

**EAP-TLS, [RadSec](m2.md#configure-radsec-in-an-isolated-lab), [enrollment HTTPS](enrollment.md) and [management HTTPS](m4.md) each have a key exchange policy in the public core.** See [configuration](deployment.md#optional-certificate-authentication) and [handler evidence](m1.md#evidence-and-gaps). The default UDP sample has no TLS settings. Track remaining services and issuer rotation in [A12 and A13](roadmap.md#acceptance-scenarios).

## What each handshake protects

| Stage | Connection | What to verify |
| --- | --- | --- |
| M1 | EAP-TLS between the supplicant and Radix | Verify the device certificate and enrollment. Test a complete exchange through a pass-through authenticator. |
| M2 | RadSec between the NAS and Radix | Verify mutual trust and NAS identity. Check the group on the actual connection carrying each request. |
| M3 | Enrollment and renewal over HTTPS | Verify the service identity before redeeming an invitation or submitting a renewal. |
| M4 | Management HTTPS and APIs | Verify the service identity and enforce administrator permissions separately. Apply the same policy to future TLS-based MCP endpoints. |

A switch can forward a hybrid EAP-TLS exchange over ordinary RADIUS/UDP. The UDP hop still has its existing protection. Conversely, a hybrid RadSec connection tells us nothing about the device's EAP-TLS handshake. Neither result establishes protection for application traffic after admission. Keep the RADIUS/UDP wire format unchanged.

## Key exchange policy

Use [rustls with the aws-lc-rs provider](https://docs.rs/rustls/latest/rustls/manual/_04_features/index.html) for the initial implementation. Select groups explicitly and check the provider at startup. The first hybrid group is [X25519MLKEM768](https://www.rfc-editor.org/rfc/rfc10024.html), combining X25519 with [ML-KEM-768](https://csrc.nist.gov/pubs/fips/203/final). Use the library's implementation.

Choose a policy independently for each TLS service before processing the handshake. Apply it consistently across address families. Set `post_quantum` separately under `[eap_tls]`, `[radsec]`, `[enrollment]`, `[management]` and a dedicated `[console]` listener, then restart. Omitting `[eap_tls]` keeps authentication in rejection-only mode. Omitting `[radsec]` disables the RadSec listeners. Omitting `[enrollment]` disables issuance and renewal. HTTPS enrollment requires EAP-TLS. `[management]` serves the machine management API, and the dedicated `[console]` listener serves managed browser sign-in.

| Mode | Peer offers hybrid and classical shares | Classical-only peer |
| --- | --- | --- |
| `preferred` (default) | Prefer hybrid TLS 1.3 | Allow an approved classical group within the service's TLS version policy. Record the classical result. |
| `required` | Accept only hybrid TLS 1.3 | Reject, including TLS 1.2. |
| `disabled` | Select an approved classical group | Allow an approved classical group. |

Reject any exchange without a permitted group. Preserve certificate validation in all modes. Never retry a failed handshake under a weaker policy or switch from RadSec to UDP on failure. If the configured provider cannot implement the selected policy, reject the configuration before readiness or retain the last valid policy on reload.

When tightening policy, stop accepting new work on incompatible persistent connections. Require a fresh handshake. Keep EAP-TLS resumption off initially. Any future resumption must enforce current policy and revocations.

## Local approval

Use the [operator commands](deployment.md#approve-tls-changes) on a trusted host. A viewer or administrator can inspect a proposed configuration. Only an enabled administrator can approve it. The command validates all configured TLS endpoints, opens no listeners and leaves the live process unchanged. A successful approval applies to the next restart. Stop the old process before treating a tighter policy as active. A running connection continues under its original policy until shutdown.

The [version 1 policy](../crates/radix-server/src/tls_policy.rs) comes from the same in-memory credentials and modes used by the TLS endpoints. Each enabled service records its mode, ordered SHA-256 fingerprints of the server chain and ordered client CA fingerprints. Disabled services are null. The policy also binds the enrollment signer and a digest of all enabled RadSec pin assignments. To reproduce the latter, sort by the raw 32-byte pin, concatenate each pin, the one-byte alias length and the ASCII alias, then take SHA-256. The candidate digest covers the compact UTF-8 JSON of the returned `policy` object with recursively sorted keys and no trailing newline.

Review the NAS aliases, addresses, UDP sources, environment, privileges and key file permissions separately. Paths, secrets, listener addresses and EAP timing settings are outside the digest. Review requires trusted host access to the configured files and NAS environment. Do not give operators shell or key access solely to run this command. Someone with control of the filesystem or database can bypass application role checks.

[Schema v8](../crates/radix-store/migrations/008_tls_approvals.sql) stores a version, digest, actor, time and audit reference. Each approval checks the role and expected version inside the write transaction. An unchanged digest or stale version fails. A missing or inconsistent audit record blocks startup. The service compares the validated policy with the latest approval and rechecks that revision in the NAS snapshot transaction. The first approval makes this check mandatory for that database. Restoring earlier trust requires another approval with a higher version. A stale database restore still needs an independent freshness check.

## Certificate migration

Hybrid key exchange protects session establishment. Certificate signatures are a separate migration. Keep existing certificate formats interoperable. Evaluate [ML-DSA](https://csrc.nist.gov/pubs/fips/204/final) later with real supplicants, key stores and issuing software. The first release makes no claim of post-quantum certificate authentication.

At M3, allow an administrator to stage a replacement issuer, distribute trust, renew a test device and verify its new credential before retiring the old issuer. Use distinct issuer IDs even when display names match. Preserve the immutable issuer and serial binding for each credential. Reissuance creates a new record for the same owner and device. Rolling back issuance or trust must preserve revocations and disabled devices.

## Acceptance evidence

For each run record the build, TLS provider version, peer version, service, transport family, policy version and mode, TLS version, negotiated group, signature algorithms and outcome. Keep EAP and RadSec observations separate in the redacted trace. Record a missing observation as unknown. An offered group or a configured preference cannot establish hybrid negotiation. Exclude keys, tickets, raw certificates and packet captures.

- **A12 negotiation.** Exercise each table cell with independent peers. Include a hybrid-only peer against `disabled`, an invalid certificate with a permitted group and a provider missing the required group. Verify that failed handshakes cannot create a grant, consume an invitation or authorize an API call. Verify that an administrator can change modes and a read-only operator cannot. Switch a classical RadSec connection to `required` and verify it cannot carry new requests. Restore the previous policy through independent management and retry with fresh connections.
- **A02 fragmentation.** The hybrid client share alone is [1,216 bytes](https://www.rfc-editor.org/rfc/rfc10024.html#section-4.1). Force [EAP-TLS fragmentation](https://www.rfc-editor.org/rfc/rfc9190.html#section-2.1.9), drop and repeat fragments, bound reassembly and retry after timeout. Expect exactly one grant for a successful exchange. Compare round trips, latency and peak memory against a classical baseline.
- **A08–A11 hardware.** Run IPv4 only, IPv6 only and both forced paths on dual stack. Repeat isolation, address rotation and revocation checks under the selected policies. Record the [RouterOS pilot](routeros.md) separately from software interoperability.
- **A13 issuer rotation.** Test overlapping trust with equal serials from distinct issuers. Reject an unauthorized rotation. Interrupt renewal, restart and retry without duplicate issuance. Retire the old issuer, verify rejection, then roll back trust and confirm revoked credentials remain denied while an unaffected device still works.

[M1 evidence](m1.md#evidence-and-gaps) covers classical EAP-TLS over UDP and hybrid negotiation through the handler. [M2 evidence](m2.md#evidence-and-gaps) separates RadSec results from the inner handshake. The Linux hybrid job requires X25519MLKEM768 for UDP-carried EAP-TLS, RadSec on TCP, HTTPS enrollment and management. [M3 pipe tests](enrollment.md#evidence-and-gaps) cover HTTPS negotiation, issuer rotation and trust rollback. [M4 tests](m4.md#evidence-and-gaps) check operator roles and a separate management mode. [Restart tests](../tests/tls_approval.py) check approval roles, a classical RadSec connection across a restart, required hybrid negotiation and restoration of trust after revocation. Hardware interoperability remains open. Add executable end-to-end tests with each implementation and link the results in the [acceptance matrix](roadmap.md#acceptance-matrix).
