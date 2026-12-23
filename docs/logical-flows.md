# Logical Flows

This page summarizes the five core runtime and operational flows across Radix Core and Radix EE.

## 1. Device Enrollment and Certificate Issuance (M3)

```mermaid
sequenceDiagram
    participant Admin as "Administrator / Operator"
    participant Store as "HQ Radix Store"
    participant Device as "Endpoint Device"
    participant Enroll as "Enrollment HTTPS Listener"

    Admin->>Store: invite-device (device, csr_sha256 or ticket, ttl<=3600s)
    Store-->>Admin: Single-use opaque invitation token (hashed in DB)
    Admin->>Device: Deliver token out-of-band (or QR self-enroll link)
    Device->>Enroll: HTTPS POST CSR + token (IPv6-only, IPv4-only, or dual stack)
    Enroll->>Store: Validate token, expiry, active owner/device & CSR binding
    Enroll->>Enroll: Sign X.509 leaf with issuing intermediate CA
    Enroll->>Store: Commit certificate, fingerprint & issuance receipt atomically
    Enroll-->>Device: Return issued DER leaf certificate (retriable on lost reply)
```

- Private keys are generated on the device (or in the owner browser via WebCrypto) and never leave it.
- Retrying a consumed invitation with the same CSR returns the original committed receipt without re-signing.

## 2. EAP-TLS Authentication and Grant Creation (M1–M2 / v17)

```mermaid
sequenceDiagram
    participant Client as "Supplicant (802.1X)"
    participant NAS as "Switch / RouterOS"
    participant Server as "radix-server"
    participant Store as "SQLite Store (WAL v17)"

    Client->>NAS: EAP-Start / EAP-Identity (outer name ignored)
    NAS->>Server: RADIUS Access-Request (UDP or RadSec)
    Server->>NAS: Access-Challenge (EAP-TLS fragments, X25519MLKEM768)
    Client->>NAS: Client cert + proof-of-possession
    NAS->>Server: Access-Request (complete TLS handshake)
    Server->>Store: policy_snapshot_for_nas(nas_id, issuer_id, serial, fingerprint)
    Store-->>Server: Effective VLAN (nas_device_policies override or device_policies default)
    Server->>Store: admit_checked_over(trace, grant_id, expected_snapshot, transport)
    Store-->>Server: Atomic accept trace + grant committed
    Server-->>NAS: Access-Accept (Tunnel-Private-Group-Id=VLAN, Class=grant_id, MPPE keys)
```

- If a device policy or revocation changes between the preliminary lookup and final `admit_checked_over`, the server discards the pending accept and returns `reject_policy_changed` or `reject_revoked`.

## 3. Revocation and Independent Enforcement Verification (M3 / A06 / A11)

```mermaid
sequenceDiagram
    participant Admin as "Admin / E01 Directory"
    participant Store as "SQLite Store"
    participant Op as "disconnect-session"
    participant NAS as "Target NAS (by nas_id)"
    participant Probe as "Endpoint IPv4/IPv6 Probes"

    Admin->>Store: revoke-device / directory-apply
    Store->>Store: Atomic commit: disabled + certificate_revocations + outbox + audit
    Op->>Store: recheck_revoked_session (exact device, nas, grant, session_token)
    Op->>Op: Match fresh NAS observation & route to [[udp_disconnect]]/[[radsec_disconnect]]
    Op->>NAS: Signed Disconnect-Request (full selectors when required)
    NAS-->>Op: Disconnect-ACK / NAK / timeout (recorded separately)
    Admin->>Store: record-observation (nas_session_removal, ipv4_probe, ipv6_probe)
```

- A `Disconnect-ACK` alone never proves traffic loss. All four observations stay separate, and unrecorded observations export as `unknown`.

## 4. Multi-Branch Roaming and Keyless Fleet Sync (E04 / E07)

```mermaid
sequenceDiagram
    participant HQ as "HQ Hub (radix-ee)"
    participant Branch as "Autonomous Branch (radix-ee)"
    participant Thin as "Thin Branch RouterOS"

    HQ->>HQ: fleet-bundle-export (Ed25519 signed, no keys/invitations/contact PII)
    Branch->>Branch: fleet-bundle-verify (sig, expiry, min_sequence, allowed_sites)
    Branch->>Branch: fleet-bundle-import (monotonic tombstones, atomic audit)
    Note over Branch: Roaming employee authenticates locally even during WAN outage
    Thin->>HQ: Tunneled RADIUS/UDP + 3799 Disconnect (per-NAS VLAN override)
    Branch-->>HQ: Checkpoint report JSON
    HQ->>HQ: site-fleet-reconcile (in_sync / stale_watermark / stale_report / unknown)
```

## 5. High-Availability Fencing and Safe Recovery (M5 / E03)

```mermaid
flowchart LR
    Backup["radix backup + checkpoint.json"] --> Check["restore-check / ha-fence-check"]
    Check -->|"Schema, revocation, event & TLS digests match"| Start["Start radix-ee (optional before_start guard)"]
    Check -->|"Stale watermark or digest mismatch"| Fence["Fail closed (refuse listener bind)"]
```

- Restoring an older backup that lags behind a known revocation or external event watermark is blocked before any listener binds.
