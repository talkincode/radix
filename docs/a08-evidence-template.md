# A08 IPv6-only evidence template

Copy this template for each run and choose one NAS transport and address family per copy. Follow the [pilot runbook](a08-pilot.md). Use `synthetic` for isolated Linux and virtual NAS rehearsals and `hardware` for observations from a physical NAS. Use `Pass`, `Fail`, `Unknown`, `Not run` or `Not applicable`. An unobserved required result is `Unknown` or `Not run`. A software rehearsal leaves the physical checks open.

Keep raw captures, configuration exports, certificates, endpoint addresses, usernames, session IDs, `Class` values and credentials in the private lab record. Publish only run-scoped aliases, counts, versions, error classes and redacted evidence references. Use the same aliases consistently within a run. Keep the private mapping available to the reviewer.

## Run and isolation

| Item | Observation or evidence reference |
| --- | --- |
| UTC time, operator alias and evidence source (`synthetic` or `hardware`) | |
| Radix Git commit, binary version, architecture and SHA-256 | |
| NAS alias, model, firmware, access service and expected A/B VLANs | |
| NAS link family and transport (`6`/`udp` or `6`/`radsec`) | |
| Management HTTPS, enrollment HTTPS and endpoint traffic families | |
| Evidence that test peers had no usable IPv4 path, no A answer for lab names and no UDP fallback in the RadSec case | |
| Independent management path and production SSH or reachability before, during and after the run | |
| Devices A and B, test port aliases and destination witness aliases | |

## Management, enrollment and admission

| Check | Result | Evidence or observed value |
| --- | --- | --- |
| Management works over IPv6 with certificate and role validation. A viewer cannot write, and an administrator can apply and roll back the test policy. | Not run | |
| Enrollment and renewal succeed over IPv6 with the correct credentials. A mismatched request and renewal without the existing credential fail. | Not run | |
| NAS transport connects using the configured family and only the intended transport. For RadSec record outer TLS version, group, configured mode and peer validation result. | Not run | |
| A and B pass distinct EAP-TLS exchanges and the NAS installs their expected VLANs. Record inner TLS evidence independently of the transport. | Not run | |
| Authenticated Start and Interim-Update preserve the same device, NAS, grant, accounting session and port aliases for both endpoints. | Not run | |

| Device | Port alias | Grant alias | Session alias | NAS-installed VLAN | Start / Interim / Stop evidence |
| --- | --- | --- | --- | --- | --- |
| A (target) | | | | | |
| B (comparison) | | | | | |

## Revocation and enforcement

| Independent observation | Result | Evidence or observed value |
| --- | --- | --- |
| Durable revocation of A, with time and audit reference | Not run | |
| Fresh NAS observation matches A's accounting session, grant and port before dispatch, and B has a distinct live binding | Not run | |
| Authorized Disconnect and validated reply. For RadSec record whether the request and reply used the original authenticated accounting stream. | Not run | `ack` / `nak` / `timeout` / no request |
| NAS removes A and reports Accounting Stop for A's session. B retains its original binding. | Not run | |
| Fresh full EAP-TLS fails for A and succeeds for B. Record separately from cached admission. | Not run | |

Use destination observations for traffic. Record deliveries as `received/sent` or report the held-flow observation and duration. Preserve held flows through the enforcement measurement before reauthentication. If a dual-stack follow-up is performed, repeat the traffic rows for each family. One family alone leaves the dual-stack result open.

| Device | Family | Held / fresh TCP / fresh UDP before Disconnect | Held / fresh TCP / fresh UDP after Disconnect | Witness reference |
| --- | --- | --- | --- | --- |
| A | IPv6 | | | |
| B | IPv6 | | | |

## Recovery and restoration

| Check | Result | Evidence or observed value |
| --- | --- | --- |
| Independent management remains available during enrollment outage. The authorized operator restores policy and a revoked credential stays denied. | Not run | |
| Issuer replacement preserves device ownership. Trust retirement and rollback are checked on fresh connections, and rollback keeps revoked credentials denied. | Not run | |
| Temporary listeners, credentials, captures, routes, address assignments and NAS test objects are removed or restored against the baseline. | Not run | |
| Production management and the original test ports are reachable after restoration. | Not run | |

Record what passed, what failed and what requires another run. An ACK is protocol evidence. Establish enforcement from NAS state and endpoint traffic as separate observations.

For a wired RouterOS run, use the existing [offline record checker](routeros.md#offline-record-checks) with its JSON alias format to validate the overlapping observations. Keep this A08 record for management, TLS, accounting, rollback and the per-transport single-stack verdict. The checker reports separate scenario results and requires both endpoint families for a dual-stack claim.
