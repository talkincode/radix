# Security reporting

Radix is an experimental build for isolated labs. There is no production release. EAP-TLS can return a signed acceptance when explicitly configured. Keep the RADIUS/UDP hop isolated. Review [certificate authentication](docs/m1.md) and [deployment limits](docs/deployment.md).

Protect the [local operator token](docs/m3.md#provision-a-lab-operator) and SQLite files with OS permissions. The local CLI assumes a trusted host and database. Direct database writers can change operator permissions. [Enrollment](docs/enrollment.md) loads a dedicated online signing key. Restrict its use to disposable lab credentials. Protect invitation files, approve CSR digests through an independent channel and never share a production root key.

[Management HTTPS](docs/m4.md) requires a dedicated client CA and a separate local token. Keep these keys apart and isolate the listener. The token selects the operator role. A valid client certificate alone grants no API access. Keep audit queries and responses private even though the output omits endpoint addresses and user identities.

Use [local TLS review](docs/deployment.md#approve-tls-changes) only on a trusted host. The CLI loads service keys. The approval digest covers public TLS settings and certificate identities. Protect the NAS secrets, listener configuration, database path and process environment separately. Verify the active version after restart.

Keep the [optional MCP process](docs/m6.md) separate from untrusted host access. A tool caller should receive only the stdio channel. A client with direct filesystem or shell access can bypass the adapter. Use a dedicated viewer token. Audit requests contain addresses and a client may retain both requests and results.

## Report privately

Check the [repository security page](https://github.com/talkincode/radix/security) for a private reporting option. If one is unavailable, ask for a private contact in a general issue without disclosing the vulnerability. Wait for a private channel before sharing details.

Include the affected commit, component, platform, impact and minimal reproduction using synthetic lab data. Separate what you observed from what you suspect. Omit credentials, private keys, real user identities, raw captures, customer configurations and unredacted logs. Never publish sensitive details in issues, pull requests or CI output.
