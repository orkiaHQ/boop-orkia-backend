# Security policy

Please report security issues privately to the Orkia maintainers rather than
opening a public issue. Do not include credentials, private repository data,
or production payloads in a report.

The backend must never log GitHub tokens, signing keys, or decrypted secrets.
Changes touching authentication, webhooks, repository authorization, or
credential storage require a focused regression test.
