# Security Guide

## Security boundaries

Usque Gateway handles privileged network traffic and sensitive identity material. Its security depends on both application controls and the host, network, backup, and operational environment.

Trust boundaries include:

- Browser/CLI to authenticated web API.
- Proxy/portal client to listener authentication.
- TUN/kernel forwarding to selected egress and firewall policy.
- Gateway to Cloudflare and other external tunnel providers.
- Decrypted application state to redb, backups, logs, and administrative tools.
- MITM interception to CA keys, captured payloads, and retained records.

## Identity and sessions

Passwords are hashed with Argon2. Web access is restricted to Admin and Viewer roles; proxy authorization is available to Admin and Proxy User roles, subject to listener configuration and enabled state. Captive portal users and grants are scoped separately.

The UI uses expiring session authentication rather than long-lived bearer-token automation. Protect browser cookies, use TLS for non-loopback listeners, and revoke sessions when roles or access requirements change.

## Encryption at rest

`IdentityStore` uses a host-local master key and AES-256-GCM with random nonces and associated data for protected records. Redb provides transactional persistence. Secret values use zeroization in relevant in-memory paths.

This is not a substitute for host security:

- Restrict `/etc/usque-gateway`, `master.key`, `identity.redb`, and backups to authorized administrators.
- Do not publish or transmit the master key with ordinary application logs.
- Use full-disk encryption and secure key custody where appropriate.
- Plan key rotation and disaster recovery before production use.
- Treat memory dumps, crash reports, and debugging output as potentially sensitive.

## Configuration secrets

Use `SecretRef` environment names and secure objects. Do not put credentials in tracked YAML, documentation, examples, issue reports, screenshots, shell history, release notes, or CI logs.

The publication `.gitignore` excludes live configuration, keys, databases, local toolchains, and release archives. Exclusion alone is not a secret scan; inspect the staged tree before every push.

## TLS and MITM risk

TLS inspection intentionally creates a trusted local CA and can expose plaintext content, credentials, personal data, and session material. Enable it only for authorized users and destinations.

Minimum controls:

- Document authorization and user notice/consent requirements.
- Scope profiles to the smallest required listeners, clients, applications, and destinations.
- Protect CA private keys and generated certificates.
- Set minimal capture sizes, retention, concurrency, and storage quotas.
- Restrict saved responses and modification rules to reviewed use cases.
- Do not disable upstream certificate validation to solve unrelated connectivity issues.
- Provide a tested process for deleting captured data and revoking trust.

## Network policy

Firewall, Mesh, and routing changes can disconnect the host. Preserve rollback and use staged changes. Validate source preservation, NAT, and return routes independently.

Remote policy remains authoritative where applicable. Cloudflare Gateway can block a private-network session before Usque receives application payload; local service health cannot override that decision.

## Reporting vulnerabilities

Use the private reporting process in the repository root `SECURITY.md`. Do not include live credentials, production configuration, packet captures, personal data, or unredacted logs in a report.
