# Changelog

All notable changes are documented here. Versions follow semantic versioning where practical.

## [Unreleased]

- Added signed, `VERSION`-driven release automation with verified commits, protected production deployment, code-owner controls, and Sigstore build provenance.
- Added Rust CodeQL analysis and exact-SHA-pinned GitHub Actions with an explicit action-owner allow-list.

## [0.1.0] - 2026-12-27

### Highlights

- Modular supervisor with dependency-aware service lifecycle, reconciliation, health, uptime, CPU, memory, and OpenRC subsystem aliases.
- HTTP/CONNECT, SOCKS4/4a, SOCKS5/UDP, Shadowsocks, transparent gateway, and Cloudflare Mesh ingress.
- MASQUE, WireGuard, and OpenVPN egress pools with ordered policy routing and diagnostics.
- Independent encrypted DNS forwarding and service statistics.
- RBAC for Admin, Proxy User, and Viewer roles with session-based web access.
- Global, listener-local, and captive-portal credentials with multiple portal definitions and listener assignments.
- Encrypted redb persistence for configuration, secrets, sessions, objects, application assets, and flow records.
- Thirty-day standard flow retention and independently scoped MITM retention/quota controls.
- Optional independent MITM profiles for authorized inspection, modification, saved responses, and bounded capture.
- Authenticated web UI and `usque` CLI with service resources, policy reorder/enable controls, logs, and application/client Insights.
- Cloudflare application definitions and matching application icon support.
- OpenRC and hardened systemd packaging.
- Four Linux release targets covering MUSL/glibc on x86_64 and AArch64.

### Publication

- Initial public source publication with a sanitized configuration example.
- Commercial README, in-depth architecture/code map, operations/security/release guides, product and operations briefs, contributor policy, and GitHub wiki source.
