<div align="center">
  <img src="assets/logo.svg" alt="Usque Gateway" width="112" />

  # Usque Gateway

  **A modular, policy-driven network gateway for secure connectivity, inspection, and control.**

  [![Release](https://img.shields.io/badge/release-latest-f2752e)](https://github.com/mrhass2319/usque-gateway/releases)
  [![CI](https://github.com/mrhass2319/usque-gateway/actions/workflows/ci.yml/badge.svg)](https://github.com/mrhass2319/usque-gateway/actions/workflows/ci.yml)
  [![Rust 1.92+](https://img.shields.io/badge/rust-1.92%2B-blue)](https://www.rust-lang.org/)
  [![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE.md)

  MUSL & glibc · x86_64 & AArch64 · OpenRC & systemd · Encrypted local state
</div>

---

## Overview

Usque Gateway is a Rust network services platform that unifies proxy ingress, transparent routing, Cloudflare Mesh connectivity, encrypted DNS, firewall policy, captive portals, and optional TLS inspection behind one web interface and one supervised runtime.

Its services are isolated behind lifecycle boundaries. Configuration changes reconcile only affected subsystems, while a supervisor tracks dependencies, health, restart state, uptime, CPU, and memory. Configuration, identities, sessions, objects, application definitions, and flow records are persisted in an encrypted redb object store rather than scattered credential files.

> **Security note:** TLS inspection and traffic capture can expose sensitive data. Enable them only for explicitly authorized networks, publish retention limits, protect the gateway host and its backups, and follow applicable law and organizational policy.

## Why Usque Gateway

| Capability | What it provides |
| --- | --- |
| **Modular runtime** | Independently managed MASQUE, Mesh ingress, DNS, proxy, gateway, telemetry, DEX, flow storage, GUI, and MITM profile services |
| **Policy-based routing** | Ordered egress, ingress, and Mesh rules with reusable IP, domain, port, region, listener, and device selectors |
| **Multiple ingress methods** | HTTP/CONNECT, SOCKS4/4a, SOCKS5/UDP, Shadowsocks, transparent gateway, and Mesh forwarding |
| **Identity and access** | Admin, Proxy User, and Viewer roles; session-based web authentication; global, listener-local, and captive-portal users |
| **Encrypted state** | Atomic configuration revisions, encrypted objects and flows, Argon2 password hashes, and AES-256-GCM protected records |
| **Operations** | Web UI, CLI, health state, resource metrics, audit events, live logs, and service-specific reloads |
| **Optional inspection** | Scoped TLS interception, modification rules, saved responses, packet/message capture, quotas, and retention controls |
| **Portable releases** | Static MUSL and glibc builds for x86_64 and ARM64 Linux |

## Architecture at a glance

```mermaid
flowchart LR
  subgraph Access[Access]
    U[Web UI / CLI]
    P[Proxy clients]
    C[Captive portal users]
  end

  subgraph Control[Control plane]
    G[Axum API]
    S[Supervisor]
    D[(Encrypted redb)]
  end

  subgraph Data[Data plane]
    I[Ingress router]
    F[Policy engine]
    M[MASQUE / Mesh]
    W[WireGuard / OpenVPN]
    N[DNS forwarder]
  end

  U --> G --> S
  G <--> D
  P --> I
  C --> I
  I --> F
  F --> M
  F --> W
  F --> N
  S --> I
  S --> M
  S --> N
  I --> D
  M --> D
```

See the [in-depth code map](docs/ARCHITECTURE.md) for request paths, crate boundaries, persistence tables, reload flows, and subsystem ownership.

## Download

[Download the latest release](https://github.com/mrhass2319/usque-gateway/releases/latest) and choose the package for your platform:

| Architecture | C library | Package target | Intended deployment |
| --- | --- | --- | --- |
| x86_64 | MUSL | `x86_64-unknown-linux-musl` | Static, portable Linux deployment |
| ARM64 | MUSL | `aarch64-unknown-linux-musl` | Static ARM64 appliances and containers |
| x86_64 | glibc | `x86_64-unknown-linux-gnu` | Standard x86_64 Linux distributions |
| ARM64 | glibc | `aarch64-unknown-linux-gnu` | ARM64 servers and SBCs with glibc |

Each archive includes `usque-gateway`, the `usque` CLI, `application_library`, a safe example configuration, and release documentation. `SHA256SUMS` covers every archive. Releases are produced only from GitHub-verified commits that increase the required root `VERSION` file, and include Sigstore build-provenance attestations. See the [Release Guide](docs/RELEASE.md) for the protected release process.

## Quick start

### 1. Install a release package

```bash
# Example: static x86_64 MUSL build. Set this to the desired release tag.
VERSION=v0.1.0
TARGET=x86_64-unknown-linux-musl
curl -LO "https://github.com/mrhass2319/usque-gateway/releases/latest/download/usque-gateway-$VERSION-$TARGET.tar.gz"
tar -xzf "usque-gateway-$VERSION-$TARGET.tar.gz"
cd "usque-gateway-$VERSION-$TARGET"

sudo install -m 0755 usque-gateway usque application_library /usr/local/bin/
sudo install -d -m 0700 /etc/usque-gateway
sudo install -m 0600 config.example.yaml /etc/usque-gateway/config.yaml
```

The example starts with external tunnels, transparent forwarding, DNS listeners, and MITM disabled. Edit it for your deployment before exposing any listener. Never reuse real credentials in source-controlled files.

### 2. Validate and run

```bash
usque-gateway --config /etc/usque-gateway/config.yaml --validate

# Required only when no administrator exists yet. Use a protected value.
sudo env USQUE_INITIAL_ADMIN_PASSWORD='replace-with-a-strong-unique-password' \
  usque-gateway --config /etc/usque-gateway/config.yaml
```

The default example binds the web service to `127.0.0.1:8443`. Configure TLS before exposing the UI to another interface. `USQUE_INITIAL_ADMIN_PASSWORD` is required for the first startup when no administrator exists; it creates the initial Admin account and is not printed or stored as plaintext. Use the new Admin credentials to sign in and rotate any bootstrap secret.

### 3. Manage services

```bash
# Read this variable from a protected credential source; do not commit it.
export USQUE_ADMIN_PASSWORD='replace-with-a-strong-password'

usque status
usque services --json
usque-gateway service list
usque-gateway service restart dns
```

## OpenRC and systemd

OpenRC installations use one supervisor process with individual service aliases. The aliases call the supervisor control socket; they do not start duplicate daemons.

```bash
sudo packaging/install-openrc.sh
sudo rc-service usque-supervisor start
sudo rc-service usque-dns restart
```

For systemd, install `packaging/usque-gateway.service` after creating the `usque-gateway` service account. The unit runs with a restricted capability set, filesystem protections, and an explicit writable state path. Review `User=`, paths, and capabilities for your environment before enabling it.

Detailed deployment, backup, rollback, and service instructions are in the [Operations Guide](docs/OPERATIONS.md).

## Web interface

- **Status:** service health, tunnel state, uptime, CPU, memory, and subsystem counters.
- **Users and objects:** RBAC users, proxy credentials, portal users, and encrypted object management.
- **Listener management:** protocol selection, global/local/proxy authentication, captive portal assignment, and listener-specific reloads.
- **Policy routing:** ordered egress, Mesh ingress, and firewall rules with enable switches and reordering.
- **Tunnels:** Cloudflare Mesh, WireGuard, OpenVPN, enrollment, diagnostics, and DEX tests.
- **Logs and Insights:** flow history, application/client aggregation, IANA service labels, application identification, and live application events.
- **DNS:** encrypted upstreams, UDP/TCP/DoT/DoH listeners, and forwarding statistics.
- **MITM profiles:** independently controlled inspection, modification, saved-response, capture, and retention services.

## Security model

- Passwords are hashed with Argon2; web authentication uses expiring sessions, not bearer-token automation.
- Secrets, configuration, objects, and flow records are encrypted with AES-256-GCM using a host-local master key.
- The redb store provides atomic writes and 30-day retention for standard flow records; MITM retention and quotas are configured separately.
- RBAC separates administrative access, proxy usage, and read-only web viewing.
- Secure object references replace arbitrary filesystem credential pickers where supported.

Read the [Security Guide](docs/SECURITY.md) for the threat model, key-handling requirements, capture risks, and production checklist.

## Build from source

Requirements: Rust **1.92 or newer**, Zig for Linux cross-compilation, and `cargo-zigbuild`.

```bash
# Full workspace tests require Linux (TUN/socket-mark support).
cargo test --workspace

rustup target add \
  x86_64-unknown-linux-musl aarch64-unknown-linux-musl \
  x86_64-unknown-linux-gnu aarch64-unknown-linux-gnu
cargo install cargo-zigbuild --locked

scripts/build-release.sh
```

Packages and `SHA256SUMS` are written to `dist/`. See the [Release Guide](docs/RELEASE.md).

## Documentation

| Document | Purpose |
| --- | --- |
| [Architecture and code map](docs/ARCHITECTURE.md) | Crates, modules, request paths, services, persistence, and dependencies |
| [Operations Guide](docs/OPERATIONS.md) | Installation, configuration, lifecycle controls, backup, and recovery |
| [Security Guide](docs/SECURITY.md) | Threat model, identity, encryption, capture, and hardening |
| [Product Brief](docs/briefs/PRODUCT_BRIEF.md) | Vision, users, use cases, scope, and roadmap |
| [Operations Brief](docs/briefs/OPERATIONS_BRIEF.md) | Deployment plan, acceptance criteria, and rollback |
| [Release Guide](docs/RELEASE.md) | Reproducible build matrix, packaging, checksums, and publishing |
| [Agent Guidance](AGENTS.md) | Safe development workflow, invariants, testing, and ownership map |
| [Wiki](https://github.com/mrhass2319/usque-gateway/wiki) | Complete feature and subsystem reference |

## Contributing and support

Read [CONTRIBUTING.md](CONTRIBUTING.md) before opening a pull request. Use the issue templates for bugs and feature requests, and follow the private reporting process in [SECURITY.md](SECURITY.md) for vulnerabilities.

## License

Usque Gateway is available under the [MIT License](LICENSE.md). Third-party dependencies retain their respective licenses.
