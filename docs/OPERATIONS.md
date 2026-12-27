# Operations Guide

## Installation

Choose the release target that matches the host architecture and C library. Verify the archive against `SHA256SUMS`, then install `usque-gateway`, `usque`, and `application_library` in `/usr/local/bin`.

Use `config.example.yaml` as a bootstrap example. The live configuration normally resides at `/etc/usque-gateway/config.yaml` for initial migration; subsequent active configuration is stored encrypted in `identity.redb` in the same directory.

```bash
sudo install -d -m 0700 /etc/usque-gateway
sudo install -m 0600 config.example.yaml /etc/usque-gateway/config.yaml
usque-gateway --config /etc/usque-gateway/config.yaml --validate
```

Do not copy production configuration into a source checkout or issue report.

## Supervisor model

The daemon registers services with explicit dependencies and a shared `RuntimeContext`. Each service has desired state, configured state, health, retry state, uptime, and resource counters.

```bash
usque-gateway service list
usque-gateway service status dns
usque-gateway service stop dns
usque-gateway service start dns
usque-gateway service restart dns
```

The preferred API/CLI route for routine changes is `usque`, which authenticates to the web API:

```bash
export USQUE_ADMIN_PASSWORD='read-from-a-secret-manager'
usque status
usque services --json
usque diagnostics
usque logs
```

## OpenRC

`packaging/install-openrc.sh` installs:

- `usque-supervisor`: the only process-owning daemon.
- Individual `usque-*` subsystem aliases: invoke lifecycle commands through the supervisor socket.
- `usque-gateway`: compatibility alias for the supervisor.

```bash
sudo packaging/install-openrc.sh
sudo rc-service usque-supervisor start
sudo rc-service usque-masque restart
sudo rc-service usque-web-gui status
```

Do not point subsystem aliases at new daemon processes. That bypasses dependency management and can duplicate TUN devices, routes, and firewall rules.

## systemd

Create the `usque-gateway` service account, review paths and capabilities in `packaging/usque-gateway.service`, then install and enable it. The supplied unit intentionally grants only `CAP_NET_ADMIN` and `CAP_NET_BIND_SERVICE`, uses filesystem restrictions, and writes only to the configuration directory.

Some deployments need additional permissions for nftables/iptables, TUN, or external VPN tooling. Add only what the enabled features require and document why.

## Configuration lifecycle

1. API authentication and RBAC checks.
2. Candidate validation, including cross-references and required secrets.
3. Scoped policy, registry, and subsystem reconciliation.
4. Atomic encrypted revision commit to redb.
5. Rollback attempt if reconciliation or persistence fails.

The legacy YAML file is not a live second configuration authority after migration. Backup and revision tooling must include redb state.

## Service inventory

| Service | Function | Typical dependency |
| --- | --- | --- |
| `flow-store` | Encrypted flow persistence and batching | None |
| `mesh-ingress` | Mesh TUN and local forwarding | None |
| `masque` | Cloudflare MASQUE tunnel pool | `mesh-ingress` |
| `telemetry` | Host/tunnel reports | `masque` |
| `dex` | Connectivity and diagnostics | `masque` |
| `wireguard` | WireGuard exits | None |
| `openvpn` | OpenVPN exits | None |
| `gateway-tun` | Transparent forwarding | Enabled exit profiles where used |
| `proxy-ingress` | Proxy and portal listeners | Enabled exits where used |
| `dns` | DNS forwarding and listeners | None |
| `web-gui` | Authenticated control plane | None |
| `mitm-profile:<id>` | Independent inspection profile | Profile-specific registry/config |

## Networking checks

For connectivity incidents, separate these stages:

1. Interface and route selection.
2. ICMP reachability.
3. TCP handshake.
4. Application payload in both directions.
5. TLS/certificate and HTTP response.
6. Local and remote policy decisions.

A successful handshake does not prove payload forwarding. Capture on both sides of a gateway before changing MTU, NAT, or certificates. Cloudflare Gateway rules can block traffic before it reaches the Usque Mesh TUN, so inspect remote policy as well as local policy.

## Backup and restore

Protect and back up the complete configuration directory, especially:

- `identity.redb`
- `master.key`
- bootstrap configuration required for compatibility
- any externally managed VPN configuration required by enabled profiles

The database and master key must be protected as a single sensitive backup set. Test restore on an isolated system and validate configuration before opening listeners.

## Upgrade and rollback

- Preserve the previous binary, package checksum, configuration revision, and encrypted state.
- Stop the supervisor for a full binary replacement; use subsystem reloads for ordinary configuration changes.
- Validate before starting the new binary.
- Check every enabled data path and service status after upgrade.
- If rolling back, also verify that new configuration fields remain compatible with the older schema. Restore the previous configuration revision when needed.

## Logging and diagnostics

Use `usque diagnostics`, `usque dex`, service status, application logs, flow history, and packet capture appropriate to the failure. Logs may contain network identifiers and user activity; apply retention and access controls.

For resource issues, inspect per-service CPU/RSS and subsystem counters such as active flows, cached flows, tunnel count, forwarded DNS queries, write errors, and active API requests.
