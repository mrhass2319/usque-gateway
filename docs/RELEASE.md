# Release Guide

## Required version and artifacts

The root **`VERSION` file is mandatory** and contains one strict semantic version (`MAJOR.MINOR.PATCH`, for example `0.1.0` or `0.2.0`). It must be a regular text file, not a symlink. Release tags use `v<VERSION>`.

| Target | Architecture | C library |
| --- | --- | --- |
| `x86_64-unknown-linux-musl` | x86_64 | MUSL |
| `aarch64-unknown-linux-musl` | ARM64 | MUSL |
| `x86_64-unknown-linux-gnu` | x86_64 | glibc |
| `aarch64-unknown-linux-gnu` | ARM64 | glibc |

Each package contains:

- `usque-gateway`
- `usque`
- `application_library`
- `config.example.yaml`
- `README.md`, `LICENSE.md`, `CHANGELOG.md`, and release/security documentation

## Release security model

A release is created only when all of these conditions hold:

1. `VERSION` is valid and greater than the latest released semantic version.
2. The version increase is present in the commit history since the previous release, unless manual `force=true` is used.
3. The exact commit being built is **GitHub-verified as cryptographically signed**.
4. The release runs on `main` in the protected `production` environment.
5. Formatting, Clippy, privileged integration tests, and the publication audit pass.

Unsigned commits, version downgrades, malformed files, and duplicate releases fail closed. A manual dispatch cannot bypass signature verification or overwrite an existing release. `force=true` only bypasses the requirement that `VERSION` changed in the latest commit; it does not bypass any other control.

## Creating a release

1. Create a branch and update `VERSION`, `CHANGELOG.md`, and relevant documentation.
2. Run the complete test and publication checks.
3. Open a pull request and obtain the required code-owner review.
4. Merge with a GitHub-verified signature and linear history.
5. The release workflow builds on the version change. Alternatively, run **Monthly Release → force=true** manually once the signed version commit is on `main`.

Do not create release tags or upload binaries manually. The workflow generates release notes, all four artifacts, and `SHA256SUMS` from the signed source revision.

### Commit signing

Use a protected GPG key that you control, add only its public key to your GitHub account, and enable signing for this repository:

```bash
git config user.signingkey YOUR_KEY_FINGERPRINT
git config commit.gpgsign true
```

Never publish the private key, keyring, passphrase, or signing agent contents. Verify the commit on GitHub before requesting a release; `scripts/next-release-version.py` independently checks `.commit.verification.verified` through the GitHub API.

`CODEOWNERS` assigns repository changes to the designated owner. `main` requires signed commits, linear history, passing CI and CodeQL checks, and code-owner review. The `production` environment is restricted to protected branches.

## Prerequisites for local builds

- Rust 1.92 or newer with all four targets installed.
- Zig available on `PATH` or at `.zig/zig` for local builds.
- `cargo-zigbuild` installed with `cargo install cargo-zigbuild --locked`.

## Build locally without publishing

```bash
cargo test --workspace
scripts/check-publication.sh
scripts/build-release.sh
```

The script writes target archives and `SHA256SUMS` to `dist/`. These artifacts are intentionally ignored by Git and are uploaded only by the protected release workflow. Set `VERSION` explicitly only when reproducing an existing package, not to bypass the release gate.

## Verification

Before publishing:

- Run formatting, Clippy, and all workspace tests on Linux. Network integration tests also require root/CAP_NET_ADMIN privileges. macOS can run host-compatible crate tests, but the full suite and Ubuntu CI require Linux for MASQUE/TUN and socket-mark support.
- Build all four targets from the same source revision.
- Inspect binaries with `file` to confirm architecture and linkage.
- Compare archive checksums after any rebuild or upload.
- Smoke-test `usque-gateway --help` and `usque --help` on compatible Linux hosts.
- Validate `config.example.yaml` through the schema tests.
- Confirm no live configuration, keys, redb state, account identifiers, private addressing, or credentials are staged.
- Verify commit signature and release eligibility before requesting the workflow.
- Verify the Sigstore build-provenance attestation after publication.

## Automation and provenance

`.github/workflows/monthly-release.yml` runs on `main` pushes, manual dispatch, and at **06:17 UTC on the first day of each month**. Scheduled runs are best-effort and can be delayed or disabled by GitHub inactivity rules; use manual dispatch for an urgent release.

`scripts/next-release-version.py` validates `VERSION`, compares semantic versions, checks file-change history and commit signatures, and emits the release plan. It requires Git history and `GH_REPO`; `GH_TOKEN` is required for GitHub API access.

After publication, `actions/attest-build-provenance` creates a Sigstore provenance attestation for all four archives. This provides verifiable evidence linking artifacts to the signed source revision and workflow.

## CodeQL

`.github/workflows/codeql.yml` runs on pushes, pull requests, manual dispatch, and a weekly schedule. Rust analysis uses `build-mode: none`, which invokes `rust-analyzer` for build scripts and macros without requiring a full release build. Findings appear under **Security → Code scanning**.

All workflow actions are pinned to exact commit SHAs. Repository Actions permissions are restricted to `actions`, `github`, `dtolnay`, `Swatinem`, and `mlugg`, with full-SHA pinning required. Update these SHAs deliberately and run `actionlint .github/workflows/*.yml` after workflow changes.

The GitHub wiki is a separate repository. Update source under `wiki/`, then publish it with `scripts/publish-wiki.sh` after the main repository exists.
