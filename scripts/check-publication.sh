#!/usr/bin/env bash
set -euo pipefail

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$ROOT"

if ! git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
  echo "Initialize the publication Git repository first" >&2
  exit 1
fi

git diff --check
git diff --cached --check

git ls-files -co --exclude-standard -z | python3 -c '
import pathlib
import sys

forbidden_names = {
    "config.yaml", "gateway.env", "master.key", "identity.redb",
    ".env", ".DS_Store",
}
forbidden_suffixes = (".redb", ".redb.lock", ".p12", ".pfx", ".ovpn", ".log")
token_prefixes = (b"cf" b"at_", b"cf" b"ut_", b"cf" b"k_", b"cf" b"oat_")
problems = []
raw = sys.stdin.buffer.read()
for name in raw.decode().split("\0"):
    if not name:
        continue
    path = pathlib.Path(name)
    if path.name in forbidden_names or name.endswith(forbidden_suffixes):
        problems.append(f"production or local state is publishable: {name}")
        continue
    if any(part in {".cargo-home", ".rustup-home", ".zig", "target", "dist"} for part in path.parts):
        problems.append(f"local build state is publishable: {name}")
        continue
    if any(part.startswith(".cross-") for part in path.parts):
        problems.append(f"host-specific cross wrapper is publishable: {name}")
        continue
    try:
        contents = path.read_bytes()
    except OSError as error:
        problems.append(f"cannot inspect {name}: {error}")
        continue
    for prefix in token_prefixes:
        if prefix in contents:
            problems.append(f"Cloudflare credential prefix found in {name}")
if problems:
    print("\n".join(problems), file=sys.stderr)
    sys.exit(1)
print("Publication file audit passed")
'
