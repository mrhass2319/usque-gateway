#!/usr/bin/env bash
set -euo pipefail

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$ROOT"

CARGO=${CARGO:-cargo}
VERSION=${VERSION:-$("$CARGO" metadata --no-deps --locked --format-version 1 | python3 -c 'import json, sys; print(json.load(sys.stdin)["packages"][0]["version"])')}
DIST=${DIST:-$ROOT/dist}

if command -v zig >/dev/null 2>&1; then
  ZIG_BIN=$(command -v zig)
elif [ -x "$ROOT/.zig/zig" ]; then
  ZIG_BIN=$ROOT/.zig/zig
else
  echo "Zig is required (on PATH or .zig/zig)" >&2
  exit 1
fi
export PATH="$(dirname "$ZIG_BIN"):$PATH"

TARGETS=(
  x86_64-unknown-linux-musl
  aarch64-unknown-linux-musl
  x86_64-unknown-linux-gnu
  aarch64-unknown-linux-gnu
)

mkdir -p "$DIST"
rm -f "$DIST/SHA256SUMS"

for TARGET in "${TARGETS[@]}"; do
  echo "==> Building $TARGET"
  if [[ "$TARGET" == "aarch64-unknown-linux-musl" ]]; then
    RUSTFLAGS="${RUSTFLAGS:+$RUSTFLAGS }-C link-self-contained=no" \
      "$CARGO" zigbuild --workspace --locked --release --target "$TARGET"
  else
    "$CARGO" zigbuild --workspace --locked --release --target "$TARGET"
  fi

  PACKAGE="usque-gateway-v$VERSION-$TARGET"
  PACKAGE_DIR="$DIST/$PACKAGE"
  rm -rf "$PACKAGE_DIR"
  mkdir -p "$PACKAGE_DIR"

  for BINARY in usque-gateway usque application_library; do
    install -m 0755 "$ROOT/target/$TARGET/release/$BINARY" "$PACKAGE_DIR/$BINARY"
  done
  install -m 0644 README.md LICENSE.md CHANGELOG.md config.example.yaml "$PACKAGE_DIR/"
  install -d -m 0755 "$PACKAGE_DIR/docs" "$PACKAGE_DIR/packaging"
  install -m 0644 docs/OPERATIONS.md docs/SECURITY.md docs/RELEASE.md "$PACKAGE_DIR/docs/"
  install -m 0644 packaging/usque-gateway.service "$PACKAGE_DIR/packaging/"
  install -m 0755 packaging/install-openrc.sh packaging/openrc-service.sh packaging/usque-supervisor.openrc packaging/usque-gateway-alias.openrc "$PACKAGE_DIR/packaging/"

  tar -C "$DIST" -czf "$DIST/$PACKAGE.tar.gz" "$PACKAGE"
  rm -rf "$PACKAGE_DIR"
done

python3 - "$DIST" <<'PY'
from hashlib import sha256
from pathlib import Path
import sys

root = Path(sys.argv[1])
lines = []
for archive in sorted(root.glob("*.tar.gz")):
    lines.append(f"{sha256(archive.read_bytes()).hexdigest()}  {archive.name}")
(root / "SHA256SUMS").write_text("\n".join(lines) + "\n")
print(f"Created {len(lines)} release archives in {root}")
PY
