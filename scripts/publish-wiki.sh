#!/usr/bin/env bash
set -euo pipefail

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$ROOT"

if [ -z "${GH_REPO:-}" ]; then
  echo "Set GH_REPO to owner/usque-gateway" >&2
  exit 1
fi
if ! git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
  echo "Run this script from the publication repository" >&2
  exit 1
fi

WIKI_DIR="$ROOT/.wiki-repo"
if [ ! -d "$WIKI_DIR/.git" ]; then
  git clone "https://github.com/$GH_REPO.wiki.git" "$WIKI_DIR"
fi

python3 - "$ROOT/wiki" "$WIKI_DIR" <<'PY'
from pathlib import Path
import shutil
import sys

source = Path(sys.argv[1])
destination = Path(sys.argv[2])
for path in destination.iterdir():
    if path.name == ".git":
        continue
    if path.is_dir():
        shutil.rmtree(path)
    else:
        path.unlink()
for item in source.iterdir():
    target = destination / item.name
    if item.is_dir():
        shutil.copytree(item, target)
    else:
        shutil.copy2(item, target)
PY

git -C "$WIKI_DIR" add -A
if git -C "$WIKI_DIR" diff --cached --quiet; then
  echo "Wiki content is already current"
else
  git -C "$WIKI_DIR" commit -m "Update Usque Gateway documentation"
fi
git -C "$WIKI_DIR" push origin HEAD:master
