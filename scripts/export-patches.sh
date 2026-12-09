#!/usr/bin/env bash
set -euo pipefail

# Export tracked edits from a local AFK-surf/xnulinux checkout into
# patches/xnulinux/0001-nopac-support.patch and include/pac_rewrite.h.
#
# Usage:
#   ./scripts/export-patches.sh /path/to/xnulinux

XNU_DIR="${1:-}"
if [ -z "$XNU_DIR" ] || [ ! -d "$XNU_DIR/.git" ]; then
  echo "Usage: $0 /path/to/xnulinux-git-checkout" >&2
  exit 2
fi

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"

git -C "$XNU_DIR" diff -- fki-ko/fki_arm64.c xnu-ko/macho.c xnu-ko/xnu_main.c \
  > "$REPO_ROOT/patches/xnulinux/0001-nopac-support.patch"

if [ -f "$XNU_DIR/xnu-ko/pac_rewrite.h" ]; then
  cp "$XNU_DIR/xnu-ko/pac_rewrite.h" "$REPO_ROOT/include/pac_rewrite.h"
fi

echo "Updated:"
echo "  $REPO_ROOT/patches/xnulinux/0001-nopac-support.patch"
echo "  $REPO_ROOT/include/pac_rewrite.h"
echo "Upstream HEAD: $(git -C "$XNU_DIR" rev-parse HEAD)"
