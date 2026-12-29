#!/bin/bash
# Build the patched GhostLock native binary with the Android NDK.
set -euo pipefail
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
NDK_ROOT="${NDK_ROOT:-$HOME/android-ndk/android-ndk-r28b}"
make -C "$REPO/ghostlock-app/src" NDK_ROOT="$NDK_ROOT" ghostlock -j4
cp -f "$REPO/ghostlock-app/build/native/ghostlock" "$REPO/artifacts/ghostlock-select"
echo "Built: $REPO/artifacts/ghostlock-select"
