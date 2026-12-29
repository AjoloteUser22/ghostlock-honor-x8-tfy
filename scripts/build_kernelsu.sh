#!/bin/bash
# Build the TFY-adapted kernelsu.ko from this repository.
set -euo pipefail
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BUILD="${TFY_KERNEL_BUILD:-$REPO/kernel/kernel_tfy_build}"
SRC="${TFY_KERNELSU_SRC:-$REPO/kernel/ksunext_tfy/kernel}"
PROTON_CLANG_BIN="${PROTON_CLANG:-$HOME/proton-clang/bin}"
CC="${TFY_CLANG:-$REPO/kernel/tools/tfy-clang}"
export PROTON_CLANG="$PROTON_CLANG_BIN"
make -C "$BUILD" M="$SRC" ARCH=arm64 LLVM_IAS=1 \
  CC="$CC" \
  LD="$PROTON_CLANG_BIN/ld.lld" \
  AR="$PROTON_CLANG_BIN/llvm-ar" \
  NM="$PROTON_CLANG_BIN/llvm-nm" \
  OBJCOPY="$PROTON_CLANG_BIN/llvm-objcopy" \
  OBJDUMP="$PROTON_CLANG_BIN/llvm-objdump" \
  STRIP="$PROTON_CLANG_BIN/llvm-strip" \
  HOSTCC=gcc \
  CONFIG_KSU=m CONFIG_KSU_SYSCALL_TABLE_HOOK=y \
  KSU_VERSION_OVERRIDE=33294 KSU_VERSION_TAG_OVERRIDE=v3.4.0 \
  KBUILD_MODPOST_WARN=1 modules
cp -f "$SRC/kernelsu.ko" "$REPO/artifacts/kernelsu.ko"
echo "Built: $REPO/artifacts/kernelsu.ko"
