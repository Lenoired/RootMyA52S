#!/usr/bin/env bash
# Build the native assets staged into the APK:
#   probe, patchinit, propset  (AArch64 PIE executables)
#   defex_unlock.ko            (loadable kernel module for the DVK5 kernel)
#
# Requires an Android-targeting clang and ld.lld (Termux clang works).
set -euo pipefail
cd "$(dirname "$0")"

CC=${CC:-clang}
LD=${LD:-ld.lld}
KRW_DIR=${KRW_DIR:-/data/data/com.a52s.root/files}

CFLAGS=(-O2 -std=gnu11 -fPIE -pie -pthread -Isrc
        -DTARGET_CONFIG_H='"targets/a52s-dvk5/target.h"'
        -DKRW_DIR="\"$KRW_DIR\"")
PROBE_FLAGS=(-DTARGET_ROOT_METHOD=TARGET_ROOT_METHOD_ADDR_LIMIT
             -DUAF_BASE=0x7001ff000ULL)
LIBS=(src/target_profile.c src/su_runtime.c src/addr_limit_route.c
      src/keymaster_device_state.c src/selinux_handoff.c -ldl)

echo "== probe =="
"$CC" "${CFLAGS[@]}" "${PROBE_FLAGS[@]}" kgsl_krw_probe.c endgame.c \
    "${LIBS[@]}" -o probe

echo "== patchinit =="
"$CC" "${CFLAGS[@]}" patchinit.c -o patchinit

echo "== propset =="
"$CC" "${CFLAGS[@]}" propset.c -o propset

echo "== defex_unlock.ko =="
"$CC" -O2 -fno-stack-protector -fno-pic -fno-asynchronous-unwind-tables \
    -fno-unwind-tables -faddrsig -c defex_data.c -o defex_unlock.o
"$LD" -r defex_unlock.o -o defex_unlock.ko
rm -f defex_unlock.o

ls -l probe patchinit propset defex_unlock.ko
