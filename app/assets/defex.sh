#!/system/bin/sh
# defex.sh - disable Samsung DEFEX for the current boot.
#
# Runs as root through the servant.  Self-contained: everything it needs is
# staged by the app into /sdcard/.a52s, so it does not depend on the kit.
#
# The module flips DEFEX's own rules-load state in writable kernel .bss:
#   load_flags = 0, load_rules_late.in_progress = 1
# rules_lookup() then takes its "rules not loaded" permissive branch for
# feature_safeplace_path and feature_ped_exception, so root processes may exec
# binaries that are not on a real system partition (ZArchiver's
# libcoreutils.so, awk, anything under /data).  No rodata, page tables or
# kernel text are touched, so it works on both 4 KB-page and 2 MB-block boots.
#
# ROOT AND su ARE UNAFFECTED; only DEFEX's safeplace/PED enforcement changes.
#
# The verdict comes from the kernel log ("DEFEX OFF ok"), not from insmod.

M=/sdcard/.a52s/defex_unlock.ko

if [ ! -f "$M" ]; then
    echo "RESULT: MISSING"
    echo "$M does not exist"
    exit 1
fi

if [ -d /sys/module/defexoff ]; then
    echo "RESULT: OFF"
    echo "defexoff: already loaded this boot"
    exit 0
fi

dmesg -c >/dev/null 2>&1
OUT=$(insmod "$M" 2>&1)
RC=$?
LOG=$(dmesg 2>/dev/null | grep defexoff)

case "$LOG" in
    *"DEFEX OFF ok"*)
        echo "RESULT: OFF"
        echo "$LOG"
        exit 0
        ;;
esac

echo "RESULT: FAILED"
[ -n "$OUT" ] && echo "$OUT"
[ -n "$LOG" ] && echo "$LOG"
exit 3
