#!/system/bin/sh
# install-su.sh - publish `su` into PATH so apps can use root.
#
# Runs as root through the servant.  Self-contained: the su client and the
# event-driven servant binaries are staged by the app into /sdcard/.a52s.
#
# Why a bind mount: overlayfs is compiled into this Samsung kernel but
# mount(2) returns EINVAL for every configuration, and / is dm-verity
# read-only (remount rw -> EIO).  A bind mount is the only working way to
# add a file to a PATH directory without touching the verified image.
#
# /system_ext/bin is chosen because it is in the app PATH (ahead of
# /system/bin), it holds only a few rarely-used diag helpers, so shadowing
# it is harmless, and it is a directory so it can be mounted over.
#
# Runtime only: a reboot clears the mount, like the rest of this root.

K=/sdcard/.a52s
SRC=/system_ext/bin
STAGE=/data/local/xbin2

say() { echo "$@"; }

# Stage the event-driven servant/client into /data/local/tmp so the servant
# can later hand off from the polling loop to the socket path.
for b in suc rootserv; do
    [ -f "$K/$b" ] || continue
    cat "$K/$b" > "/data/local/tmp/$b.staging" 2>/dev/null
    chmod 755 "/data/local/tmp/$b.staging" 2>/dev/null
    chown 0:0 "/data/local/tmp/$b.staging" 2>/dev/null
    nz=$(tr -d '\0' < "/data/local/tmp/$b.staging" 2>/dev/null | wc -c)
    if [ "${nz:-0}" -gt 0 ] && mv -f "/data/local/tmp/$b.staging" "/data/local/tmp/$b" 2>/dev/null; then
        say "staged $b"
    else
        rm -f "/data/local/tmp/$b.staging" 2>/dev/null
    fi
done

[ -f "$K/su" ] || { echo "RESULT: NO_SU"; echo "missing $K/su"; exit 1; }

if mountpoint -q "$SRC" 2>/dev/null; then
    umount "$SRC"
    say "umount_rc=$?"
fi

rm -rf "$STAGE"
mkdir -p "$STAGE"
cp -a "$SRC"/. "$STAGE"/ 2>/dev/null

# cat, not cp: copying across FUSE -> ext4 with toybox can zero-fill.
cat "$K/su" > "$STAGE/su"
chmod 755 "$STAGE/su"
chown 0:0 "$STAGE/su"

if [ ! -s "$STAGE/su" ]; then
    echo "RESULT: EMPTY_SU"
    exit 1
fi

say "staged=$(ls "$STAGE" | wc -l) files"

mount --bind "$STAGE" "$SRC"
say "mount_rc=$?"

if [ ! -x "$SRC/su" ]; then
    echo "RESULT: MOUNT_FAILED"
    exit 1
fi

echo "RESULT: INSTALLED"
ls -l "$SRC/su"
