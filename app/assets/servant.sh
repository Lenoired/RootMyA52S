#!/system/bin/sh
# rootserv.sh v5 - root command servant.
#
# Runs as root, started by init via the patched snapuserd_proxy slot.
#
# While Samsung DEFEX is active, uid 0 cannot exec a binary from any writable
# path (it dies with a "safeplace violation"), so on those boots this script
# *is* the servant and has to stay cheap.  When /sys/module/defexoff appears it
# hands off to /data/local/tmp/rootserv, which serves su.sock + inotify and
# forks one worker per client (faster, and concurrent by construction).
#
# v5 fixes three things v4 got wrong while idle and under concurrent load:
#
#   * v4 waited with `read -t N` on a FIFO but only accepted rc 0/142.  A
#     SIGCHLD-interrupted read returns 2, so the first child that exited made
#     v4 "repair" the FIFO, abandon the fast path, and fork /system/bin/sleep
#     on every single tick for the rest of the boot.  That is the CPU burn.
#     rc 2 now just means "re-check cmd2" and the FIFO is left alone.
#   * v4 polled a 0.2s/1s/2s ladder, so a command could sit up to 2s waiting.
#     Clients now bump the FIFO after writing cmd2 and the read has a short
#     safety timeout, so work starts in about a millisecond.
#   * v4 chmodded three files after every command (3 forks per command) and
#     its single cmd2/done/out2 slot let concurrent callers overwrite each
#     other and read the wrong output.  Modes are set once at startup, and
#     clients serialize the exchange with an atomic mkdir lock.

D=/data/local/tmp
WAIT_FIFO="$D/.rs_wait"
LOCKROOT="$D/.rsl"

id > "$D/root_id" 2>&1
getenforce >> "$D/root_id" 2>&1
cat /proc/self/attr/current >> "$D/root_id" 2>&1

rm -f "$D/su.sock" "$WAIT_FIFO" 2>/dev/null
: > "$D/cmd2"
: > "$D/out2"
echo 0 > "$D/done"
# /data/local/tmp is 0771 shell:shell, so Termux and app uids cannot create
# entries in it.  Clients take their lock in this 0777 subdirectory instead.
mkdir -p "$LOCKROOT" 2>/dev/null
chmod 777 "$LOCKROOT" 2>/dev/null
rm -rf "$LOCKROOT/busy" 2>/dev/null
chmod 666 "$D/root_id" "$D/cmd2" "$D/out2" "$D/done" 2>/dev/null

HAVE_FIFO=0
if /system/bin/mkfifo -m 666 "$WAIT_FIFO" 2>/dev/null && exec 3<>"$WAIT_FIFO" 2>/dev/null; then
  chmod 666 "$WAIT_FIFO" 2>/dev/null
  HAVE_FIFO=1
fi

# Block in select() until a client bumps the FIFO.  Costs no CPU and no forks.
# rc 0 (data), 2 (EINTR) and 142 (timeout) all mean "go look at cmd2"; only a
# real error drops us to forking sleep, so one dead child cannot disable the
# fast path again.
wait_tick() {
  if [ "$HAVE_FIFO" = "1" ]; then
    read -t "$1" _ <&3 2>/dev/null
    case $? in
      0|2|142) return 0 ;;
    esac
    HAVE_FIFO=0
    exec 3<&- 2>/dev/null
    rm -f "$WAIT_FIFO" 2>/dev/null
  fi
  /system/bin/sleep "$1"
}

read_done() {
  local v
  v=$(cat "$D/done" 2>/dev/null)
  case "$v" in ''|*[!0-9]*) v=0 ;; esac
  echo "$v"
}

HANDOFF_TRIED=0
try_handoff() {
  if [ "$HANDOFF_TRIED" = "0" ] && [ -d /sys/module/defexoff ] && [ -x "$D/rootserv" ]; then
    HANDOFF_TRIED=1
    if [ "$HAVE_FIFO" = "1" ]; then
      "$D/rootserv" --preserve-done 3<&-
    else
      "$D/rootserv" --preserve-done
    fi
    n=$(read_done)
  fi
}

n=0
try_handoff

while true; do
  # Re-create the lock root if something wiped it, otherwise every client would
  # quietly fall back to running unlocked.  One stat per loop, negligible.
  if [ ! -d "$LOCKROOT" ]; then
    mkdir -p "$LOCKROOT" 2>/dev/null
    chmod 777 "$LOCKROOT" 2>/dev/null
  fi
  if [ -s "$D/cmd2" ]; then
    # Copy first: a legacy caller (one that does not take the lock) can append
    # to cmd2 while sh is reading it, and sh would then execute a file that
    # changes under it.  The copy costs one fork but makes the read atomic.
    /system/bin/cp "$D/cmd2" "$D/run2"
    : > "$D/cmd2"
    : > "$D/out2"
    if [ "$HAVE_FIFO" = "1" ]; then
      /system/bin/sh "$D/run2" 3<&- >> "$D/out2" 2>&1
    else
      /system/bin/sh "$D/run2" >> "$D/out2" 2>&1
    fi
    n=$((n + 1))
    echo "$n" > "$D/done"
    try_handoff
  else
    # 2s, not 0.1s: every client bumps the FIFO, so the timeout only exists to
    # catch a writer that could not open it.  0.1s woke this process 10x/s for
    # no benefit, which is most of the idle CPU this script used to burn.
    wait_tick 2
  fi
done
