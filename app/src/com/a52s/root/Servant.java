package com.a52s.root;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileReader;
import java.io.FileWriter;
import java.io.IOException;

/**
 * Talks to the root servant.
 *
 * The servant runs as uid 0 in u:r:shell:s0 and reads /data/local/tmp/cmd2,
 * writing stdout to out2 and a completion counter to done.  Those files are
 * mode 0666 and /data/local/tmp is traversable, so an app uid can drive the
 * whole exchange without any shell or binder access.
 *
 * The protocol is: remember `done`, write the command to cmd2, wait for
 * `done` to change, then read out2.  That is exactly what the TUI's rsu_run
 * does when the socket path is unavailable.
 */
final class Servant {

    private static final String TMP = "/data/local/tmp";
    private static final File CMD = new File(TMP, "cmd2");
    private static final File OUT = new File(TMP, "out2");
    private static final File DONE = new File(TMP, "done");

    interface Log {
        void line(String s);
    }

    private Servant() {
    }

    /** True when a servant from *this* boot is actually running. */
    static boolean isUp() {
        if (!CMD.canWrite() || !OUT.canRead() || !DONE.canRead()) return false;

        File rid = new File(TMP, "root_id");
        if (!rid.exists()) return false;

        // /data/local/tmp survives reboots, so the control files can be left
        // over from a previous boot and look exactly like a live servant.
        // The app cannot see root processes or read btime, so use two
        // independent boot-relative signals.
        String now = Servant.bootId();
        String witness = readWitness();
        if (!now.isEmpty() && now.equals(witness)) return true;

        long wroteAt = rid.lastModified();
        if (wroteAt <= 0) return false;
        long bootWall = System.currentTimeMillis() - android.os.SystemClock.elapsedRealtime();
        return wroteAt >= bootWall - 5000;
    }

    /** Record that the servant was started on this boot. */
    static void noteRoot() {
        write(new File(WITNESS), bootId());
    }

    private static final String WITNESS = TMP + "/.a52s_root_boot";

    static String bootId() {
        try {
            BufferedReader r = new BufferedReader(
                    new FileReader("/proc/sys/kernel/random/boot_id"));
            try {
                String s = r.readLine();
                return s == null ? "" : s.trim();
            } finally {
                r.close();
            }
        } catch (Exception e) {
            return "";
        }
    }

    private static String readWitness() {
        try {
            BufferedReader r = new BufferedReader(new FileReader(WITNESS));
            try {
                String s = r.readLine();
                return s == null ? "" : s.trim();
            } finally {
                r.close();
            }
        } catch (IOException e) {
            return "";
        }
    }

    private static void write(File f, String s) {
        try {
            FileWriter w = new FileWriter(f, false);
            try {
                w.write(s);
            } finally {
                w.close();
            }
        } catch (IOException ignored) {
        }
    }

    static boolean suInstalled() {
        return new File("/system_ext/bin/su").canExecute();
    }

    static boolean defexOff() {
        return new File("/sys/module/defexoff").isDirectory();
    }

    /**
     * Run a command as root and return its output.
     *
     * @param cmd    shell command, executed by /system/bin/sh as uid 0
     * @param budgetMs how long to wait for completion
     * @return the servant's stdout, or null on timeout/no servant
     */
    static String run(String cmd, long budgetMs, Log log) throws IOException {
        if (!isUp()) return null;

        // cmd2/done/out2 is one slot. Without this lock two concurrent callers
        // overwrite each other's command and both read the last output. mkdir
        // is the atomic primitive that shell clients use too, so the lock is
        // shared with `su` and `rsu` rather than being app-private.
        //
        // It lives in /data/local/tmp/.rsl because /data/local/tmp itself is
        // 0771 shell:shell and an app uid cannot create entries in it.
        File lockRoot = new File(TMP, ".rsl");
        File lockDir = new File(lockRoot, "busy");
        // No lock root (older servant, wiped /data): run unlocked rather than
        // burning the whole budget on a condition that cannot change.
        boolean locked = false;
        if (lockRoot.isDirectory() && lockRoot.canWrite()) {
            long lockDeadline = System.currentTimeMillis() + budgetMs;
            while (!lockDir.mkdir()) {
                if (System.currentTimeMillis() > lockDeadline) {
                    if (log != null) log.line("  (servant busy: lock timeout)");
                    return null;
                }
                // Steal a lock abandoned by a killed caller.
                long age = System.currentTimeMillis() - lockDir.lastModified();
                if (age > 30000) {
                    //noinspection ResultOfMethodCallIgnored
                    lockDir.delete();
                    continue;
                }
                try {
                    Thread.sleep(10);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    return null;
                }
            }
            locked = true;
        } else if (log != null) {
            log.line("  (no lock root: running unlocked)");
        }

        try {
            String before = readTrim(DONE);
            FileWriter w = new FileWriter(CMD, false);
            try {
                w.write(cmd);
                w.write("\n");
            } finally {
                w.close();
            }
            bump();

            long deadline = System.currentTimeMillis() + budgetMs;
            while (System.currentTimeMillis() < deadline) {
                String now = readTrim(DONE);
                if (!now.isEmpty() && !now.equals(before)) {
                    // The servant updates done after it finishes writing out2.
                    return readAll(OUT);
                }
                try {
                    Thread.sleep(10);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    return null;
                }
            }
            if (log != null) log.line("  (servant did not answer)");
            return null;
        } finally {
            // Only delete the lock if this call created it.
            if (locked) {
                //noinspection ResultOfMethodCallIgnored
                lockDir.delete();
            }
        }
    }

    /**
     * Wake the servant instead of letting it wait for its poll timeout.
     *
     * The shell servant blocks in select() on a FIFO; one byte starts the
     * command in about a millisecond. Opening read-write never blocks when no
     * reader is present, and the poll timeout still covers a failed bump, so
     * every failure here is harmless.
     */
    private static void bump() {
        try {
            File fifo = new File(TMP, ".rs_wait");
            // Do not create it: on an old servant the FIFO may be root-only,
            // and opening a missing path with "rw" would make a regular file.
            if (!fifo.exists()) return;
            java.io.RandomAccessFile f = new java.io.RandomAccessFile(fifo, "rw");
            try {
                // read(2) on the FIFO returns only on a newline; a bare byte
                // would sit there until the servant's poll timeout.
                f.write("x\n".getBytes("UTF-8"));
            } finally {
                f.close();
            }
        } catch (IOException ignored) {
        }
    }

    /** Stream the servant's output to the UI, then return the raw text. */
    static String runLogged(String cmd, long budgetMs, Log log) throws IOException {
        String out = run(cmd, budgetMs, log);
        if (out != null && log != null) {
            for (String line : out.split("\n", -1)) {
                if (!line.isEmpty()) log.line("  " + line);
            }
        }
        return out;
    }

    private static String readTrim(File f) {
        try {
            BufferedReader r = new BufferedReader(new FileReader(f));
            try {
                String s = r.readLine();
                return s == null ? "" : s.trim();
            } finally {
                r.close();
            }
        } catch (IOException e) {
            return "";
        }
    }

    private static String readAll(File f) {
        StringBuilder sb = new StringBuilder();
        try {
            BufferedReader r = new BufferedReader(new FileReader(f));
            try {
                char[] buf = new char[4096];
                int n;
                while ((n = r.read(buf)) > 0) sb.append(buf, 0, n);
            } finally {
                r.close();
            }
        } catch (IOException ignored) {
        }
        return sb.toString();
    }
}
