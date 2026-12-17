package com.a52s.root;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.app.Service;
import android.content.Intent;
import android.os.Build;
import android.os.IBinder;

/**
 * Keeps the process in the foreground while the exploit runs.
 *
 * The chain takes tens of seconds, and the probe must not be disturbed while
 * it holds a live KGSL use-after-free.  A plain activity is not enough: when
 * the screen turns off the activity is stopped, and Samsung's app freezer
 * (FreecessController) suspends the whole process, so the chain stalls with
 * the engine half-built.  A foreground service marks the process as
 * user-visible work and exempts it from that freeze.
 */
public class WorkService extends Service {

    static final String CHANNEL = "root-work";
    static final int ID = 0x52;

    static final String ACTION_START = "com.a52s.root.START";
    static final String ACTION_STOP = "com.a52s.root.STOP";

    @Override
    public IBinder onBind(Intent intent) {
        return null;
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        if (intent != null && ACTION_STOP.equals(intent.getAction())) {
            stopForeground(true);
            stopSelf();
            return START_NOT_STICKY;
        }
        startForeground(ID, build());
        return START_STICKY;
    }

    private Notification build() {
        NotificationManager nm = getSystemService(NotificationManager.class);
        if (Build.VERSION.SDK_INT >= 26) {
            NotificationChannel ch = new NotificationChannel(
                    CHANNEL, "Root chain", NotificationManager.IMPORTANCE_LOW);
            ch.setShowBadge(false);
            ch.setSound(null, null);
            ch.enableVibration(false);
            nm.createNotificationChannel(ch);
        }

        PendingIntent open = PendingIntent.getActivity(this, 0,
                new Intent(this, MainActivity.class),
                PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);

        Notification.Builder b = Build.VERSION.SDK_INT >= 26
                ? new Notification.Builder(this, CHANNEL)
                : new Notification.Builder(this);
        return b.setContentTitle("A52s root")
                .setContentText("working - keep this running")
                .setSmallIcon(android.R.drawable.stat_sys_download)
                .setOngoing(true)
                .setContentIntent(open)
                .build();
    }
}
