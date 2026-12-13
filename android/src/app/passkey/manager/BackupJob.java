package app.passkey.manager;

import android.app.job.*;
import android.content.*;
import android.os.CancellationSignal;
import org.json.*;

/** One durable, replaceable signed ciphertext. No key or unlock token enters the job. */
public final class BackupJob extends JobService {
    private static final int JOB = 1;

    private static SharedPreferences queue(Context c) {
        return c.getSharedPreferences("encrypted-backup", MODE_PRIVATE);
    }

    static boolean enabled(Context c) { return queue(c).contains("targets"); }

    static String status(Context c) {
        SharedPreferences p = queue(c);
        if (!enabled(c)) return "Off";
        if (p.contains("failed")) return "On · sync needed";
        if (p.contains("event")) return "On · pending";
        return "On · " + p.getInt("accepted", 0) + " acknowledged";
    }

    // Called after the initial authenticated upload succeeds. Pin the chosen
    // destinations until the user turns this off and approves new ones.
    static synchronized void acknowledge(Context c, JSONArray targets, int accepted, boolean enable) {
        if (!enable && !targets.toString().equals(queue(c).getString("targets", null))) return;
        c.getSystemService(JobScheduler.class).cancel(JOB);
        queue(c).edit().clear().putString("targets", targets.toString())
                .putInt("accepted", accepted).apply();
    }

    static synchronized void disable(Context c) {
        queue(c).edit().clear().apply();
        c.getSystemService(JobScheduler.class).cancel(JOB);
    }

    static synchronized void enqueue(Context c, String event) {
        if (!enabled(c)) return;
        SharedPreferences p = queue(c);
        boolean saved = p.edit().remove("failed").putString("event", event).commit();
        if (event == null || !saved || !schedule(c)) p.edit().putBoolean("failed", true).apply();
    }

    private static boolean schedule(Context c) {
        JobInfo job = new JobInfo.Builder(JOB, new ComponentName(c, BackupJob.class))
                .setRequiredNetworkType(JobInfo.NETWORK_TYPE_ANY).setPersisted(true).build();
        return c.getSystemService(JobScheduler.class).schedule(job) == JobScheduler.RESULT_SUCCESS;
    }

    // Cover process death between persisting a signed event and scheduling it.
    static synchronized void resumePending(Context c) {
        if (enabled(c) && queue(c).contains("event")
                && c.getSystemService(JobScheduler.class).getPendingJob(JOB) == null) {
            try { schedule(c); } catch (RuntimeException unavailable) {
                queue(c).edit().putBoolean("failed", true).apply();
            }
        }
    }

    private CancellationSignal running;
    @Override public boolean onStartJob(JobParameters params) {
        CancellationSignal token = running = new CancellationSignal();
        new Thread(() -> {
            boolean retry = send(token);
            getMainExecutor().execute(() -> {
                if (running != token) return;
                running = null;
                jobFinished(params, retry);
            });
        }).start();
        return true;
    }

    private boolean send(CancellationSignal token) {
        SharedPreferences p = queue(this);
        String event, targets;
        synchronized (BackupJob.class) {
            event = p.getString("event", null);
            targets = p.getString("targets", null);
        }
        if (event == null || targets == null) return false;
        int accepted = 0;
        try {
            accepted = Bridge.publish(this, event, new JSONArray(targets), token);
        } catch (Exception unavailable) { /* Ask Android to retry with backoff. */ }
        synchronized (BackupJob.class) {
            // An older upload cannot acknowledge a new save or reactivate a disabled job.
            if (token.isCanceled() || !event.equals(p.getString("event", null)) || !targets.equals(p.getString("targets", null)))
                return false;
            if (accepted == 0) return true;
            p.edit().remove("event").remove("failed").putInt("accepted", accepted).apply();
            return false;
        }
    }

    @Override public boolean onStopJob(JobParameters params) {
        if (running != null) running.cancel();
        running = null;
        return enabled(this);
    }
}
