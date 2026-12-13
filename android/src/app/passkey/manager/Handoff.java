package app.passkey.manager;

import android.content.ComponentName;
import android.content.Context;
import android.credentials.CredentialManager;
import android.os.SystemClock;

/** An opt-in two-minute check. Only a stage is retained, only in this process. */
final class Handoff {
    enum Stage {
        WAITING("No create request reached this provider yet. If you tried in Brave without Play services, try Vanadium on Android 15 or newer. Check your preferred service in Android settings."),
        OFFERED("Android asked for a provider. We offered a save entry. Android has not opened it yet."),
        OPENED("Android opened our save entry. Waiting for approval."),
        REJECTED("Android opened our entry, but the caller or website request could not be verified. Use Vanadium, Brave Stable or Chrome Stable."),
        NO_PRF("The FileKey request reached us without PRF. That passkey could not decrypt files."),
        VERIFIED("Phone verification passed. Waiting for the vault."),
        FAILED("The request reached the vault but saving failed. Open Passkey Manager and unlock the vault."),
        SAVED("The vault saved the passkey and returned it to Android. Check FileKey to confirm the browser received it.");

        final String message;
        Stage(String value) { message = value; }
    }
    private static long until;
    private static Stage stage;

    static synchronized void start() {
        stage = Stage.WAITING;
        until = SystemClock.elapsedRealtime() + 120_000;
    }
    static synchronized void mark(Stage value) {
        if (SystemClock.elapsedRealtime() < until) stage = value;
    }
    static synchronized String result() {
        if (stage == null) return null;
        String message = SystemClock.elapsedRealtime() < until ? stage.message : "Check expired. Try again within two minutes.";
        stage = null;
        until = 0;
        return message;
    }
    static String enabled(Context c) {
        try {
            CredentialManager cm = c.getSystemService(CredentialManager.class);
            return cm.isEnabledCredentialProviderService(new ComponentName(c, Provider.class))
                    ? "Enabled in Android." : "Disabled in Android. Enable Passkey Manager in settings first.";
        } catch (RuntimeException unsupported) {
            return "Check your Android credential provider settings.";
        }
    }
}
