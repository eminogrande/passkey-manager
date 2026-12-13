package app.passkey.manager;

import android.content.ComponentName;
import android.content.Context;
import android.credentials.CredentialManager;
import android.os.SystemClock;

/** Two-minute opt-in check. No site, identifier, credential or request is retained. */
final class Handoff {
    enum Stage {
        OFFERED("Android asked this provider for an entry. It has not opened the entry yet."),
        OPENED("Android opened our entry. Waiting for approval."),
        REJECTED("The browser or website request could not be verified."),
        NO_PRF("The browser did not send the required PRF request."),
        NO_MATCH("No matching passkey had the requested capabilities."),
        VERIFIED("Phone verification passed. Waiting for vault access or account selection."),
        FAILED("The request reached the vault but could not finish."),
        RETURNED("The provider returned a response to Android. Check the site to confirm success.");

        final String message;
        Stage(String value) { message = value; }
    }
    private static long until;
    private static Stage registration, assertion;

    static synchronized void start() {
        registration = assertion = null;
        until = SystemClock.elapsedRealtime() + 120_000;
    }
    static synchronized void mark(boolean create, Stage value) {
        if (SystemClock.elapsedRealtime() >= until) return;
        if (create) registration = value;
        else assertion = value;
    }
    static synchronized String result() {
        if (until == 0) return null;
        String message;
        if (SystemClock.elapsedRealtime() >= until) {
            message = "Check expired. Try again within two minutes.";
        } else if (registration == null && assertion == null) {
            message = "No passkey request reached this provider. Check the preferred service in Android settings. On Android 15 or newer without Play services, try Vanadium.";
        } else {
            message = "Create · " + (registration == null ? "No request" : registration.message)
                    + "\n\nUse · " + (assertion == null ? "No request" : assertion.message);
        }
        registration = assertion = null;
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
