package app.passkey.manager;

/** Exact stable browser packages and their matching release signers, verified
 * against https://www.gstatic.com/gpm-passkeys-privileged-apps/apps.json.
 * Do not infer trust from a package name or from another channel's signature.
 */
final class BrowserTrust {
    static final String CHROME = "com.android.chrome";
    static final String BRAVE = "com.brave.browser";

    static boolean accepts(String packageName, String sha256) {
        if (CHROME.equals(packageName))
            return "f0fd6c5b410f25cb25c3b53346c8972fae30f8ee7411df910480ad6b2d60db83".equals(sha256);
        if (BRAVE.equals(packageName))
            return "9c2db70513515fdbfbbc585b3edf3d7123d4dc67c94ffd306361c1d79bbf18ac".equals(sha256);
        return false;
    }
}
