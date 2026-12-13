package app.passkey.manager;

/** Exact stable browser packages and their matching release signers, verified
 * against https://www.gstatic.com/gpm-passkeys-privileged-apps/apps.json.
 * Do not infer trust from a package name or from another channel's signature.
 */
final class BrowserTrust {
    static final String CHROME = "com.android.chrome";
    static final String VANADIUM = "app.vanadium.browser";
    static final String BRAVE = "com.brave.browser";

    // An explicit parent RP exception is safer than trusting arbitrary
    // subdomains or trying to approximate the public suffix list.
    static boolean permitsRP(String origin, String rp) {
        try {
            java.net.URI uri = new java.net.URI(origin);
            if (!"https".equals(uri.getScheme()) || uri.getHost() == null ||
                    uri.getRawUserInfo() != null || !origin.equals("https://" + uri.getRawAuthority()) ||
                    uri.getRawAuthority().endsWith(":") || uri.getPort() > 65535 || uri.getPort() == 0)
                return false;
            return uri.getHost().equals(rp) ||
                    ("https://app.nuri.com".equals(origin) && "nuri.com".equals(rp));
        } catch (java.net.URISyntaxException invalid) {
            return false;
        }
    }

    static boolean accepts(String packageName, String sha256) {
        if (CHROME.equals(packageName))
            return "f0fd6c5b410f25cb25c3b53346c8972fae30f8ee7411df910480ad6b2d60db83".equals(sha256);
        if (BRAVE.equals(packageName))
            return "9c2db70513515fdbfbbc585b3edf3d7123d4dc67c94ffd306361c1d79bbf18ac".equals(sha256);
        if (VANADIUM.equals(packageName))
            return "c6adb8b83c6d4c17d292afde56fd488a51d316ff8f2c11c5410223bff8a7dbb3".equals(sha256);
        return false;
    }
}
