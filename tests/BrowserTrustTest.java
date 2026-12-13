package app.passkey.manager;

// Standalone host test. Pass the three official release fingerprints in hex.
public final class BrowserTrustTest {
    public static void main(String[] args) {
        String chrome = args[0], brave = args[1], vanadium = args[2];
        if (!BrowserTrust.accepts("com.android.chrome", chrome)
                || !BrowserTrust.accepts("com.brave.browser", brave)
                || !BrowserTrust.accepts("app.vanadium.browser", vanadium)
                || BrowserTrust.accepts("app.vanadium.browser", brave)
                || BrowserTrust.accepts("com.brave.browser", vanadium)
                || BrowserTrust.accepts("app.vanadium.browser", chrome)
                || BrowserTrust.accepts("com.android.chrome", vanadium)
                || BrowserTrust.accepts("com.android.chrome", brave)
                || BrowserTrust.accepts("com.brave.browser", chrome)
                || BrowserTrust.accepts("com.brave.browser_beta", brave)
                || BrowserTrust.accepts("com.brave.browser_nightly", brave)
                || BrowserTrust.accepts("com.brave.browser.example", brave)
                || BrowserTrust.accepts("com.brave.browser", "0".repeat(64))
                || BrowserTrust.accepts(null, brave))
            throw new AssertionError("Unexpected browser trust decision");
        System.out.println("PASS official Chrome, Brave and Vanadium release pairs and negative checks");
    }
}
