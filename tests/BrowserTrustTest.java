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
        if (!BrowserTrust.permitsRP("https://login.shop.example.co.uk:8443", "example.co.uk")
                || !BrowserTrust.permitsRP("https://app.nuri.com", "nuri.com")
                || !BrowserTrust.permitsRP("https://filekey.app", "filekey.app")
                || !BrowserTrust.permitsRP("https://app.nuri.com", "app.nuri.com")
                || BrowserTrust.permitsRP("https://app.nuri.com", "filekey.app")
                || !BrowserTrust.permitsRP("https://sub.filekey.app", "filekey.app"))
            throw new AssertionError("Unexpected origin policy");
        for (String origin : new String[] {"https://othernuri.com", "https://sub.app.nudi.com",
                "https://app.nuri.com:65536", "http://app.nuri.com", "https://app.nuri.com.example",
                "https://app.nuri.com@evil.test", "https://evil.test@app.nuri.com",
                "https://app.nuri.com/path", "https://app.nuri.com#fragment", "https://app.nuri.com?query",
                "https://app.nuri.com.", "https://evilappnuri.com", "https://filekey.app"}) {
            if (BrowserTrust.permitsRP(origin, "nuri.com")) throw new AssertionError("Accepted " + origin);
        }
        System.out.println("PASS Nuri and FileKey browser origin checks");
        System.out.println("PASS official Chrome, Brave and Vanadium release pairs and negative checks");
    }
}
