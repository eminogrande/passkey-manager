package app.passkey.manager;

import java.util.Base64;
import java.security.MessageDigest;

// Host-only. Digests are SHA-256 of the row-major ASCII 0/1 matrices,
// checked against qrcode-terminal's QRCode (byte mode, v3-L) and decoded by ZBar.
public final class PairingQRTest {
    private static void check(String text, String digest) throws Exception {
        MessageDigest sha = MessageDigest.getInstance("SHA-256");
        boolean[][] matrix = PairingQR.encode(text);
        if (matrix.length != 29) throw new AssertionError("Unexpected version");
        for (boolean[] row : matrix) {
            if (row.length != 29) throw new AssertionError("Incorrect width");
            for (boolean black : row) sha.update((byte) (black ? '1' : '0'));
        }
        StringBuilder hex = new StringBuilder();
        for (byte b : sha.digest()) hex.append(String.format("%02x", b & 255));
        if (!digest.contentEquals(hex)) throw new AssertionError("Matrix mismatch");
    }

    private static void reject(String text) {
        try { PairingQR.encode(text); }
        catch (IllegalArgumentException expected) { return; }
        throw new AssertionError("Accepted invalid input");
    }

    public static void main(String[] args) throws Exception {
        byte[] key = new byte[32];
        for (int i = 0; i < key.length; i++) key[i] = (byte) i;
        check("PM1:" + Base64.getUrlEncoder().withoutPadding().encodeToString(key),
                "ca2323b10a87910ad578641b252f82e61d262fad4ab741933c6e4905e1203c0d"); // mask 0
        check("PM1:" + "_".repeat(42) + "8",
                "18a9ae463e6876d0da4abed306e5c49934d371df79e3cb1b0065b0d9826b1a14"); // mask 7
        reject(null);
        reject("PM2:" + "A".repeat(43));
        reject("PM1:" + "A".repeat(42));
        reject("PM1:" + "A".repeat(43) + "=");
        reject("PM1:" + "+" + "A".repeat(42));
        reject("PM1:" + "A".repeat(42) + "B"); // nonzero trailing pad bits
        System.out.println("PASS pairing QR matrices and strict recovery-key format");
    }
}
