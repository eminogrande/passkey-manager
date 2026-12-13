package app.passkey.manager;

import java.util.Arrays;

/** One ISO 18004 symbol type: version 3, level L, 47 ASCII bytes, one RS block. */
final class PairingQR {
    private static final int N = 29, DATA = 55, ECC = 15;
    // Level L format strings with BCH check bits and the fixed format XOR applied.
    private static final int[] FORMAT = {0x77c4,0x72f3,0x7daa,0x789d,0x662f,0x6318,0x6c41,0x6976};
    private final boolean[][] fixed = new boolean[N][N];
    private final boolean[][] modules = new boolean[N][N];

    /** Returns [row][column], true for black. The renderer adds a four-module quiet zone. */
    static boolean[][] encode(String text) {
        // The final base64url character encodes four bits, so its low two bits must be zero.
        if (text == null || text.length() != 47 || !text.matches("PM1:[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]"))
            throw new IllegalArgumentException("Expected a PM1 recovery code");
        PairingQR qr = new PairingQR();
        int[] words = codewords(text);
        qr.place(words);
        Arrays.fill(words, 0);
        int best = 0, lowest = Integer.MAX_VALUE;
        for (int mask = 0; mask < 8; mask++) {
            qr.format(mask);
            qr.toggle(mask);
            int score = qr.penalty();
            if (score < lowest) { lowest = score; best = mask; }
            qr.toggle(mask);
        }
        qr.format(best);
        qr.toggle(best);
        return qr.modules;
    }

    private static int multiply(int a, int b) {
        int result = 0;
        for (; b != 0; b >>= 1) {
            if ((b & 1) != 0) result ^= a;
            a <<= 1;
            if (a >= 256) a ^= 0x11d;
        }
        return result;
    }

    private static int[] codewords(String text) {
        // Byte mode 0100, 8-bit length 47, payload, four zero bits, six pad bytes.
        int[] w = new int[DATA + ECC];
        w[0] = 0x42;
        w[1] = 0xf0;
        for (int i = 0; i < 47; i++) {
            int c = text.charAt(i);
            w[i+1] |= c >>> 4;
            w[i+2] = (c & 15) << 4;
        }
        for (int i = 49; i < DATA; i++) w[i] = (i & 1) == 1 ? 0xec : 0x11;
        // Generator polynomial with roots 2^0 through 2^14 in GF(256).
        int[] g = new int[ECC+1];
        g[0] = 1;
        int root = 1;
        for (int i = 1; i <= ECC; i++) {
            for (int j = i; j > 0; j--) g[j] ^= multiply(g[j-1], root);
            root = multiply(root, 2);
        }
        // Accumulate the remainder directly in the 15 trailing codewords.
        for (int i = 0; i < DATA; i++) {
            int factor = w[i] ^ w[DATA];
            System.arraycopy(w, DATA+1, w, DATA, ECC-1);
            w[w.length-1] = 0;
            for (int j = 0; j < ECC; j++) w[DATA+j] ^= multiply(g[j+1], factor);
        }
        return w;
    }

    private void mark(int row, int col, boolean black) {
        fixed[row][col] = true;
        modules[row][col] = black;
    }

    private void finder(int row, int col) {
        for (int y = Math.max(0,row-4); y <= Math.min(N-1,row+4); y++)
            for (int x = Math.max(0,col-4); x <= Math.min(N-1,col+4); x++) {
                int radius = Math.max(Math.abs(y-row), Math.abs(x-col));
                mark(y, x, radius <= 1 || radius == 3);
            }
    }

    private void format(int mask) {
        for (int i = 0; i < 15; i++) {
            boolean bit = (FORMAT[mask] & (1 << i)) != 0;
            if (i < 8) mark(i < 6 ? i : i+1, 8, bit);
            else mark(8, i == 8 ? 7 : 14-i, bit);
            if (i < 8) mark(8, N-1-i, bit);
            else mark(N-15+i, 8, bit);
        }
        mark(N-8, 8, true);
    }

    private void place(int[] words) {
        finder(3,3);
        finder(3,N-4);
        finder(N-4,3);
        for (int i = 8; i < N-8; i++) {
            mark(i,6,(i & 1) == 0);
            mark(6,i,(i & 1) == 0);
        }
        for (int y = -2; y <= 2; y++)
            for (int x = -2; x <= 2; x++)
                mark(22+y,22+x, Math.max(Math.abs(x),Math.abs(y)) != 1);
        format(0);
        // Walk two-column stripes from bottom right, skipping the timing column.
        int bit = 0;
        boolean up = true;
        for (int right = N-1; right > 0; right -= 2) {
            if (right == 6) right--;
            for (int i = 0; i < N; i++) {
                int y = up ? N-1-i : i;
                for (int x = right; x >= right-1; x--) {
                    if (fixed[y][x]) continue;
                    // The final seven remainder bits start white.
                    modules[y][x] = bit < 8*words.length && (words[bit/8] & (128 >> (bit%8))) != 0;
                    bit++;
                }
            }
            up = !up;
        }
    }

    private void toggle(int mask) {
        for (int y = 0; y < N; y++) for (int x = 0; x < N; x++) {
            if (fixed[y][x]) continue;
            int p = x*y, v;
            switch (mask) {
                case 0: v = x+y; break;
                case 1: v = y; break;
                case 2: v = x%3 == 0 ? 0 : 1; break;
                case 3: v = (x+y)%3 == 0 ? 0 : 1; break;
                case 4: v = y/2+x/3; break;
                case 5: v = p%6 == 0 ? 0 : 1; break;
                case 6: v = p%2+p%3; break;
                default: v = (x+y)%2+p%3;
            }
            if ((v & 1) == 0) modules[y][x] ^= true;
        }
    }

    private int penalty() {
        int score = 0, dark = 0;
        for (int y = 0; y < N; y++) for (int x = 0; x < N; x++) {
            boolean b = modules[y][x];
            if (b) dark++;
            if (x > 0 && y > 0 && b == modules[y-1][x] && b == modules[y][x-1]
                    && b == modules[y-1][x-1]) score += 3;
        }
        // Long runs and finder-like patterns, horizontally and vertically.
        for (int i = 0; i < 2*N; i++) {
            int run = 0, bits = 0;
            for (int j = 0; j < N; j++) {
                boolean b = i < N ? modules[i][j] : modules[j][i-N];
                run = b == ((bits & 1) != 0) ? run+1 : 1;
                if (run >= 5) score += run == 5 ? 3 : 1;
                bits = (bits << 1 | (b ? 1 : 0)) & 0x7ff;
                if (j >= 10 && (bits == 0x5d0 || bits == 0x05d)) score += 40;
            }
        }
        return score + 10 * (Math.abs(20*dark - 10*N*N) / (N*N));
    }
}
