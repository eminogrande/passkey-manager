package app.passkey.manager;

import android.content.Context;
import android.graphics.*;
import android.view.View;
import java.util.Arrays;

/** Never expose the raw recovery key as view text, a URL or saved state. */
final class RecoveryCode extends View {
    private final boolean[][] cells;
    private final Paint ink = new Paint();

    RecoveryCode(Context context, String key) {
        super(context);
        cells = PairingQR.encode("PM1:" + key);
        setSaveEnabled(false);
        setContentDescription("Private recovery QR code");
        setBackgroundColor(Color.WHITE);
    }

    @Override protected void onMeasure(int width, int height) {
        int size = Math.round(250 * getResources().getDisplayMetrics().density);
        setMeasuredDimension(resolveSize(size, width), resolveSize(size, height));
    }

    @Override protected void onDraw(Canvas canvas) {
        int unit = Math.min(getWidth(), getHeight()) / (cells.length + 8);
        canvas.translate((getWidth() - unit * cells.length) / 2, (getHeight() - unit * cells.length) / 2);
        for (int y = 0; y < cells.length; y++)
            for (int x = 0; x < cells.length; x++)
                if (cells[y][x]) canvas.drawRect(x*unit, y*unit, (x+1)*unit, (y+1)*unit, ink);
    }

    void clear() {
        for (boolean[] row : cells) Arrays.fill(row, false);
        invalidate();
    }
}
