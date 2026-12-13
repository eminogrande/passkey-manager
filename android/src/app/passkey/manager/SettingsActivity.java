package app.passkey.manager;

import android.app.*;
import android.content.*;
import android.graphics.Typeface;
import android.net.Uri;
import android.os.Bundle;
import android.text.InputType;
import android.util.Base64;
import android.view.*;
import android.view.inputmethod.EditorInfo;
import android.widget.*;
import java.util.Arrays;
import java.util.function.Consumer;
import org.json.*;

/** Secondary actions only. Relay access always requires explicit, verified consent. */
public final class SettingsActivity extends Activity {
    private static final String[] DEFAULTS = {
        "wss://relay.damus.io", "wss://nos.lol", "wss://relay.primal.net", "wss://nostr.mom"
    };
    private LinearLayout rows;
    private AlertDialog dialog;
    private int generation;
    private int px(int n) { return Math.round(n * getResources().getDisplayMetrics().density); }
    private String relay() { return getPreferences(MODE_PRIVATE).getString("relay", ""); }

    @Override protected void onCreate(Bundle saved) {
        super.onCreate(saved);
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
        getWindow().getDecorView().setImportantForAutofill(View.IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS);
        ScrollView view = new ScrollView(this);
        rows = new LinearLayout(this);
        rows.setOrientation(LinearLayout.VERTICAL);
        rows.setPadding(px(14), px(20), px(14), px(28));
        view.addView(rows);
        setContentView(view);
        refresh();
    }

    @Override protected void onStop() {
        generation++;
        if (dialog != null) dialog.dismiss();
        dialog = null;
        refresh();
        super.onStop();
    }

    private void row(String title, Runnable action) {
        TextView t = new TextView(this);
        t.setText(title);
        t.setTextColor(action == null ? 0xff075747 : 0xff112e28);
        t.setTextSize(action == null ? 15 : 17);
        t.setPadding(px(12), px(16), px(12), px(16));
        if (action == null) {
            t.setTypeface(Typeface.DEFAULT_BOLD);
            t.setAccessibilityHeading(true);
        } else {
            android.util.TypedValue bg = new android.util.TypedValue();
            getTheme().resolveAttribute(android.R.attr.selectableItemBackground, bg, true);
            t.setBackgroundResource(bg.resourceId);
            t.setFocusable(true);
            t.setFilterTouchesWhenObscured(true);
            t.setOnClickListener(v -> action.run());
        }
        rows.addView(t, -1, -2);
    }

    private void refresh() {
        rows.removeAllViews();
        row("Settings", null);
        TextView title = (TextView)rows.getChildAt(0);
        title.setTextSize(30);
        title.setTextColor(0xff112e28);
        boolean exists = Bridge.exists(this);
        row("Android provider", () -> MainActivity.providerSettings(this));
        if (exists) row("Saved passkeys", () -> verified(() -> Bridge.call(this, op("list")), this::showList));
        row("Import passkeys", this::chooseFile);
        row("Backup & recovery", null);
        row("Nostr relay", this::editRelay);
        if (exists) {
            row("Show recovery key", () -> verified(() -> Bridge.call(this, op("recovery")),
                    r -> recoveryCode(r.optString("root"))));
            row("Auto backup · " + BackupJob.status(this), this::autoBackup);
            row("Sync with Nostr", () -> transfer(false));
        } else {
            row("Restore from Nostr", () -> transfer(true));
        }
    }

    private void show(AlertDialog.Builder builder) {
        dialog = builder.create();
        dialog.getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
        dialog.getWindow().getDecorView().setFilterTouchesWhenObscured(true);
        dialog.show();
    }
    private void notice(String title, String body) {
        show(new AlertDialog.Builder(this).setTitle(title).setMessage(body).setPositiveButton("Done", null));
    }

    private EditText field(boolean secret) {
        EditText input = new EditText(this);
        input.setSingleLine(true);
        input.setSaveEnabled(false);
        input.setImportantForAutofill(View.IMPORTANT_FOR_AUTOFILL_NO);
        input.setInputType(InputType.TYPE_CLASS_TEXT | (secret ?
                InputType.TYPE_TEXT_VARIATION_PASSWORD : InputType.TYPE_TEXT_VARIATION_URI));
        input.setImeOptions(EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING);
        return input;
    }

    private void recoveryCode(String key) {
        RecoveryCode code = new RecoveryCode(this, key);
        show(new AlertDialog.Builder(this).setTitle("Pair your iPhone")
                .setMessage("In Restore from Nostr, scan this code and use the same relays. Anyone who copies it can open your vault and sign backups. Hides in 60 seconds.")
                .setView(code).setNeutralButton("Show text", null).setPositiveButton("Done", null));
        AlertDialog current = dialog;
        Button text = current.getButton(AlertDialog.BUTTON_NEUTRAL);
        text.setOnClickListener(v -> {
            code.clear();
            code.setVisibility(View.GONE);
            current.setTitle("Recovery key");
            current.setMessage("Write down all 43 characters exactly. Keep this key private.\n\n" + key);
            text.setVisibility(View.GONE);
        });
        Runnable hide = current::dismiss;
        android.os.Handler timer = new android.os.Handler(getMainLooper());
        timer.postDelayed(hide, 60_000);
        current.setOnDismissListener(d -> {
            timer.removeCallbacks(hide);
            code.clear();
            text.setOnClickListener(null);
            current.setMessage(null);
            if (current == dialog) dialog = null;
        });
    }

    private String[] addresses() {
        return relay().isEmpty() ? DEFAULTS : new String[]{relay()};
    }

    private void autoBackup() {
        if (BackupJob.enabled(this)) {
            show(new AlertDialog.Builder(this).setTitle("Turn off auto backup?")
                    .setMessage("This stops future backups. Uploads already in progress may finish and existing copies can remain public.")
                    .setNegativeButton("Cancel", null).setPositiveButton("Turn off", (d,w) -> {
                        BackupJob.disable(this);
                        refresh();
                    }));
            return;
        }
        String[] targets = addresses();
        show(new AlertDialog.Builder(this).setTitle("Turn on auto backup?")
                .setMessage("On the original phone, send an encrypted backup now and after each save or import. Relays see your IP, public identity, size and timing. Copies may remain public indefinitely.\n\n"
                        + String.join("\n", targets) + "\n\nKeep your recovery key offline. Retention is not guaranteed.")
                .setNegativeButton("Cancel", null).setPositiveButton("Back up and enable", (d,w) ->
                    verified(() -> Bridge.call(this, op("enable").put("relays", new JSONArray(Arrays.asList(targets)))),
                        r -> notice("Auto backup on", r.optInt("accepted") + " of " + targets.length
                                + " relays acknowledged. For iPhone setup, choose Show recovery key."))));
    }

    private void editRelay() {
        if (BackupJob.enabled(this)) {
            notice("Auto backup is on", "Turn off auto backup before changing its destination.\n\n" + String.join("\n", addresses()));
            return;
        }
        EditText url = field(false);
        url.setHint("Automatic · 4 relays");
        url.setText(relay());
        url.setSelectAllOnFocus(true);
        show(new AlertDialog.Builder(this).setTitle("Nostr relay")
                .setMessage("Leave empty to use all four relays or enter one custom address.\n\n" + String.join("\n", DEFAULTS)).setView(url)
                .setNegativeButton("Cancel", null).setPositiveButton("Save", null));
        dialog.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener(v -> {
            String next = url.getText().toString().trim();
            if (!next.isEmpty() && !Bridge.validRelay(next)) {
                url.setError("Use a public wss:// address without credentials, query or fragment.");
                return;
            }
            getPreferences(MODE_PRIVATE).edit().putString("relay", next).apply();
            dialog.dismiss();
        });
    }

    private void transfer(boolean restore) {
        String[] addresses = addresses();
        EditText key = restore ? field(true) : null;
        AlertDialog.Builder builder = new AlertDialog.Builder(this)
                .setTitle(restore ? "Restore a vault?" : "Sync with Nostr?")
                .setMessage(String.join("\n", addresses) + "\n\n" + (restore
                    ? "Enter the recovery key. Relays see your IP and public identity and can return old backups. Check your passkeys after restoring."
                    : "The original device publishes an encrypted backup. Restored devices only fetch additions. Keep your recovery key offline.\n\nRelays see your IP and public identity. Encrypted copies, size and time may stay public indefinitely."))
                .setNegativeButton("Cancel", null);
        if (restore) {
            key.setHint("Recovery key");
            builder.setView(key);
        }
        show(builder.setPositiveButton(restore ? "Restore" : "Sync", (d, w) -> {
            String value = restore ? key.getText().toString().trim() : "";
            if (restore) key.setText("");
            verified(() -> Bridge.call(this, op(restore ? "restore" : "sync")
                    .put("relays", new JSONArray(Arrays.asList(addresses))).put("root", value)), r -> {
                if (r.has("accepted")) notice("Backup sent", "Acknowledgments received from "
                        + r.optInt("accepted") + " of " + addresses.length + " relays. Retention is not guaranteed.");
                else notice(restore ? "Vault restored" : "Updates checked",
                        "Relays may return older copies. Check your saved passkeys. Keys created here stay local.");
            });
        }));
        if (restore) dialog.setOnDismissListener(d -> key.setText(""));
    }

    private void chooseFile() {
        show(new AlertDialog.Builder(this).setTitle("Import passkeys?")
                .setMessage("Use a disposable CXF JSON file. It contains private keys in plaintext. Entries without the original PRF secrets cannot decrypt old files.")
                .setNegativeButton("Cancel", null).setPositiveButton("Choose file", (d, w) -> {
                    try {
                        startActivityForResult(new Intent(Intent.ACTION_OPEN_DOCUMENT)
                                .addCategory(Intent.CATEGORY_OPENABLE).setType("*/*"), 7);
                    } catch (ActivityNotFoundException e) {
                        notice("Import unavailable", "No file picker is installed.");
                    }
                }));
    }

    @Override protected void onActivityResult(int code, int result, Intent data) {
        super.onActivityResult(code, result, data);
        if (code != 7 || result != RESULT_OK || data == null || data.getData() == null) return;
        Uri uri = data.getData();
        if (!"content".equals(uri.getScheme())) return;
        verified(() -> {
            byte[] raw = Bridge.read(getContentResolver().openInputStream(uri), 1 << 20);
            try {
                return Bridge.call(this, op("import").put("cxf", Base64.encodeToString(raw,
                        Base64.URL_SAFE | Base64.NO_WRAP | Base64.NO_PADDING)));
            } finally { Arrays.fill(raw, (byte)0); }
        }, this::showList);
    }

    private static String clean(String text) {
        return text.substring(0, Math.min(120, text.length())).replaceAll("[\\p{Cc}\\p{Cf}]", "");
    }
    private void showList(JSONObject result) {
        JSONArray a = result.optJSONArray("entries");
        if (a == null || a.length() == 0) { notice("Saved passkeys", "No passkeys yet."); return; }
        String[] labels = new String[a.length()];
        for (int i = 0; i < labels.length; i++) {
            JSONObject entry = a.optJSONObject(i);
            labels[i] = clean(entry.optString("rp")) + (entry.optBoolean("prf") ? "  ·  PRF" : "  ·  Sign-in only")
                    + "\n" + clean(entry.optString("name"));
        }
        show(new AlertDialog.Builder(this).setTitle("Saved passkeys").setItems(labels, null)
                .setPositiveButton("Done", null));
    }

    private static JSONObject op(String name) throws JSONException { return new JSONObject().put("op", name); }
    private interface Job { JSONObject run() throws Exception; }
    private void verified(Job job, Consumer<JSONObject> done) {
        Unlock.verify(this, () -> {
            int session = ++generation;
            rows.removeAllViews();
            row("Working…", null);
            new Thread(() -> {
                try {
                    JSONObject result = job.run();
                    runOnUiThread(() -> {
                        if (session != generation || isFinishing() || isDestroyed()) return;
                        refresh();
                        done.accept(result);
                    });
                } catch (Exception e) {
                    runOnUiThread(() -> {
                        if (session != generation || isFinishing() || isDestroyed()) return;
                        refresh();
                        String msg = e instanceof java.io.IOException ? e.getMessage() : null;
                        notice("Couldn’t finish", msg == null ? "Check your screen lock and try again." : clean(msg));
                    });
                }
            }).start();
        }, this::refresh);
    }
}
