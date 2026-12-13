package app.passkey.manager;

import android.app.Activity;
import android.content.ComponentName;
import android.content.Intent;
import android.credentials.CredentialManager;
import android.net.Uri;
import android.os.Bundle;
import android.provider.Settings;
import android.view.WindowManager;
import android.widget.Toast;

/** Passkey requests start in the browser. No vault access on launch. */
public final class MainActivity extends Activity {
    static void providerSettings(Activity activity) {
        try {
            activity.startActivity(new Intent(Settings.ACTION_CREDENTIAL_PROVIDER,
                    Uri.fromParts("package", activity.getPackageName(), null)));
        } catch (RuntimeException unsupported) {
            Toast.makeText(activity, "Choose Passkey Manager in Android’s password and passkey settings.",
                    Toast.LENGTH_LONG).show();
        }
    }

    @Override protected void onCreate(Bundle state) {
        super.onCreate(state);
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
        setContentView(R.layout.home);
        findViewById(R.id.settings).setOnClickListener(v ->
                startActivity(new Intent(this, SettingsActivity.class)));
    }

    @Override protected void onResume() {
        super.onResume();
        BackupJob.resumePending(this);
        int message = R.string.check_provider;
        try {
            boolean enabled = getSystemService(CredentialManager.class)
                    .isEnabledCredentialProviderService(new ComponentName(this, Provider.class));
            message = enabled ? R.string.ready : R.string.disabled;
            // Ask Android for permission once. Returning or declining must never reopen the prompt.
            if (!enabled && !getPreferences(MODE_PRIVATE).getBoolean("asked", false)) {
                getPreferences(MODE_PRIVATE).edit().putBoolean("asked", true).apply();
                providerSettings(this);
            }
        } catch (RuntimeException unsupported) {
            // Some Android builds cannot report the provider state.
        }
        ((android.widget.TextView)findViewById(R.id.status)).setText(message);
    }
}
