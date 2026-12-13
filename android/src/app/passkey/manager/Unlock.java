package app.passkey.manager;

import android.app.Activity;
import android.hardware.biometrics.BiometricManager;
import android.hardware.biometrics.BiometricPrompt;
import android.os.CancellationSignal;
import android.view.WindowManager;
import android.widget.Toast;

final class Unlock {
    static void verify(Activity a, Runnable success, Runnable failed) {
        a.getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
        int allowed = BiometricManager.Authenticators.BIOMETRIC_STRONG |
                      BiometricManager.Authenticators.DEVICE_CREDENTIAL;
        if (a.getSystemService(BiometricManager.class).canAuthenticate(allowed) != BiometricManager.BIOMETRIC_SUCCESS) {
            Toast.makeText(a, "Set a phone screen lock first.", Toast.LENGTH_LONG).show();
            failed.run();
            return;
        }
        new BiometricPrompt.Builder(a).setAllowedAuthenticators(allowed)
            .setTitle("Unlock Passkey Manager")
            .setSubtitle("Confirm with your screen lock or biometric")
            .build().authenticate(new CancellationSignal(), a.getMainExecutor(), new BiometricPrompt.AuthenticationCallback() {
                public void onAuthenticationSucceeded(BiometricPrompt.AuthenticationResult result) {
                    if (!a.isFinishing() && !a.isDestroyed()) success.run();
                }
                public void onAuthenticationError(int code, CharSequence text) {
                    if (!a.isFinishing() && !a.isDestroyed()) failed.run();
                }
            });
    }
}
