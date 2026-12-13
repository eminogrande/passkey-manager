package app.passkey.manager;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.content.pm.Signature;
import android.content.pm.SigningInfo;
import android.credentials.CreateCredentialResponse;
import android.credentials.Credential;
import android.credentials.CredentialOption;
import android.credentials.GetCredentialResponse;
import android.os.Bundle;
import android.os.SystemClock;
import android.service.credentials.CallingAppInfo;
import android.service.credentials.CreateCredentialRequest;
import android.service.credentials.CredentialProviderService;
import android.service.credentials.GetCredentialRequest;
import android.util.Base64;
import android.view.WindowManager;
import java.net.URI;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import org.json.JSONArray;
import org.json.JSONObject;

/** Receives only system picker callbacks through explicit provider pending intents. */
public final class Ceremony extends Activity {
    // https://www.gstatic.com/gpm-passkeys-privileged-apps/apps.json
    // Stable Chrome release certificate only. No debug builds or package-only trust.
    private static final String CHROME =
            "f0fd6c5b410f25cb25c3b53346c8972fae30f8ee7411df910480ad6b2d60db83";
    private static final int URL64 = Base64.URL_SAFE | Base64.NO_WRAP | Base64.NO_PADDING;
    private boolean create, wasDemo;
    private AlertDialog current;
    private String rp;
    private JSONObject request;
    private long verifiedAt;

    @Override protected void onCreate(Bundle state) {
        super.onCreate(state);
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
        setResult(RESULT_CANCELED);
        if (state != null) { finish(); return; }
        try {
            decodeRequest();
            if (create) {
                Handoff.mark(Handoff.Stage.OPENED);
                JSONObject extensions = request.getJSONObject("options").optJSONObject("extensions");
                if ("filekey.app".equals(rp) && (extensions == null || extensions.optJSONObject("prf") == null)) {
                    Handoff.mark(Handoff.Stage.NO_PRF);
                    fail("FileKey needs PRF for encryption. Chrome did not send it. No passkey was saved.");
                    return;
                }
            }
            String prompt = "Verify your identity to " + (create ? "save a passkey" : "use a passkey")
                    + " for\n\n" + request.getString("origin");
            if (create) prompt += "\n\nAccount\n" +
                    label(request.getJSONObject("options").getJSONObject("user").getString("name"));
            if (request.getJSONObject("options").optJSONObject("extensions") != null
                    && request.getJSONObject("options").getJSONObject("extensions").has("prf")) {
                prompt += "\n\nThis site requests a passkey with encryption support (PRF).";
            }
            wasDemo=Bridge.demo(this);
            request.put("expectedDemo",wasDemo);
            if (!wasDemo) prompt = "Experimental build. Use test accounts and disposable files only.\n\n"+prompt;
            if (wasDemo) {
                prompt = "PUBLIC DEMO   ·   FileKey test passkey\nAnyone can use this demo key. Never use it for private files or real accounts.\n\n" + prompt;
            }
            AlertDialog dialog = new AlertDialog.Builder(this)
                    .setTitle(create ? "Save passkey?" : "Use passkey?")
                    .setMessage(prompt)
                    .setNegativeButton("Cancel", (d, i) -> finish())
                    .setOnCancelListener(d -> finish())
                    .setPositiveButton("Verify", (d, i) -> Unlock.verify(this, () -> {
                        if (!active()) return;
                        if (create) Handoff.mark(Handoff.Stage.VERIFIED);
                        verifiedAt = SystemClock.elapsedRealtime();
                        getWindow().getDecorView().postDelayed(()->{ if(active())finish(); },60_000);
                        if (create || wasDemo) submit(null);
                        else findAccounts();
                    }, this::finish)).create();
            secureShow(dialog);
        } catch (Exception e) {
            if (create) Handoff.mark(Handoff.Stage.REJECTED);
            fail("Use the stable Chrome app on an HTTPS site with a matching passkey domain.");
        }
    }

    private void secureShow(AlertDialog dialog) {
        dialog.getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
        dialog.getWindow().getDecorView().setFilterTouchesWhenObscured(true);
        current=dialog;
        dialog.show();
    }

    @Override protected void onStop(){
        if(verifiedAt!=0) {
            if(current!=null)current.dismiss();
            finish();
        }
        super.onStop();
    }

    private boolean active() { return !isFinishing() && !isDestroyed(); }

    private void fail(String text) {
        if (!active()) return;
        secureShow(new AlertDialog.Builder(this).setTitle("Passkey unavailable")
                .setMessage(text).setPositiveButton("OK", (d, i) -> finish())
                .setOnCancelListener(d -> finish()).create());
    }

    private static String label(String raw) {
        return raw.substring(0, Math.min(80, raw.length())).replaceAll("[\\p{Cc}\\p{Cf}]", "");
    }

    private String origin(CallingAppInfo caller) throws Exception {
        SigningInfo info = caller.getSigningInfo();
        if (info == null || info.hasMultipleSigners()) throw new SecurityException();
        if (BuildConfig.TESTING && getPackageName().equals(caller.getPackageName())) {
            SigningInfo own = getPackageManager().getPackageInfo(getPackageName(),
                    PackageManager.GET_SIGNING_CERTIFICATES).signingInfo;
            if (Arrays.equals(own.getApkContentsSigners(), info.getApkContentsSigners())) {
                return "https://filekey.app";
            }
        }
        if (!"com.android.chrome".equals(caller.getPackageName())) throw new SecurityException();
        for (Signature s : info.getSigningCertificateHistory()) {
            byte[] bytes = MessageDigest.getInstance("SHA-256").digest(s.toByteArray());
            StringBuilder hex = new StringBuilder();
            for (byte b : bytes) hex.append(Integer.toHexString(256 | (b & 255)), 1, 3);
            if (CHROME.contentEquals(hex)) return caller.getOrigin();
        }
        throw new SecurityException();
    }

    private void decodeRequest() throws Exception {
        Intent intent = getIntent();
        String action = intent.getAction();
        Bundle data = null;
        CallingAppInfo caller;
        create = action.startsWith("create.");
        if (create) {
            CreateCredentialRequest req = intent.getParcelableExtra(
                    CredentialProviderService.EXTRA_CREATE_CREDENTIAL_REQUEST, CreateCredentialRequest.class);
            if (!Provider.TYPE.equals(req.getType())) throw new SecurityException();
            data = req.getData();
            caller = req.getCallingAppInfo();
        } else if (action.startsWith("get.")) {
            GetCredentialRequest req = intent.getParcelableExtra(
                    CredentialProviderService.EXTRA_GET_CREDENTIAL_REQUEST, GetCredentialRequest.class);
            caller = req.getCallingAppInfo();
            for (CredentialOption option : req.getCredentialOptions()) {
                if (!Provider.TYPE.equals(option.getType())) continue;
                if (data != null) throw new SecurityException();
                data = option.getCredentialRetrievalData();
            }
        } else throw new SecurityException();

        String origin = origin(caller);
        if (origin.endsWith("/")) origin = origin.substring(0, origin.length() - 1);
        URI uri = new URI(origin);
        if (!"https".equals(uri.getScheme()) || uri.getHost() == null || uri.getRawUserInfo() != null ||
                !origin.equals("https://" + uri.getRawAuthority())) throw new SecurityException();
        JSONObject options = new JSONObject(data.getString(Provider.KEY + "REQUEST_JSON"));
        rp = create ? options.getJSONObject("rp").optString("id", uri.getHost())
                    : options.optString("rpId", uri.getHost());
        if (!uri.getHost().equals(rp)) throw new SecurityException();

        request = new JSONObject().put("op", create ? "create" : "get")
                .put("options", options).put("origin", origin);
        byte[] hash = data.getByteArray(Provider.KEY + "CLIENT_DATA_HASH");
        if (hash == null || hash.length != 32) throw new SecurityException();
        request.put("hash", Base64.encodeToString(hash, URL64));
    }

    private boolean allowed(String id, JSONArray allow) throws Exception {
        if (allow == null || allow.length() == 0) return true;
        for (int i = 0; i < allow.length(); i++) {
            JSONObject descriptor = allow.getJSONObject(i);
            if ("public-key".equals(descriptor.getString("type"))
                    && id.equals(descriptor.getString("id"))) return true;
        }
        return false;
    }

    private void findAccounts() {
        new Thread(() -> {
            try {
                JSONArray entries = Bridge.call(this, new JSONObject().put("op","list").put("expectedDemo",wasDemo)).getJSONArray("entries");
                JSONArray allow = request.getJSONObject("options").optJSONArray("allowCredentials");
                ArrayList<String> ids = new ArrayList<>(), names = new ArrayList<>();
                for (int i = 0; i < entries.length(); i++) {
                    JSONObject entry = entries.getJSONObject(i);
                    String id = entry.getString("id");
                    if (!rp.equals(entry.getString("rp")) || !allowed(id, allow)) continue;
                    if(!entry.optBoolean("prf") && rp.equals("filekey.app"))continue;
                    ids.add(id);
                    names.add(label(entry.getString("name")) + "  ·  " + id.substring(0, Math.min(8, id.length()))
                            + (entry.optBoolean("prf") ? "" : "  ·  Sign-in only, no PRF"));
                }
                runOnUiThread(() -> {
                    if (!active()) return;
                    if (ids.isEmpty()) { fail("No matching passkeys for " + rp + "."); return; }
                    secureShow(new AlertDialog.Builder(this).setTitle("Choose a passkey for " + rp)
                            .setItems(names.toArray(new String[0]), (d, i) -> submit(ids.get(i)))
                            .setOnCancelListener(d -> finish())
                            .setNegativeButton("Cancel", (d, i) -> finish()).create());
                });
            } catch (Exception e) {
                runOnUiThread(() -> fail("Open Passkey Manager and check your vault, then retry."));
            }
        }).start();
    }

    private void submit(String id) {
        if (!active() || SystemClock.elapsedRealtime() - verifiedAt > 60_000) { finish(); return; }
        new Thread(() -> {
            try {
                if (!create) request.put("id", id);
                JSONObject response = Bridge.call(this, request).getJSONObject("response");
                Bundle data = new Bundle();
                Intent result = new Intent();
                if (create) {
                    data.putString(Provider.KEY + "REGISTRATION_RESPONSE_JSON", response.toString());
                    result.putExtra(CredentialProviderService.EXTRA_CREATE_CREDENTIAL_RESPONSE,
                            new CreateCredentialResponse(data));
                } else {
                    data.putString(Provider.KEY + "AUTHENTICATION_RESPONSE_JSON", response.toString());
                    result.putExtra(CredentialProviderService.EXTRA_GET_CREDENTIAL_RESPONSE,
                            new GetCredentialResponse(new Credential(Provider.TYPE, data)));
                }
                runOnUiThread(() -> {
                    if (!active()) return;
                    if (create) Handoff.mark(Handoff.Stage.SAVED);
                    setResult(RESULT_OK, result);
                    finish();
                });
            } catch (Exception e) {
                if (create) Handoff.mark(Handoff.Stage.FAILED);
                runOnUiThread(() -> fail("Check your vault in Passkey Manager. This preview requires an exact website domain and ES256."));
            }
        }).start();
    }
}
