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
            String origin = request.getString("origin");
            wasDemo = Bridge.demo(this);
            if (wasDemo && (create || !"https://filekey.app".equals(origin) || !"filekey.app".equals(rp))) {
                fail("The public demo is for FileKey only. Exit the demo and set up a private test vault.");
                return;
            }
            request.put("expectedDemo", wasDemo);
            Handoff.mark(create, Handoff.Stage.OPENED);
            JSONObject options = request.getJSONObject("options");
            JSONObject extensions = options.optJSONObject("extensions");
            JSONObject prf = extensions == null ? null : extensions.optJSONObject("prf");
            boolean fileKey = "filekey.app".equals(rp);
            boolean nuri = "nuri.com".equals(rp);
            // Nuri also sends ordinary authentication assertions without PRF.
            if ((fileKey || (create && nuri)) && prf == null) {
                Handoff.mark(create, Handoff.Stage.NO_PRF);
                fail("This operation needs PRF for encryption. The browser did not send the extension.");
                return;
            }
            if (!create && fileKey && prf.optJSONObject("eval") == null &&
                    prf.optJSONObject("evalByCredential") == null) {
                Handoff.mark(false, Handoff.Stage.NO_PRF);
                fail("The browser did not request a FileKey PRF result.");
                return;
            }
            String prompt = "Verify your identity to " + (create ? "save a passkey" : "use a passkey")
                    + " for\n\n" + origin;
            if (!rp.equals(new URI(origin).getHost())) prompt += "\nPasskey domain: " + rp;
            if (create) prompt += "\n\nAccount\n" + label(options.getJSONObject("user").getString("name"));
            if (prf != null) prompt += "\n\nThis site requests passkey encryption support (PRF).";
            if (wasDemo) {
                prompt = "PUBLIC DEMO   ·   FileKey test passkey\nAnyone can use this demo key. Never use it for private files or real accounts.\n\n" + prompt;
            } else if (nuri) {
                prompt = "Experimental provider. Use an empty test wallet only. Never use it to protect funds.\n\n" + prompt;
            } else {
                prompt = "Experimental build. Use test accounts and disposable files only.\n\n" + prompt;
            }
            AlertDialog dialog = new AlertDialog.Builder(this)
                    .setTitle(create ? "Save passkey?" : "Use passkey?")
                    .setMessage(prompt)
                    .setNegativeButton("Cancel", (d, i) -> finish())
                    .setOnCancelListener(d -> finish())
                    .setPositiveButton("Verify", (d, i) -> Unlock.verify(this, () -> {
                        if (!active()) return;
                        Handoff.mark(create, Handoff.Stage.VERIFIED);
                        verifiedAt = SystemClock.elapsedRealtime();
                        getWindow().getDecorView().postDelayed(()->{ if(active())finish(); },60_000);
                        if (create || wasDemo) submit(null);
                        else findAccounts();
                    }, this::finish)).create();
            secureShow(dialog);
        } catch (Exception e) {
            Handoff.mark(create, Handoff.Stage.REJECTED);
            fail("Use Vanadium, Brave Stable or Chrome Stable on an HTTPS site with a matching passkey domain.");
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
        requireBrowser(caller.getPackageName(), info);
        return caller.getOrigin();
    }

    static void requireBrowser(String packageName, SigningInfo info) throws Exception {
        if (info == null || info.hasMultipleSigners()) throw new SecurityException();
        for (Signature s : info.getSigningCertificateHistory()) {
            byte[] bytes = MessageDigest.getInstance("SHA-256").digest(s.toByteArray());
            StringBuilder hex = new StringBuilder();
            for (byte b : bytes) hex.append(Integer.toHexString(256 | (b & 255)), 1, 3);
            if (BrowserTrust.accepts(packageName, hex.toString())) return;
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
        if (uri.getHost() == null) throw new SecurityException();
        JSONObject options = new JSONObject(data.getString(Provider.KEY + "REQUEST_JSON"));
        rp = create ? options.getJSONObject("rp").optString("id", uri.getHost())
                    : options.optString("rpId", uri.getHost());
        if (!BrowserTrust.permitsRP(origin, rp)) throw new SecurityException();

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
                JSONObject ext = request.getJSONObject("options").optJSONObject("extensions");
                JSONObject prf = ext == null ? null : ext.optJSONObject("prf");
                JSONObject byID = prf == null ? null : prf.optJSONObject("evalByCredential");
                ArrayList<String> ids = new ArrayList<>(), names = new ArrayList<>();
                for (int i = 0; i < entries.length(); i++) {
                    JSONObject entry = entries.getJSONObject(i);
                    String id = entry.getString("id");
                    if (!rp.equals(entry.getString("rp")) || !allowed(id, allow)) continue;
                    JSONObject eval = byID == null ? null : byID.optJSONObject(id);
                    if (eval == null && prf != null) eval = prf.optJSONObject("eval");
                    if ("filekey.app".equals(rp) && eval == null) continue;
                    if (eval != null && !entry.optBoolean("prf")) continue;
                    ids.add(id);
                    names.add(label(entry.getString("name")) + "  ·  " + id.substring(0, Math.min(8, id.length()))
                            + (entry.optBoolean("prf") ? "" : "  ·  Sign-in only, no PRF"));
                }
                runOnUiThread(() -> {
                    if (!active()) return;
                    if (ids.isEmpty()) {
                        Handoff.mark(false, Handoff.Stage.NO_MATCH);
                        fail("No matching passkey with the required capabilities for " + rp + ".");
                        return;
                    }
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
                    Handoff.mark(create, Handoff.Stage.RETURNED);
                    setResult(RESULT_OK, result);
                    finish();
                });
            } catch (Exception e) {
                Handoff.mark(create, Handoff.Stage.FAILED);
                runOnUiThread(() -> fail("Check your vault in Passkey Manager. This preview requires an approved website domain and ES256."));
            }
        }).start();
    }
}
