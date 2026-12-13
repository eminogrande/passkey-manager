package app.passkey.manager;

import android.app.Activity;
import android.credentials.*;
import android.os.Bundle;
import android.os.OutcomeReceiver;
import android.util.Base64;
import android.util.Log;
import android.widget.TextView;
import java.nio.charset.StandardCharsets;
import java.security.*;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;
import org.json.JSONArray;
import org.json.JSONObject;

/**
 * Internal test APK only. Exercises Android's two-phase Credential Manager
 * protocol from a local RP simulation, without accessing a browser.
 * 'create' registers, asserts and verifies ES256. 'get' checks the known
 * public demo fixture. This activity never returns a result to its caller.
 */
public final class Probe extends Activity {
    private static final String RP = "filekey.app";
    private static final int B64 = Base64.URL_SAFE | Base64.NO_WRAP | Base64.NO_PADDING;
    private static final String DEMO_DIGEST = "USHoSZ6Qvsn_y4BNZ94tOD3ugN2RMpE-vgdYagWbeNU";
    private TextView ui;
    private CredentialManager manager;
    private String id;
    private byte[] hash;
    private PublicKey verifier;

    private static byte[] digest(String s) throws Exception {
        return MessageDigest.getInstance("SHA-256").digest(s.getBytes(StandardCharsets.UTF_8));
    }
    private static String encode(byte[] bytes) { return Base64.encodeToString(bytes, B64); }
    private static byte[] decode(String value) { return Base64.decode(value, B64); }
    private static String random(int n) {
        byte[] bytes = new byte[n];
        new SecureRandom().nextBytes(bytes);
        return encode(bytes);
    }
    private void status(String s) {
        Log.i("PMProbe", s);
        ui.append(s + "\n");
    }

    @Override protected void onCreate(Bundle state) {
        super.onCreate(state);
        if (!BuildConfig.TESTING || state != null) { finish(); return; }
        ui = new TextView(this);
        ui.setPadding(40, 140, 40, 40);
        ui.setTextSize(18);
        setContentView(ui);
        status("Local Credential Manager test • Choose Passkey Manager only");
        manager = getSystemService(CredentialManager.class);
        ui.post(() -> {
            try {
                if ("get".equals(getIntent().getStringExtra("mode"))) get();
                else create();
            } catch (Exception e) {
                status("FAIL request " + e.getClass().getSimpleName());
            }
        });
    }

    private Bundle data(boolean create) throws Exception {
        String user = "FileKey integration test";
        String challenge = random(32);
        String type = create ? "webauthn.create" : "webauthn.get";
        hash = digest(new JSONObject().put("type", type).put("challenge", challenge)
                .put("origin", "https://" + RP).put("crossOrigin", false).toString());
        JSONObject options = new JSONObject().put("challenge",challenge).put("timeout",120000);
        JSONObject prf = new JSONObject();
        if (create) {
            options.put("rp",new JSONObject().put("id",RP).put("name","FileKey"))
                    .put("user",new JSONObject().put("id",random(16)).put("name",user).put("displayName",user))
                    .put("pubKeyCredParams",new JSONArray().put(new JSONObject().put("type","public-key").put("alg",-7)))
                    .put("authenticatorSelection",new JSONObject().put("residentKey","required").put("userVerification","required"));
        } else {
            options.put("rpId",RP).put("userVerification","required");
            if (id != null) options.put("allowCredentials",new JSONArray()
                    .put(new JSONObject().put("type","public-key").put("id",id)));
            prf.put("eval",new JSONObject().put("first", encode(digest("FILEKEY-v1/prf-input/identity"))));
        }
        options.put("extensions",new JSONObject().put("prf",prf));
        Bundle bundle = new Bundle();
        bundle.putString(Provider.KEY+"SUBTYPE","androidx.credentials.BUNDLE_VALUE_SUBTYPE_"
                + (create ? "CREATE_PUBLIC_KEY_CREDENTIAL_REQUEST" : "GET_PUBLIC_KEY_CREDENTIAL_OPTION"));
        bundle.putString(Provider.KEY+"REQUEST_JSON",options.toString());
        bundle.putByteArray(Provider.KEY+"CLIENT_DATA_HASH",hash);
        if (create) {
            Bundle display = new Bundle();
            display.putCharSequence(Provider.KEY+"USER_ID",user);
            display.putCharSequence(Provider.KEY+"USER_DISPLAY_NAME",user);
            bundle.putBundle(Provider.KEY+"REQUEST_DISPLAY_INFO",display);
        }
        return bundle;
    }

    private void create() throws Exception {
        Bundle d = data(true);
        CreateCredentialRequest req = new CreateCredentialRequest.Builder(Provider.TYPE,d,d)
                .setAlwaysSendAppInfoToProvider(true).build();
        status("Waiting for registration");
        manager.createCredential(this, req, null, getMainExecutor(),
                new OutcomeReceiver<CreateCredentialResponse, CreateCredentialException>() {
            @Override public void onError(CreateCredentialException e) { status("FAIL create " + e.getType()); }
            @Override public void onResult(CreateCredentialResponse result) {
                try {
                    JSONObject credential = new JSONObject(result.getData()
                            .getString(Provider.KEY + "REGISTRATION_RESPONSE_JSON"));
                    if (!credential.getJSONObject("clientExtensionResults").getJSONObject("prf")
                            .getBoolean("enabled")) throw new SecurityException();
                    verifier = KeyFactory.getInstance("EC").generatePublic(new X509EncodedKeySpec(
                            decode(credential.getJSONObject("response").getString("publicKey"))));
                    id = credential.getString("id");
                    status("PASS registration • PRF enabled");
                    get();
                } catch (Exception e) { status("FAIL registration result " + e.getClass().getSimpleName()); }
            }
        });
    }

    private void get() throws Exception {
        Bundle d = data(false);
        GetCredentialRequest req = new GetCredentialRequest.Builder(new Bundle())
                .addCredentialOption(new CredentialOption.Builder(Provider.TYPE,d,d).build())
                .setAlwaysSendAppInfoToProvider(true).build();
        status("Waiting for assertion");
        manager.getCredential(this,req,null,getMainExecutor(),
                new OutcomeReceiver<GetCredentialResponse, GetCredentialException>() {
            @Override public void onError(GetCredentialException e) { status("FAIL get " + e.getType()); }
            @Override public void onResult(GetCredentialResponse result) {
                try {
                    JSONObject credential = new JSONObject(result.getCredential().getData()
                            .getString(Provider.KEY + "AUTHENTICATION_RESPONSE_JSON"));
                    JSONObject response = credential.getJSONObject("response");
                    byte[] auth = decode(response.getString("authenticatorData"));
                    if (auth.length < 37 || (auth[32] & 5) != 5
                            || !Arrays.equals(digest(RP),Arrays.copyOf(auth,32))) throw new SecurityException();
                    byte[] prf = decode(credential.getJSONObject("clientExtensionResults")
                            .getJSONObject("prf").getJSONObject("results").getString("first"));
                    if (prf.length != 32) throw new SecurityException();
                    String fingerprint = encode(MessageDigest.getInstance("SHA-256").digest(prf));
                    Arrays.fill(prf,(byte)0);
                    if (verifier != null) {
                        Signature s = Signature.getInstance("SHA256withECDSA");
                        s.initVerify(verifier);
                        s.update(auth);
                        s.update(hash);
                        if (!s.verify(decode(response.getString("signature")))
                                || !id.equals(credential.getString("id"))) throw new SecurityException();
                        status("PASS ES256 assertion and 32-byte PRF");
                    } else {
                        if (!DEMO_DIGEST.equals(fingerprint)) throw new SecurityException();
                        status("PASS public demo PRF matches reference");
                    }
                    status("PRF fingerprint " + fingerprint.substring(0, 12));
                } catch (Exception e) { status("FAIL assertion result " + e.getClass().getSimpleName()); }
            }
        });
    }
}
