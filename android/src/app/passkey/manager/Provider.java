package app.passkey.manager;

import android.app.PendingIntent;
import android.app.slice.Slice;
import android.app.slice.SliceSpec;
import android.content.Intent;
import android.credentials.ClearCredentialStateException;
import android.credentials.CreateCredentialException;
import android.credentials.GetCredentialException;
import android.graphics.drawable.Icon;
import android.net.Uri;
import android.os.CancellationSignal;
import android.os.OutcomeReceiver;
import android.service.credentials.BeginCreateCredentialRequest;
import android.service.credentials.BeginCreateCredentialResponse;
import android.service.credentials.BeginGetCredentialOption;
import android.service.credentials.BeginGetCredentialRequest;
import android.service.credentials.BeginGetCredentialResponse;
import android.service.credentials.ClearCredentialStateRequest;
import android.service.credentials.CreateEntry;
import android.service.credentials.CredentialEntry;
import android.service.credentials.CredentialProviderService;
import java.util.UUID;
import static java.util.Collections.singletonList;

/**
 * The system picker speaks the AndroidX credentials 1.5 Slice wire format.
 * A generic entry keeps account metadata out of queries and the vault locked
 * until the user has selected us and authenticated. This means the picker may
 * offer this provider even if the vault has no credential for the site.
 */
@SuppressWarnings("deprecation")
public final class Provider extends CredentialProviderService {
    static final String TYPE = "androidx.credentials.TYPE_PUBLIC_KEY_CREDENTIAL";
    static final String KEY = "androidx.credentials.BUNDLE_KEY_";

    @Override public void onBeginCreateCredential(BeginCreateCredentialRequest request,
            CancellationSignal cancel,
            OutcomeReceiver<BeginCreateCredentialResponse, CreateCredentialException> out) {
        BeginCreateCredentialResponse.Builder response = new BeginCreateCredentialResponse.Builder();
        if (TYPE.equals(request.getType()) && !cancel.isCanceled() && Bridge.exists(this)) {
            response.addCreateEntry(new CreateEntry(entry(null)));
            Handoff.mark(true, Handoff.Stage.OFFERED);
        }
        out.onResult(response.build());
    }

    @Override public void onBeginGetCredential(BeginGetCredentialRequest request,
            CancellationSignal cancel,
            OutcomeReceiver<BeginGetCredentialResponse, GetCredentialException> out) {
        BeginGetCredentialResponse.Builder response = new BeginGetCredentialResponse.Builder();
        if (!Bridge.exists(this) && !Bridge.demo(this)) {
            out.onResult(response.build());
            return;
        }
        for (BeginGetCredentialOption option : request.getBeginGetCredentialOptions()) {
            if (TYPE.equals(option.getType()) && !cancel.isCanceled()) {
                response.addCredentialEntry(new CredentialEntry(option, entry(option.getId())));
                Handoff.mark(false, Handoff.Stage.OFFERED);
                break;
            }
        }
        out.onResult(response.build());
    }

    @Override public void onClearCredentialState(ClearCredentialStateRequest request,
            CancellationSignal cancel, OutcomeReceiver<Void, ClearCredentialStateException> out) {
        // No sign-in session or unlocked-vault cache to clear.
        out.onResult(null);
    }

    private Slice entry(String optionId) {
        boolean create = optionId == null;
        // The framework fills in the final request after the user chooses a
        // provider. Use a unique explicit one-shot intent with a fixed action.
        Intent intent = new Intent(this, Ceremony.class)
                .setAction((create ? "create." : "get.") + UUID.randomUUID());
        PendingIntent pending = PendingIntent.getActivity(this, 0, intent,
                PendingIntent.FLAG_ONE_SHOT | PendingIntent.FLAG_MUTABLE);
        Slice.Builder b = new Slice.Builder(Uri.EMPTY, new SliceSpec(create ? "CreateEntry" : TYPE, 1));
        String prefix = "androidx.credentials.provider."
                + (create ? "createEntry" : "credentialEntry") + ".SLICE_HINT_";
        if (create) {
            b.addText("Passkey Manager · Test only", null, singletonList(prefix + "USER_PROVIDER_ACCOUNT_NAME"));
            b.addText("false", null, singletonList(prefix + "AUTO_SELECT_ALLOWED"));
        } else {
            b.addText(optionId, null, singletonList(prefix + "OPTION_ID"));
            b.addText(getPackageName(), null, singletonList(prefix + "DEDUPLICATION_ID"));
            b.addText("false", null, singletonList(prefix + "IS_DEFAULT_ICON_PREFERRED"));
            b.addText("Passkey", null, singletonList(prefix + "TYPE_DISPLAY_NAME"));
            b.addText("Passkey Manager · Test only", null, singletonList(prefix + "USER_NAME"));
            b.addText("Choose an account after unlocking", null,
                    singletonList(prefix + "CREDENTIAL_TYPE_DISPLAY_NAME"));
            b.addText("false", null, singletonList(prefix + "AUTO_ALLOWED"));
        }
        b.addIcon(Icon.createWithResource(this, R.drawable.ic_key), null,
                singletonList(prefix + "PROFILE_ICON"));
        Slice action = new Slice.Builder(b).addHints(singletonList(prefix + "PENDING_INTENT")).build();
        return b.addAction(pending, action, null).build();
    }
}
