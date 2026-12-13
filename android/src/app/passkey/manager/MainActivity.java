package app.passkey.manager;

import android.app.*;
import android.graphics.*;
import android.graphics.drawable.GradientDrawable;
import android.content.*;
import android.net.Uri;
import android.os.*;
import android.text.InputType;
import android.util.Base64;
import android.view.*;
import android.widget.*;

import java.security.*;
import java.util.function.Consumer;
import org.json.*;

public final class MainActivity extends Activity {
    private static final int INK=0xff112e28, SUB=0xff465d54, PINE=0xff075747, MINT=0xffdaeee4, WARM=0xffffedcf;
    private LinearLayout stack;
    private AlertDialog sensitive;
    private int generation;
    private int px(int n){return Math.round(n*getResources().getDisplayMetrics().density);}
    private GradientDrawable bg(int color) {
        GradientDrawable d=new GradientDrawable();d.setColor(color);d.setCornerRadius(px(17));return d;
    }
    private void add(View v,int space){
        LinearLayout.LayoutParams p=new LinearLayout.LayoutParams(-1,-2);
        p.topMargin=px(space);stack.addView(v,p);
    }
    private TextView text(String message,int size,int color,int space){
        TextView t=new TextView(this);t.setTextColor(color);t.setTextSize(size);t.setText(message);
        t.setLineSpacing(0,1.12f);add(t,space);return t;
    }
    private void card(String message,int color) {
        TextView t=text(message,15,INK,13);t.setBackground(bg(color));t.setPadding(px(17),px(16),px(17),px(16));
    }
    private void button(String message,boolean primary,Runnable action){
        Button b=new Button(this);b.setText(message);b.setTextSize(16);b.setAllCaps(false);
        b.setTextColor(primary?Color.WHITE:PINE);b.setBackground(bg(primary?PINE:Color.WHITE));
        b.setMinHeight(px(54));b.setPadding(px(10),px(11),px(10),px(11));
        b.setFilterTouchesWhenObscured(true);b.setOnClickListener(v->action.run());add(b,11);
    }
    private void page(String title,String body){
        ScrollView scroll=new ScrollView(this);
        stack=new LinearLayout(this);stack.setOrientation(LinearLayout.VERTICAL);
        stack.setPadding(px(24),px(28),px(24),px(32));scroll.addView(stack);
        ImageView mark=new ImageView(this);mark.setImageResource(R.drawable.ic_key);
        stack.addView(mark,px(51),px(51));
        TextView tag=text("PASSKEY MANAGER     /     0.1.4",12,PINE,18);tag.setLetterSpacing(.11f);tag.setTypeface(Typeface.DEFAULT_BOLD);
        TextView h=text(title,32,INK,12);h.setTypeface(Typeface.DEFAULT_BOLD);h.setLetterSpacing(-.035f);
        text(body,16,SUB,8).setPadding(0,0,0,px(12));
        setContentView(scroll);
    }
    protected void onCreate(Bundle b){
        super.onCreate(b);
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
        getWindow().getDecorView().setImportantForAutofill(View.IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS);
        home();
    }
    protected void onStop(){
        generation++;
        if(sensitive!=null)sensitive.dismiss();
        home();
        super.onStop();
    }
    private void home(){
        if(Bridge.demo(this)){
            page("FileKey demo","Choose Unlock in FileKey to open the public sample. Anyone can use this key. To create a passkey, exit the demo and create a test vault.");
            button("Check demo passkey",true,()->verified(this::checkDemo));
            button("Save encrypted sample",false,()->{
                try {startActivityForResult(new Intent(Intent.ACTION_CREATE_DOCUMENT)
                    .addCategory(Intent.CATEGORY_OPENABLE).setType("application/octet-stream")
                    .putExtra(Intent.EXTRA_TITLE,"demo.txt.filekey"),8);}
                catch(ActivityNotFoundException e){notice("File picker unavailable","Use the sample from the source bundle.");}
            });
            settings();openSite();
            button("Exit demo",false,()->{try{Bridge.setDemo(this,false);home();}catch(Exception e){error(e);}});
        }else if(!Bridge.exists(this)){
            page("Your passkeys","To save new passkeys, create or restore a test vault first. The public demo is read-only.");
            button("Try the FileKey demo",true,()->{try{Bridge.setDemo(this,true);home();}catch(Exception e){error(e);}});
            button("Create test vault",false,()->verified(()->Bridge.call(this,op("init")),r->{
                home();notice("Vault created","Save your recovery key before backing up to Nostr. This new vault has its own identity.");}));
            button("Restore from Nostr",false,()->relay(true));
            card("Experimental build   ·   Use throwaway data only. A phone screen lock is required.",WARM);
        }else{
            page("Vault locked","Unlock with your phone to view saved passkeys or back up this vault.");
            button("Unlock vault",true,()->verified(()->Bridge.call(this,op("list")),this::list));
            settings();openSite();handoff();card("Disposable files and empty test wallets only. Never use this preview to protect funds.",WARM);
        }
    }
    private void settings(){button("Enable in Android settings",false,()->{
        try {startActivity(new Intent(android.provider.Settings.ACTION_CREDENTIAL_PROVIDER,Uri.parse("package:"+getPackageName())));}
        catch(Exception ex){startActivity(new Intent(android.provider.Settings.ACTION_SETTINGS));}
    });}
    private enum Site {
        FILEKEY("FileKey", "https://filekey.app/web/"),
        NURI("Nuri", "https://app.nuri.com/");
        final String name, url;
        Site(String name,String url){this.name=name;this.url=url;}
    }
    private void handoff(){
        button("Check browser handoff",false,()->{
            sensitive=new AlertDialog.Builder(this).setTitle("Choose a site to check")
                .setItems(new String[]{"FileKey","Nuri"},(d,i)->chooseBrowser(i==0?Site.FILEKEY:Site.NURI,true))
                .setNegativeButton("Cancel",null).create();
            sensitive.show();
        });
    }
    @Override protected void onResume(){
        super.onResume();
        String result=Handoff.result();
        if(result!=null)notice("Browser handoff",result);
    }
    private void openSite(){
        button("Open FileKey",false,()->chooseBrowser(Site.FILEKEY,false));
        if(Bridge.exists(this))button("Open Nuri",false,()->chooseBrowser(Site.NURI,false));
    }
    private void chooseBrowser(Site target,boolean check){
        if(target==Site.NURI && !Bridge.exists(this))return;
        TextView instructions=new TextView(this);
        instructions.setTextSize(16);
        instructions.setTextColor(INK);
        instructions.setBackgroundColor(Color.WHITE);
        instructions.setPadding(px(22),px(18),px(22),px(14));
        String copy=(check?"Check ":"Open ")+target.name+" in a browser\n"+target.url;
        if(target==Site.NURI)copy+="\n\nEmpty test wallets only. Never use this build to protect funds.";
        if(check)copy+="\n\n"+Handoff.enabled(this)+" Try creating or using a passkey, then return within two minutes. Only the last step of each operation is kept in memory.";
        instructions.setText(copy);
        String[] packages={BrowserTrust.BRAVE,BrowserTrust.VANADIUM,BrowserTrust.CHROME};
        sensitive=new AlertDialog.Builder(this).setCustomTitle(instructions)
            .setItems(new String[]{"Brave","Vanadium","Chrome"},(d,i)->launch(target,packages[i],check))
            .setNegativeButton("Cancel",null).create();
        sensitive.show();
    }
    private void launch(Site target,String browser,boolean check){
        try{
            Ceremony.requireBrowser(browser,getPackageManager().getPackageInfo(browser,
                android.content.pm.PackageManager.GET_SIGNING_CERTIFICATES).signingInfo);
            Intent site=new Intent(Intent.ACTION_VIEW,Uri.parse(target.url)).setPackage(browser);
            if(check)Handoff.start();
            startActivity(site);
        }catch(Exception ex){
            if(check)Handoff.result();
            notice("Browser unavailable","Install a verified stable browser or choose another one. On RestlessOS, Vanadium is available in Apps.");
        }
    }
    private void list(JSONObject res){
        JSONArray a=res.optJSONArray("entries");
        page("Passkeys",a.length()==0?"No passkeys yet. Enable this provider and create a test passkey in your browser.":"This device holds "+a.length()+" passkey"+(a.length()==1?".":"s."));
        for(int i=0;i<a.length();i++){
            JSONObject x=a.optJSONObject(i);boolean p=x.optBoolean("prf");
            card(x.optString("rp")+"   ·   "+(p?"PRF":"Sign-in only")+"\n"+clean(x.optString("name")),p?MINT:WARM);
        }
        openSite();
        button("Back up to Nostr",true,()->relay(false));
        button("Nostr public key",false,()->verified(()->Bridge.call(this,op("identity")),r->
            notice("Nostr identity","Your vault passkey determines this public key. No relay was contacted.\n\n"+r.optString("pubkey"))));
        button("Show recovery key",false,()->verified(()->Bridge.call(this,op("recovery")),r->{
            notice("Recovery key","Write down all 43 characters exactly. Anyone with this key can read your backups and sign as this Nostr identity.\n\n"+r.optString("root"));
        }));
        button("Import test CXF file",false,()->new AlertDialog.Builder(this).setTitle("Import passkeys?")
            .setMessage("Use a disposable CXF JSON file. It contains private keys in plaintext. Entries without the original PRF secrets cannot decrypt older files.")
            .setPositiveButton("Choose file",(d,w)->startActivityForResult(new Intent(Intent.ACTION_OPEN_DOCUMENT).addCategory(Intent.CATEGORY_OPENABLE).setType("*/*"),7))
            .setNegativeButton("Cancel",null).show());
        button("Lock",false,this::home);
    }
    private String clean(String s){return s.substring(0,Math.min(90,s.length())).replaceAll("[\\p{Cc}\\p{Cf}]","");}
    protected void onActivityResult(int req,int result,Intent data){
        super.onActivityResult(req,result,data);
        if(req==8&&result==RESULT_OK&&data!=null&&data.getData()!=null&&Bridge.demo(this)){
            Uri output=data.getData();
            if(!"content".equals(output.getScheme()))return;
            new Thread(()->{
                try(java.io.OutputStream out=getContentResolver().openOutputStream(output,"w")){
                    out.write(Bridge.read(getAssets().open("demo.txt.filekey"),8192));
                }catch(Exception e){runOnUiThread(()->error(e));return;}
                runOnUiThread(()->notice("Sample saved","Open FileKey in your browser, select demo.txt.filekey and choose the public demo passkey."));
            }).start();
        }
        if(req==7&&result==RESULT_OK&&data!=null&&data.getData()!=null){
            Uri uri=data.getData();
            if(!"content".equals(uri.getScheme()))return;
            verified(()->{
                byte[] raw=Bridge.read(getContentResolver().openInputStream(uri),1<<20);
                return Bridge.call(this,op("import").put("cxf",Base64.encodeToString(raw,Base64.URL_SAFE|Base64.NO_WRAP|Base64.NO_PADDING)));
            },r->{list(r);notice("Import complete","Check each entry. Sign-in only means no PRF secrets were transferred.");});
        }
    }
    private EditText field(String hint,boolean hidden){
        EditText e=new EditText(this);e.setHint(hint);e.setSingleLine(true);
        e.setSaveEnabled(false);e.setImportantForAutofill(View.IMPORTANT_FOR_AUTOFILL_NO);
        e.setInputType(InputType.TYPE_CLASS_TEXT|(hidden?InputType.TYPE_TEXT_VARIATION_PASSWORD:InputType.TYPE_TEXT_VARIATION_URI));
        e.setImeOptions(android.view.inputmethod.EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING);
        add(e,10);return e;
    }
    private void relay(boolean restore){
        page(restore?"Restore a vault":"Encrypted backup",restore?"Enter the same relay and recovery key you used for your backup.":"The relay can see your public Nostr identity, IP, size and time. The encrypted snapshot may stay public indefinitely.");
        EditText relay=field("wss://relay.example",false);
        EditText key=restore?field("Recovery key",true):null;
        card(restore?"A relay can return an old snapshot. Check your passkeys after restore.":"This replaces the latest snapshot. Back up from one device only. No automatic sync or merge.",WARM);
        button(restore?"Restore":"Publish encrypted backup",true,()->{
            String url=relay.getText().toString().trim();
            String value=restore?key.getText().toString().trim():"";
            if(restore)key.setText("");
            verified(()->Bridge.call(this,op(restore?"restore":"backup").put("relay",url).put("root",value)),result->{
                home();notice(restore?"Vault restored":"Relay acknowledged",restore?"Unlock to check the restored passkeys.":"Keep this address with your recovery instructions. Relay retention is not guaranteed.\n\n"+url+"\n\nNostr public key\n"+result.optString("pubkey"));});
        });
        button("Cancel",false,this::home);
    }
    private static JSONObject op(String name)throws Exception{return new JSONObject().put("op",name);}
    private interface Job{JSONObject run()throws Exception;}
    private void verified(Job job){verified(job,r->{home();notice("Demo verified","The FileKey PRF matches the one used to encrypt the sample. Enable the provider, then open FileKey in your browser.");});}
    private void verified(Job job,Consumer<JSONObject> done){
        Unlock.verify(this,()->{
            int session=++generation;
            page("Working…","Keep Passkey Manager open.");
            new Thread(()->{
                try {JSONObject result=job.run();runOnUiThread(()->{if(session==generation)done.accept(result);});}
                catch(Exception e){runOnUiThread(()->{if(session==generation){home();error(e);}});}
            }).start();
        },this::home);
    }
    private void error(Exception e){
        String msg=e instanceof java.io.IOException?e.getMessage():null;
        notice("Couldn’t finish",msg==null?"Check your screen lock and try again. ("+e.getClass().getSimpleName()+")":clean(msg));
    }
    private void notice(String title,String body){
        sensitive=new AlertDialog.Builder(this).setTitle(title).setMessage(body).setPositiveButton("Done",null).create();
        sensitive.getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
        sensitive.show();
    }
    private JSONObject checkDemo()throws Exception{
        int flags=Base64.URL_SAFE|Base64.NO_WRAP|Base64.NO_PADDING;
        MessageDigest sha=MessageDigest.getInstance("SHA-256");
        byte[] nonce=new byte[32];new SecureRandom().nextBytes(nonce);
        String first=Base64.encodeToString(sha.digest("FILEKEY-v1/prf-input/identity".getBytes("UTF-8")),flags);
        JSONObject options=new JSONObject().put("rpId","filekey.app").put("challenge",Base64.encodeToString(nonce,flags))
            .put("userVerification","required").put("extensions",new JSONObject().put("prf",new JSONObject().put("eval",new JSONObject().put("first",first))));
        if(!Bridge.demo(this))throw new SecurityException();
        JSONObject r=Bridge.call(this,op("get").put("expectedDemo",true).put("origin","https://filekey.app").put("options",options));
        String result=r.getJSONObject("response").getJSONObject("clientExtensionResults").getJSONObject("prf").getJSONObject("results").getString("first");
        byte[] digest=sha.digest(Base64.decode(result,flags));
        StringBuilder hex=new StringBuilder();
        for(byte b:digest)hex.append(Integer.toHexString((b&255)+256).substring(1));
        if(!"5121e8499e90bec9ffcb804d67de2d383dee80dd9132913ebe07586a059b78d5".contentEquals(hex))throw new SecurityException();
        return new JSONObject();
    }
}
