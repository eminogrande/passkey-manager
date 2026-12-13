package app.passkey.manager;

import android.content.Context;
import android.os.CancellationSignal;
import android.security.keystore.*;
import android.util.*;
import java.io.*;
import java.net.*;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.util.*;
import java.util.concurrent.TimeUnit;
import javax.crypto.*;
import javax.crypto.spec.GCMParameterSpec;
import org.json.*;

final class Bridge {
    private static final String ALIAS = "pm.root.1";
    private static final int B64 = android.util.Base64.URL_SAFE | android.util.Base64.NO_WRAP | android.util.Base64.NO_PADDING;
    private static String encode(byte[] b) {return android.util.Base64.encodeToString(b,B64);}
    private static byte[] decode(String s) {return android.util.Base64.decode(s,B64);}
    private static AtomicFile storage(Context c) {return new AtomicFile(new File(c.getNoBackupFilesDir(),"vault.pkv"));}
    // AtomicFile.openRead restores legacy backups. A lone pending file must
    // never be interpreted as permission to replace an interrupted vault.
    static boolean exists(Context c) {
        File base=storage(c).getBaseFile();
        return base.exists() || new File(base+".bak").exists() || new File(base+".new").exists();
    }
    private static byte[] snapshot(Context c) throws Exception {
        AtomicFile file=storage(c);
        byte[] bytes=read(file.openRead(),2<<20);
        File base=file.getBaseFile();
        if(new File(base+".bak").exists() || new File(base+".new").exists())
            throw new IOException("Unfinished vault write. Cannot safely update this vault.");
        return bytes;
    }
    private static String blob(JSONObject state) throws Exception {
        String sealed=state.getString("blob");
        if(sealed.length()>1398102)throw new IOException("Vault exceeds the 1 MiB backup limit.");
        if(sealed.length()<64 || !encode(decode(sealed)).equals(sealed))
            throw new IOException("Damaged vault. Restore your backup on a fresh installation.");
        return sealed;
    }
    private static void save(Context c, JSONObject state,byte[] previous) throws Exception {
        if(previous==null ? exists(c) : !Arrays.equals(previous,snapshot(c)))
            throw new IOException("The vault changed. Unlock it again.");
        AtomicFile file=storage(c);
        byte[] serialized=state.toString().getBytes("UTF-8");
        FileOutputStream os=file.startWrite();
        try {os.write(serialized);os.getFD().sync();file.finishWrite(os);}
        catch(Exception ex){file.failWrite(os);throw ex;}
        if(!Arrays.equals(serialized,snapshot(c)))throw new IOException("Vault write could not be verified.");
    }
    private static SecretKey key(boolean create) throws Exception {
        KeyStore ks=KeyStore.getInstance("AndroidKeyStore");
        ks.load(null);
        if(ks.containsAlias(ALIAS)) return (SecretKey)ks.getKey(ALIAS,null);
        if(!create) throw new IOException("Device key lost. Restore from backup on a fresh installation.");
        KeyGenerator gen=KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES,"AndroidKeyStore");
        gen.init(new KeyGenParameterSpec.Builder(ALIAS,KeyProperties.PURPOSE_ENCRYPT|KeyProperties.PURPOSE_DECRYPT)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM).setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256).setUserAuthenticationRequired(true).setUserAuthenticationParameters(90,
                KeyProperties.AUTH_DEVICE_CREDENTIAL|KeyProperties.AUTH_BIOMETRIC_STRONG).build());
        return gen.generateKey();
    }
    private static JSONObject protect(JSONObject secret)throws Exception{
        Cipher cipher=Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE,key(true));
        byte[] b=secret.toString().getBytes("UTF-8");
        try{return new JSONObject().put("iv",encode(cipher.getIV())).put("wrapped",encode(cipher.doFinal(b)));}
        finally{Arrays.fill(b,(byte)0);}
    }
    private static JSONObject unlock(JSONObject state)throws Exception {
        Cipher cipher=Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.DECRYPT_MODE,key(false),new GCMParameterSpec(128,decode(state.getString("iv"))));
        byte[] b=cipher.doFinal(decode(state.getString("wrapped")));
        try{return new JSONObject(new String(b,"UTF-8"));}
        finally{Arrays.fill(b,(byte)0);}
    }
    static byte[] read(InputStream input,int max)throws Exception{
        try(InputStream in=input){
            ByteArrayOutputStream buf=new ByteArrayOutputStream();
            byte[] tmp=new byte[8192];int n;
            while((n=in.read(tmp))!=-1){
                if(buf.size()+n>max)throw new IOException("File too large for this prototype.");
                buf.write(tmp,0,n);
            }
            return buf.toByteArray();
        }
    }
    // Offline syntax check only. The actual connection must also pass the
    // address check below. The child pins that address while verifying the TLS host.
    static boolean validRelay(String address) {
        if(address==null || address.length()>2048)return false;
        try {
            URI u=new URI(address);
            String host=u.getHost();
            int port=u.getPort();
            if(!"wss".equals(u.getScheme()) || host==null || host.length()>253 ||
                    u.getRawUserInfo()!=null || u.getRawFragment()!=null || u.getRawQuery()!=null ||
                    port==0 || port>65535 || !u.getRawAuthority().equals(host+(port==-1?"":":"+port)))
                return false;
            String name=host.toLowerCase(Locale.ROOT);
            String[] labels=name.split("[.]",-1);
            if(labels.length<2 || !labels[labels.length-1].matches("[a-z][a-z0-9-]+"))return false;
            for(String label:labels)
                if(!label.matches("[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"))return false;
            for(String suffix:new String[]{".localhost",".local",".internal",".home.arpa",".onion",".invalid",".test"})
                if(name.endsWith(suffix))return false;
            return true;
        }catch(URISyntaxException ex){return false;}
    }
    private static JSONObject execute(Context c,JSONObject req)throws Exception{
        return execute(c,req,null);
    }
    private static JSONObject execute(Context c,JSONObject req,CancellationSignal cancel)throws Exception{
        ProcessBuilder proc=new ProcessBuilder(c.getApplicationInfo().nativeLibraryDir+"/libpm.so");
        proc.redirectError(ProcessBuilder.Redirect.to(new File("/dev/null")));
        Map<String,String> env=proc.environment();
        env.clear();
        env.put("GOMAXPROCS","2");
        env.put("GOTRACEBACK","none");
        if(req.has("relays")){
            JSONArray relays=req.getJSONArray("relays");
            JSONObject addresses=new JSONObject();
            for(int i=0;i<relays.length();i++){
                if(cancel!=null)cancel.throwIfCanceled();
                String url=relays.getString(i);
                if(!validRelay(url))throw new IOException("Invalid relay address.");
                // Android resolves. Go rejects non-public IPs and checks TLS against the original name.
                try{
                    InetAddress[] ips=InetAddress.getAllByName(new URI(url).getHost());
                    InetAddress ip=ips[0];
                    for(InetAddress candidate:ips)if(candidate instanceof Inet4Address){ip=candidate;break;}
                    addresses.put(url,ip.getHostAddress());
                }catch(UnknownHostException unavailable){ /* Other relays can still work. */ }
            }
            env.put("PM_RELAY_IPS",addresses.toString());
            env.put("SSL_CERT_DIR","/apex/com.android.conscrypt/cacerts:/system/etc/security/cacerts");
        }
        if(cancel!=null)cancel.throwIfCanceled();
        Process p=proc.start();
        if(cancel!=null)cancel.setOnCancelListener(p::destroyForcibly);
        Thread watchdog=new Thread(()->{
            try {if(!p.waitFor(40,TimeUnit.SECONDS))p.destroyForcibly();}
            catch(InterruptedException stopped){Thread.currentThread().interrupt();}
        });
        watchdog.start();
        try {
            try(OutputStream os=p.getOutputStream()){os.write(req.toString().getBytes("UTF-8"));}
            byte[] bytes=read(p.getInputStream(),16<<20);
            if(!p.waitFor(3,TimeUnit.SECONDS)||p.exitValue()!=0)throw new IOException("The cryptography process stopped.");
            JSONObject result=new JSONObject(new String(bytes,"UTF-8"));
            Arrays.fill(bytes,(byte)0);
            if(result.has("error"))throw new IOException(result.getString("error"));
            return result;
        }finally{watchdog.interrupt();p.destroyForcibly();if(cancel!=null)cancel.setOnCancelListener(null);}
    }
    // JobScheduler never needs access to Keystore or private vault state.
    static int publish(Context c, String event, JSONArray relays, CancellationSignal cancel) throws Exception {
        return execute(c,new JSONObject().put("op","publish").put("event",event)
                .put("relays",relays),cancel).getInt("accepted");
    }
    // NIP-01 breaks timestamp ties by event ID. Never let two different
    // saves compete in the same second. Bridge.call serializes all writers.
    private static String prepare(Context c, String local, String sealed)throws Exception{
        android.content.SharedPreferences clock=c.getSharedPreferences("snapshot-clock",Context.MODE_PRIVATE);
        long last=clock.getLong("signed",0);
        long delay=(last+1)*1000-System.currentTimeMillis();
        if(delay>1000)throw new IOException("Check your device clock before syncing.");
        if(delay>0)Thread.sleep(delay);
        String event=execute(c,new JSONObject().put("op","prepare")
            .put("local",local).put("blob",sealed)).getString("event");
        long signed=new JSONObject(event).getLong("created_at");
        if(signed<=last || !clock.edit().putLong("signed",signed).commit())
            throw new IOException("Could not order backups. Check your clock and storage.");
        return event;
    }
    private static void checkRecovery(String value)throws Exception {
        if(!value.matches("[a-zA-Z0-9_-]{43}"))throw new IOException("Check the 43-character recovery key.");
        byte[] raw=decode(value);
        try {
            if(raw.length!=32 || !encode(raw).equals(value))throw new IOException("Check the 43-character recovery key.");
            // SHA-256 of the decoded public fixture distributed in earlier builds.
            if("ww3e_MHZLorVhxPUOnuDe7vhbFI9bnOQLQ2keLyPQTI".equals(encode(MessageDigest.getInstance("SHA-256").digest(raw))))
                throw new IOException("A public sample key cannot secure a vault.");
        }finally{Arrays.fill(raw,(byte)0);}
    }
    // All callers obtain device verification before entering. App and provider
    // share this process. Serialize the entire read/modify/write transaction.
    static synchronized JSONObject call(Context c, JSONObject req)throws Exception {
        String op=req.getString("op");
        boolean write="create".equals(op) || "import".equals(op);
        boolean fresh=!exists(c);
        JSONObject request=new JSONObject().put("op",op);
        if("create".equals(op) || "get".equals(op)){
            request.put("origin",req.getString("origin")).put("options",req.getJSONObject("options"))
                   .put("hash",req.getString("hash"));
            if("get".equals(op))request.put("id",req.getString("id"));
        }else if("import".equals(op)){
            request.put("cxf",req.getString("cxf"));
        }else if("sync".equals(op) || "enable".equals(op) || "restore".equals(op)){
            request.put("relays",req.getJSONArray("relays"));
        }else if(!Arrays.asList("list","recovery").contains(op)){
            throw new IOException("Unknown vault operation.");
        }

        if("restore".equals(op)){
            if(!fresh)throw new IOException("Restore requires a fresh installation.");
            String root=req.getString("root");
            checkRecovery(root);
            JSONObject fetched=execute(c,request.put("root",root));
            String sealed=blob(fetched);
            save(c,protect(new JSONObject().put("root",root)).put("blob",sealed),null);
            return new JSONObject();
        }

        byte[] previous=null;
        JSONObject state=null,secret;
        if(fresh){
            if(!write)throw new IOException("Save or import a passkey first.");
            // The empty vault and root stay in memory until the first change succeeds.
            JSONObject initial=execute(c,new JSONObject().put("op","init"));
            secret=new JSONObject().put("local",initial.getString("local"));
            request.put("blob",blob(initial));
        }else{
            previous=snapshot(c);
            state=new JSONObject(new String(previous,"UTF-8"));
            request.put("blob",blob(state));
            secret=unlock(state);
        }
        request.put("root",secret.optString("root")).put("local",secret.optString("local"));
        if("enable".equals(op) || "sync".equals(op)){
            if(secret.has("local")){
                JSONArray targets=request.getJSONArray("relays");
                String event=prepare(c,secret.getString("local"),request.getString("blob"));
                int accepted=publish(c,event,targets,null);
                BackupJob.acknowledge(c,targets,accepted,"enable".equals(op));
                return new JSONObject().put("accepted",accepted);
            }
            if("enable".equals(op))throw new IOException("Only the original device can publish backups.");
            op="pull";
            request.put("op",op);
        }
        JSONObject result=execute(c,request);
        if(write || "pull".equals(op)){
            String sealed=blob(result);
            if("create".equals(op))result.getJSONObject("response");
            else if("import".equals(op) && result.getJSONArray("entries").length()==0)throw new IOException("No passkeys imported.");
            if(fresh)state=protect(secret);
            if(!sealed.equals(state.optString("blob")))save(c,state.put("blob",sealed),previous);
            result.remove("blob");
            // A failed backup must never undo a locally saved credential. Sign
            // offline only while the original device is already authorized.
            if(write && secret.has("local") && BackupJob.enabled(c)){
                try{
                    BackupJob.enqueue(c,prepare(c,secret.getString("local"),sealed));
                }catch(Exception failure){BackupJob.enqueue(c,null);}
            }
        }
        return result;
    }
}
