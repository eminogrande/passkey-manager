package app.passkey.manager;

import android.content.Context;
import android.security.keystore.*;
import android.util.*;
import java.io.*;
import java.net.*;
import java.security.KeyStore;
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
    static boolean exists(Context c) {return storage(c).getBaseFile().exists();}
    static boolean demo(Context c) {return new File(c.getNoBackupFilesDir(),"public-demo").isFile() && !exists(c);}
    static synchronized void setDemo(Context c,boolean enabled) throws Exception {
        if (exists(c)) throw new IOException("A vault is already open.");
        File f=new File(c.getNoBackupFilesDir(),"public-demo");
        if(enabled) f.createNewFile(); else if(f.exists()&&!f.delete()) throw new IOException("Could not close the demo.");
    }
    private static void save(Context c, JSONObject state) throws Exception {
        AtomicFile file=storage(c);
        FileOutputStream os=file.startWrite();
        byte[] serialized=state.toString().getBytes("UTF-8");
        try {os.write(serialized);os.getFD().sync();file.finishWrite(os);}
        catch(Exception ex){file.failWrite(os);throw ex;}
        if(!Arrays.equals(serialized,file.readFully()))throw new IOException("Vault write could not be verified.");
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
    private static JSONObject execute(Context c,JSONObject req)throws Exception{
        ProcessBuilder proc=new ProcessBuilder(c.getApplicationInfo().nativeLibraryDir+"/libpm.so");
        proc.redirectError(ProcessBuilder.Redirect.to(new File("/dev/null")));
        Map<String,String> env=proc.environment();
        env.clear();
        env.put("GOMAXPROCS","2");
        env.put("GOTRACEBACK","none");
        if(req.has("relay")){
            URI u=new URI(req.getString("relay"));
            if(!"wss".equals(u.getScheme())||u.getHost()==null||u.getUserInfo()!=null||u.getFragment()!=null)
                throw new IOException("Use a secure wss:// relay address.");
            InetAddress ip=null;
            for(InetAddress candidate:InetAddress.getAllByName(u.getHost())){
                if(candidate.isSiteLocalAddress()||candidate.isLinkLocalAddress()||candidate.isLoopbackAddress()
                        ||candidate.isMulticastAddress()||candidate.isAnyLocalAddress())continue;
                ip=candidate;
                if(ip instanceof Inet4Address)break;
            }
            if(ip==null) throw new IOException("The relay needs a public network address.");
            env.put("PM_RELAY_IP",ip.getHostAddress());
            env.put("SSL_CERT_DIR","/apex/com.android.conscrypt/cacerts:/system/etc/security/cacerts");
        }
        Process p=proc.start();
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
        }finally{watchdog.interrupt();p.destroyForcibly();}
    }
    static synchronized JSONObject call(Context c, JSONObject req)throws Exception {
        String op=req.getString("op");
        JSONObject state, secret;
        if(req.optBoolean("expectedDemo",false)!=demo(c))throw new IOException("Vault changed. Please retry.");
        if(demo(c)){
            if(!op.equals("list")&&!op.equals("get"))throw new IOException("The public demo is read-only.");
            if(op.equals("get")&&!"https://filekey.app".equals(req.optString("origin")))throw new IOException("Demo is for filekey.app only.");
            return execute(c,req.put("root",new String(read(c.getAssets().open("key.txt"),128),"UTF-8").trim())
                .put("blob",encode(read(c.getAssets().open("demo.pkv"),8192))));
        }
        if(!exists(c)){
            if("init".equals(op)){
                JSONObject initial=execute(c,new JSONObject().put("op","init"));
                state=protect(new JSONObject().put("local",initial.getString("local")));
                save(c,state.put("blob",initial.getString("blob")));
                return new JSONObject();
            }
            if("restore".equals(op)){
                String r=req.getString("root");
                if(!r.matches("[a-zA-Z0-9_-]{43}")||decode(r).length!=32||!encode(decode(r)).equals(r))throw new IOException("Check the 43-character recovery key.");
                if(r.equals(new String(read(c.getAssets().open("key.txt"),128),"UTF-8").trim()))throw new IOException("A public demo key cannot secure a vault.");
                JSONObject fetched=execute(c,req);
                state=protect(new JSONObject().put("root",r));
                save(c,state.put("blob",fetched.getString("blob")));
                return new JSONObject();
            }
            throw new IOException("Open Passkey Manager and set up a vault first.");
        }
        if(!Arrays.asList("get","create","list","identity","import","recovery","backup").contains(op))throw new IOException("Vault already exists.");
        state=new JSONObject(new String(storage(c).readFully(),"UTF-8"));
        String sealed=state.getString("blob");
        if(sealed.length()<64||sealed.length()>1398102||!encode(decode(sealed)).equals(sealed))
            throw new IOException("Damaged vault. Restore your backup on a new installation.");
        secret=unlock(state);
        req.put("blob",state.getString("blob")).put("root",secret.optString("root")).put("local",secret.optString("local"));
        JSONObject res=execute(c,req);
        if(res.has("blob")){
            if(res.getString("blob").length()>1398102)throw new IOException("Vault exceeds the 1 MiB backup limit.");
            state.put("blob",res.remove("blob"));
            save(c,state);
        }
        return res;
    }
}
