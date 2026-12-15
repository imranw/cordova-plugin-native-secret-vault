package nativevault.cordova.securestorage;

import android.content.Context;
import android.os.Build;
import android.os.UserManager;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.security.keystore.KeyPermanentlyInvalidatedException;
import android.security.keystore.UserNotAuthenticatedException;
import android.util.AtomicFile;
import org.apache.cordova.CallbackContext;
import org.apache.cordova.CordovaPlugin;
import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.Key;
import java.security.KeyStore;
import java.security.SecureRandom;
import java.util.Arrays;
import javax.crypto.AEADBadTagException;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;

public final class NativeSecretVault extends CordovaPlugin {
    // Cordova runs in one application process. Serialise all instances in that process.
    private static final Object LOCK = new Object();
    private static final String PREFIX = "nativevault.cordova.securestorage.v1.";
    private static final String DIRECTORY = "native-secret-vault-v1";
    private static final char[] HEX = "0123456789abcdef".toCharArray();

    private static final class Failure extends Exception {
        final String code;
        Failure(String code) { super(code); this.code = code; }
    }

    @Override
    public boolean execute(final String action, final JSONArray args, final CallbackContext callback) {
        if (!"generate".equals(action) && !"set".equals(action) &&
                !"get".equals(action) && !"exists".equals(action)) return false;
        cordova.getThreadPool().execute(() -> {
            synchronized (LOCK) {
                try {
                    if (args.length() != ("set".equals(action) ? 2 : 1)) throw new Failure("INVALID_ARGUMENT");
                    Object first = args.opt(0);
                    if (!(first instanceof String) || !SecretEnvelope.validAlias((String) first)) {
                        throw new Failure("INVALID_ARGUMENT");
                    }
                    String alias = (String) first;
                    String supplied = null;
                    if ("set".equals(action)) {
                        Object second = args.opt(1);
                        if (!(second instanceof String) || !SecretEnvelope.validValue((String) second)) {
                            throw new Failure("INVALID_ARGUMENT");
                        }
                        supplied = (String) second;
                    }
                    if (Build.VERSION.SDK_INT < 24) throw new Failure("UNSUPPORTED_PLATFORM");
                    Context context = cordova.getActivity().getApplicationContext();
                    UserManager users = (UserManager) context.getSystemService(Context.USER_SERVICE);
                    if (users == null || !users.isUserUnlocked()) throw new Failure("UNAVAILABLE");
                    
                    // Require credential-protected application storage.
                    if (context.isDeviceProtectedStorage()) {
                        throw new Failure("UNAVAILABLE");
                    }      
                    
                    File directory = new File(context.getNoBackupFilesDir(), DIRECTORY);
                    if (!directory.isDirectory() && !directory.mkdir() && !directory.isDirectory()) {
                        throw new Failure("STORAGE_ERROR");
                    }
                    KeyStore store = KeyStore.getInstance("AndroidKeyStore");
                    store.load(null);
                    File file = new File(directory, alias + ".ess");
                    if ("get".equals(action) || "exists".equals(action)) {
                        try {
                            String value = read(store, alias, file);
                            if ("get".equals(action)) callback.success(value);
                            else callback.sendPluginResult(new org.apache.cordova.PluginResult(
                                    org.apache.cordova.PluginResult.Status.OK, true));
                        } catch (Failure failure) {
                            if ("exists".equals(action) && "NOT_FOUND".equals(failure.code)) {
                                callback.sendPluginResult(new org.apache.cordova.PluginResult(
                                        org.apache.cordova.PluginResult.Status.OK, false));
                            } else throw failure;
                        }
                    } else {
                        String value = "generate".equals(action) ? randomSecret() : supplied;
                        create(store, alias, file, value);
                        if ("generate".equals(action)) callback.success(value);
                        else callback.sendPluginResult(new org.apache.cordova.PluginResult(
                                org.apache.cordova.PluginResult.Status.OK, true));
                    }
                } catch (Failure failure) {
                    error(callback, failure.code);
                } catch (UserNotAuthenticatedException e) {
                    error(callback, "UNAVAILABLE");
                } catch (KeyPermanentlyInvalidatedException e) {
                    error(callback, "KEY_INVALID");
                } catch (AEADBadTagException e) {
                    error(callback, "INTEGRITY_ERROR");
                } catch (Exception e) {
                    // Never send provider exception text, arguments or secrets to logs or JS.
                    error(callback, "STORAGE_ERROR");
                }
            }
        });
        return true;
    }

    private static void error(CallbackContext callback, String code) {
        JSONObject result = new JSONObject();
        try { result.put("code", code); }
        catch (JSONException impossible) { callback.error("STORAGE_ERROR"); return; }
        callback.error(result);
    }

    private static String randomSecret() {
        byte[] raw = new byte[32];
        char[] encoded = new char[64];
        try {
            new SecureRandom().nextBytes(raw);
            for (int i = 0; i < raw.length; i++) {
                int v = raw[i] & 0xff;
                encoded[2*i] = HEX[v >>> 4];
                encoded[2*i+1] = HEX[v & 15];
            }
            return new String(encoded);
        } finally {
            Arrays.fill(raw, (byte) 0);
            Arrays.fill(encoded, '\0');
        }
    }

    private static boolean hasRecord(File file) {
        return file.exists() || new File(file.getPath() + ".bak").exists()
                || new File(file.getPath() + ".new").exists();
    }

    private static SecretKey getKey(KeyStore store, String alias) throws Exception {
        Key key = store.getKey(PREFIX + alias, null);
        if (key == null) throw new Failure("KEY_MISSING");
        if (!(key instanceof SecretKey)) throw new Failure("KEY_INVALID");
        return (SecretKey) key;
    }

    private static String read(KeyStore store, String alias, File file) throws Exception {
        boolean record = hasRecord(file);
        boolean key = store.containsAlias(PREFIX + alias);
        if (!record && !key) throw new Failure("NOT_FOUND");
        if (!record) throw new Failure("INCOMPLETE_STATE");
        if (!key) throw new Failure("KEY_MISSING");
        byte[] sealed;
        // Do not treat an incomplete or unreadable record as a missing secret.
        try (FileInputStream in = new AtomicFile(file).openRead()) {
            ByteArrayOutputStream bytes = new ByteArrayOutputStream();
            byte[] chunk = new byte[1024];
            int n;
            while ((n = in.read(chunk)) != -1) {
                if (bytes.size() + n > SecretEnvelope.MAX_RECORD) throw new Failure("INTEGRITY_ERROR");
                bytes.write(chunk, 0, n);
            }
            sealed = bytes.toByteArray();
        } catch (IOException e) {
            throw new Failure("INCOMPLETE_STATE");
        }
        SecretKey wrappingKey = getKey(store, alias);
        byte[] clear;
        try { clear = SecretEnvelope.open(wrappingKey, alias, sealed); }
        catch (IOException e) { throw new Failure("INTEGRITY_ERROR"); }
        try {
            String value = new String(clear, StandardCharsets.US_ASCII);
            if (!SecretEnvelope.validValue(value)) throw new Failure("INTEGRITY_ERROR");
            return value;
        } finally { Arrays.fill(clear, (byte) 0); }
    }

    private static void create(KeyStore store, String alias, File file, String value) throws Exception {
        boolean record = hasRecord(file);
        boolean key = store.containsAlias(PREFIX + alias);
        if (record || key) {
            // Inspect existing state rather than ever replacing it.
            read(store, alias, file);
            throw new Failure("ALREADY_EXISTS");
        }
        KeyGenerator generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore");
        generator.init(new KeyGenParameterSpec.Builder(PREFIX + alias,
                KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
                .setKeySize(256)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setRandomizedEncryptionRequired(true)
                .setUserAuthenticationRequired(false)
                .build());
        SecretKey wrappingKey = generator.generateKey();
        // If interrupted after this point, leave evidence of the incomplete operation.
        // Never delete/recreate a key automatically, even when storage fails.
        byte[] clear = value.getBytes(StandardCharsets.US_ASCII);
        byte[] sealed;
        try { sealed = SecretEnvelope.seal(wrappingKey, alias, clear); }
        finally { Arrays.fill(clear, (byte) 0); }
        AtomicFile atomic = new AtomicFile(file);
        FileOutputStream out = null;
        try {
            out = atomic.startWrite();
            out.write(sealed);
            out.getFD().sync();
            atomic.finishWrite(out);
            out = null;
        } finally {
            if (out != null) atomic.failWrite(out);
        }
        // AtomicFile finishWrite does not report every failure on every OS version.
        // Re-read, authenticate and verify before acknowledging success.
        if (!value.equals(read(store, alias, file))) throw new Failure("INTEGRITY_ERROR");
    }
}
