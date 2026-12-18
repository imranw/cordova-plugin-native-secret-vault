package nativevault.cordova.securestorage;

import android.app.Activity;
import android.content.Context;
import android.os.Build;
import android.os.UserManager;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.security.keystore.KeyPermanentlyInvalidatedException;
import android.security.keystore.UserNotAuthenticatedException;
import android.system.Os;
import android.system.OsConstants;
import java.io.FileDescriptor;
import java.io.IOException;
import java.util.concurrent.RejectedExecutionException;
import nativevault.cordova.securestorage.VaultRecordStore.Failure;
import org.apache.cordova.CallbackContext;
import org.apache.cordova.CordovaPlugin;
import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;
import java.io.File;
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


    @Override
    public boolean execute(final String action, final JSONArray args, final CallbackContext callback) {
        if (!"generate".equals(action) && !"set".equals(action) &&
                !"get".equals(action) && !"exists".equals(action)) return false;
        try {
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
                        Activity activity = cordova.getActivity();
                        if (activity == null) throw new Failure("UNAVAILABLE");
                        Context context = activity.getApplicationContext();
                        if (context == null) throw new Failure("UNAVAILABLE");
                        UserManager users = (UserManager) context.getSystemService(Context.USER_SERVICE);
                        if (users == null || !users.isUserUnlocked()) throw new Failure("UNAVAILABLE");
                        // Public API 24: reject device-protected storage, do not use hidden APIs.
                        if (context.isDeviceProtectedStorage()) throw new Failure("UNAVAILABLE");
                        File parent = context.getNoBackupFilesDir();
                        if (parent == null || !parent.isDirectory()) throw new Failure("UNAVAILABLE");
                        File directory = new File(parent, DIRECTORY);
                        if (!directory.isDirectory() && !directory.mkdir() && !directory.isDirectory()) {
                            throw new Failure("STORAGE_ERROR");
                        }
                        syncDirectory(parent);
                        KeyStore store = KeyStore.getInstance("AndroidKeyStore");
                        store.load(null);
                        VaultRecordStore records = new VaultRecordStore(new AndroidKeys(store), NativeSecretVault::syncDirectory);
                        File file = new File(directory, alias + ".ess");
                        if ("get".equals(action) || "exists".equals(action)) {
                            try {
                                String value = records.read(alias, file);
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
                            records.create(alias, file, value);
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
                    } catch (LinkageError e) {
                        error(callback, "STORAGE_ERROR");
                    } catch (Exception e) {
                        // Never send provider exception text, arguments or secrets to logs or JS.
                        error(callback, "STORAGE_ERROR");
                    }
                }
            });
        } catch (RejectedExecutionException e) {
            error(callback, "UNAVAILABLE");
        } catch (LinkageError | RuntimeException e) {
            error(callback, "STORAGE_ERROR");
        }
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

    // Public Android API 21. Failure is not silently ignored: no successful create is
    // acknowledged until the record and directory entry have been synchronised.
    private static void syncDirectory(File directory) throws Exception {
        FileDescriptor fd = Os.open(directory.getAbsolutePath(), OsConstants.O_RDONLY, 0);
        try {
            if (!OsConstants.S_ISDIR(Os.fstat(fd).st_mode)) {
                throw new IOException("Expected a directory");
            }
            Os.fsync(fd);
        } finally { Os.close(fd); }
    }

    private static final class AndroidKeys implements VaultRecordStore.Keys {
        private final KeyStore store;
        AndroidKeys(KeyStore store) { this.store = store; }
        public boolean contains(String alias) throws Exception {
            return store.containsAlias(PREFIX + alias);
        }
        public SecretKey get(String alias) throws Exception {
            Key key = store.getKey(PREFIX + alias, null);
            if (key == null) throw new Failure("KEY_MISSING");
            if (!(key instanceof SecretKey)) throw new Failure("KEY_INVALID");
            return (SecretKey) key;
        }
        public SecretKey generate(String alias) throws Exception {
            if (contains(alias)) throw new Failure("INCOMPLETE_STATE");
            KeyGenerator generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore");
            generator.init(new KeyGenParameterSpec.Builder(PREFIX + alias,
                    KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
                    .setKeySize(256)
                    .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                    .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                    .setRandomizedEncryptionRequired(true)
                    .setUserAuthenticationRequired(false)
                    .build());
            return generator.generateKey();
        }
    }
}
