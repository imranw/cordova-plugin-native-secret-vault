package nativevault.cordova.securestorage;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import javax.crypto.AEADBadTagException;
import javax.crypto.SecretKey;

/** Create-only storage state machine. Call under the plugin's process-wide lock. */
final class VaultRecordStore {
    static final class Failure extends Exception {
        final String code;
        Failure(String code) { super(code); this.code = code; }
    }
    interface Keys {
        boolean contains(String alias) throws Exception;
        SecretKey get(String alias) throws Exception;
        SecretKey generate(String alias) throws Exception;
    }
    interface DirectorySync { void sync(File directory) throws Exception; }
    private final Keys keys;
    private final DirectorySync sync;

    VaultRecordStore(Keys keys, DirectorySync sync) { this.keys = keys; this.sync = sync; }

    private static File pending(File file) { return new File(file.getPath() + ".pending"); }
    private static File[] candidates(File file) {
        return new File[] {file, pending(file), new File(file.getPath() + ".new"), new File(file.getPath() + ".bak")};
    }

    // Never guess which of several records is authoritative. Never use AtomicFile.openRead(),
    // which can replace/delete files before the contents have been authenticated.
    private static File record(File file) throws Failure {
        File found = null;
        for (File candidate : candidates(file)) {
            if (!candidate.exists()) continue;
            if (found != null) throw new Failure("INCOMPLETE_STATE");
            found = candidate;
        }
        return found;
    }

    private static String authenticate(SecretKey key, String alias, File file) throws Exception {
        byte[] sealed;
        try (FileInputStream in = new FileInputStream(file)) {
            ByteArrayOutputStream bytes = new ByteArrayOutputStream();
            byte[] chunk = new byte[1024];
            int n;
            while ((n = in.read(chunk)) != -1) {
                if (bytes.size() + n > SecretEnvelope.MAX_RECORD) throw new Failure("INTEGRITY_ERROR");
                bytes.write(chunk, 0, n);
            }
            sealed = bytes.toByteArray();
        } catch (IOException e) { throw new Failure("INCOMPLETE_STATE"); }
        byte[] clear;
        try { clear = SecretEnvelope.open(key, alias, sealed); }
        catch (IOException | AEADBadTagException e) { throw new Failure("INTEGRITY_ERROR"); }
        try {
            // Explicitly reject non-ASCII bytes before decoding.
            for (byte b : clear) if (b < 0x21 || b > 0x7e) throw new Failure("INTEGRITY_ERROR");
            String value = new String(clear, StandardCharsets.US_ASCII);
            if (!SecretEnvelope.validValue(value)) throw new Failure("INTEGRITY_ERROR");
            return value;
        } finally { Arrays.fill(clear, (byte) 0); }
    }

    private void promote(File staged, File file) throws Exception {
        // Both paths are in the same app-private directory; caller holds the process lock.
        // A second process is unsupported. Never intentionally overwrite an existing record.
        if (file.exists() || !staged.renameTo(file)) throw new Failure("STORAGE_ERROR");
        sync.sync(file.getParentFile());
    }

    String read(String alias, File file) throws Exception {
        File source = record(file);
        boolean key = keys.contains(alias);
        if (source == null && !key) throw new Failure("NOT_FOUND");
        if (source == null) throw new Failure("INCOMPLETE_STATE");
        if (!key) throw new Failure("KEY_MISSING");
        SecretKey wrappingKey = keys.get(alias);
        String value = authenticate(wrappingKey, alias, source);
        // An authenticated, sole staged record can safely be finished without changing its key
        // or secret. A partial or ambiguous record remains untouched, requiring recovery.
        if (!source.equals(file)) {
            try (FileInputStream in = new FileInputStream(source)) { in.getFD().sync(); }
            sync.sync(file.getParentFile());
            promote(source, file);
            if (!value.equals(authenticate(wrappingKey, alias, file))) throw new Failure("INTEGRITY_ERROR");
        } else {
            // Also cover a prior successful rename whose directory sync/callback failed.
            sync.sync(file.getParentFile());
        }
        return value;
    }

    void create(String alias, File file, String value) throws Exception {
        if (record(file) != null || keys.contains(alias)) {
            read(alias, file);
            throw new Failure("ALREADY_EXISTS");
        }
        SecretKey wrappingKey = keys.generate(alias);
        // A crash after generation but before a complete authenticated record is durable is
        // unrecoverable without external knowledge. Never delete/recreate that key automatically.
        byte[] clear = value.getBytes(StandardCharsets.US_ASCII);
        byte[] sealed;
        try { sealed = SecretEnvelope.seal(wrappingKey, alias, clear); }
        finally { Arrays.fill(clear, (byte) 0); }
        File stage = pending(file);
        if (!stage.createNewFile()) throw new Failure("INCOMPLETE_STATE");
        try (FileOutputStream out = new FileOutputStream(stage)) {
            out.write(sealed);
            out.getFD().sync();
        }
        // Persist the staging directory entry before promoting; preserve it on any failure.
        sync.sync(file.getParentFile());
        if (!value.equals(authenticate(keys.get(alias), alias, stage))) throw new Failure("INTEGRITY_ERROR");
        promote(stage, file);
        if (!value.equals(read(alias, file))) throw new Failure("INTEGRITY_ERROR");
    }
}
