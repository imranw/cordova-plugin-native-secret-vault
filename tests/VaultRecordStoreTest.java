package nativevault.cordova.securestorage;

import java.io.File;
import java.io.IOException;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.StandardOpenOption;
import java.util.Arrays;
import java.util.HashMap;
import java.util.Map;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;

/** Exercises the production record state machine with real files and substitute desktop keys. */
public final class VaultRecordStoreTest {
    private static int checks;
    private static final String VALUE = "test-secret-0123456789";
    private interface Operation { void run() throws Exception; }
    private static void check(boolean ok) { if (!ok) throw new AssertionError("Assertion " + (checks+1)); checks++; }
    private static void code(String expected, Operation operation) throws Exception {
        try { operation.run(); throw new AssertionError("Expected " + expected); }
        catch (VaultRecordStore.Failure failure) { check(expected.equals(failure.code)); }
    }
    private static void ioFailure(Operation operation) throws Exception {
        try { operation.run(); throw new AssertionError("Expected injected I/O failure"); }
        catch (IOException e) { check(true); }
    }
    private static final class TestKeys implements VaultRecordStore.Keys {
        final Map<String,SecretKey> keys = new HashMap<>();
        int generates;
        public boolean contains(String alias) { return keys.containsKey(alias); }
        public SecretKey get(String alias) throws Exception {
            if (!contains(alias)) throw new VaultRecordStore.Failure("KEY_MISSING");
            return keys.get(alias);
        }
        public SecretKey generate(String alias) throws Exception {
            if (contains(alias)) throw new AssertionError("Key replaced");
            KeyGenerator g = KeyGenerator.getInstance("AES"); g.init(256);
            SecretKey k = g.generateKey(); keys.put(alias, k); generates++; return k;
        }
    }
    private static final class Sync implements VaultRecordStore.DirectorySync {
        int calls, failAt;
        public void sync(File directory) throws Exception {
            if (++calls == failAt) throw new IOException("Injected sync failure");
            try (FileChannel c = FileChannel.open(directory.toPath(), StandardOpenOption.READ)) { c.force(true); }
        }
    }
    private static void removeTree(File dir) throws Exception {
        File[] children = dir.listFiles();
        if (children != null) for (File child : children) removeTree(child);
        Files.deleteIfExists(dir.toPath());
    }
    public static void main(String[] args) throws Exception {
        File dir = Files.createTempDirectory("vault-state-test").toFile();
        try {
            TestKeys keys = new TestKeys(); Sync sync = new Sync();
            VaultRecordStore v = new VaultRecordStore(keys, sync);
            File f = new File(dir,"normal.ess");
            code("NOT_FOUND", () -> v.read("normal", f));
            v.create("normal", f, VALUE);
            check(f.isFile()); check(!new File(f+".pending").exists());
            byte[] original = Files.readAllBytes(f.toPath()); SecretKey oldKey = keys.get("normal");
            check(VALUE.equals(v.read("normal", f)));
            code("ALREADY_EXISTS", () -> v.create("normal",f,"replacement"));
            check(Arrays.equals(original, Files.readAllBytes(f.toPath()))); check(oldKey==keys.get("normal"));
            check(keys.generates==1);

            // Key generated but no record; no regeneration possible without external recovery.
            File orphan = new File(dir,"orphan.ess"); keys.generate("orphan");
            code("INCOMPLETE_STATE", () -> v.read("orphan",orphan));
            code("INCOMPLETE_STATE", () -> v.create("orphan",orphan,VALUE));
            check(!orphan.exists());
            // Record exists but key missing (including staged records).
            for (String suffix : new String[]{"", ".pending", ".new", ".bak"}) {
                File absent = new File(dir,"missing"+suffix.length()+suffix.replace('.','x')+".ess");
                String alias = absent.getName();
                File ciphertext = new File(absent+suffix); Files.write(ciphertext.toPath(), original);
                code("KEY_MISSING", () -> v.read(alias,absent));
                code("KEY_MISSING", () -> v.create(alias,absent,VALUE));
                check(Arrays.equals(original,Files.readAllBytes(ciphertext.toPath())));
            }
            // Old v1 final records and lone AtomicFile .new/.bak records, and new staging.
            for (String suffix : new String[]{"", ".pending", ".new", ".bak"}) {
                String alias = "legacy"+suffix.replace('.','x'); File finalFile = new File(dir,alias+".ess");
                File stage = new File(finalFile+suffix);
                byte[] record = SecretEnvelope.seal(keys.generate(alias),alias,VALUE.getBytes(StandardCharsets.US_ASCII));
                Files.write(stage.toPath(),record);
                check(VALUE.equals(v.read(alias,finalFile))); check(finalFile.isFile());
                check(Arrays.equals(record,Files.readAllBytes(finalFile.toPath())));
                if (!suffix.isEmpty()) check(!stage.exists());
                code("ALREADY_EXISTS", () -> v.create(alias,finalFile,"replacement"));
            }
            // Partial record stays in place. No automatic reset and no alias reuse.
            File partial = new File(dir,"partial.ess"); File stage = new File(partial+".pending");
            keys.generate("partial"); Files.write(stage.toPath(),new byte[]{1,2,3});
            code("INTEGRITY_ERROR", () -> v.read("partial",partial));
            code("INTEGRITY_ERROR", () -> v.create("partial",partial,VALUE));
            check(!partial.exists()); check(stage.length()==3);
            // Two candidates are ambiguous, even when one is valid. Preserve both.
            File competing = new File(f+".pending"); Files.write(competing.toPath(),original);
            code("INCOMPLETE_STATE", () -> v.read("normal", f));
            code("INCOMPLETE_STATE", () -> v.create("normal", f, VALUE));
            check(f.exists() && competing.exists()); Files.delete(competing.toPath());
            // Tampering and alias substitution fail before promotion.
            File bad = new File(dir,"bad.ess"); File badStage = new File(bad+".pending");
            byte[] badRecord = SecretEnvelope.seal(keys.generate("bad"),"bad",VALUE.getBytes(StandardCharsets.US_ASCII));
            badRecord[badRecord.length-1] ^= 1; Files.write(badStage.toPath(),badRecord);
            code("INTEGRITY_ERROR", () -> v.read("bad",bad)); check(!bad.exists() && badStage.exists());
            File swapped = new File(dir,"swapped.ess"); keys.keys.put("swapped",oldKey);
            Files.write(new File(swapped+".pending").toPath(),original);
            code("INTEGRITY_ERROR", () -> v.read("swapped",swapped)); check(!swapped.exists());
            // Exercise actual failure points: before promotion, after rename, after final read.
            for (int point=1;point<=3;point++) {
                final String alias = "fault"+point; File fault = new File(dir,alias+".ess");
                sync.failAt=sync.calls+point;
                ioFailure(() -> v.create(alias,fault,VALUE));
                SecretKey k=keys.get(alias); int n=keys.generates;
                sync.failAt=0;
                check(VALUE.equals(v.read(alias,fault))); check(k==keys.get(alias)); check(n==keys.generates);
                check(fault.isFile()); check(!new File(fault+".pending").exists());
                code("ALREADY_EXISTS", () -> v.create(alias,fault,"replacement"));
            }
            // Failed sync during recovery is recoverable on subsequent reads.
            File again = new File(dir,"again.ess"); File againStage = new File(again+".pending");
            Files.write(againStage.toPath(),SecretEnvelope.seal(keys.generate("again"),"again",VALUE.getBytes(StandardCharsets.US_ASCII)));
            sync.failAt=sync.calls+1; ioFailure(() -> v.read("again",again)); check(againStage.exists());
            sync.failAt=0; check(VALUE.equals(v.read("again",again)));
            // Maximum sizes and existing ASCII contract.
            String maxAlias = "a".repeat(128); String maxValue = "x".repeat(4096);
            File max = new File(dir,maxAlias+".ess"); v.create(maxAlias,max,maxValue);
            check(maxValue.equals(v.read(maxAlias,max)));
            System.out.println("VaultRecordStore tests passed: "+checks+" assertions (desktop keys and real files).");
        } finally { removeTree(dir); }
    }
}
