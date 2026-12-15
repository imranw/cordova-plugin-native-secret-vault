package nativevault.cordova.securestorage;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.io.IOException;
import java.util.Arrays;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;

public final class SecretEnvelopeTest {
    private static int assertions = 0;
    private static void check(boolean result) {
        assertions++;
        if (!result) throw new AssertionError("Assertion " + assertions);
    }
    private interface Task { void run() throws Exception; }
    private static void rejected(Task task) throws Exception {
        try { task.run(); } catch (GeneralSecurityException | IOException expected) { assertions++; return; }
        throw new AssertionError("Expected rejection");
    }
    public static void main(String[] args) throws Exception {
        KeyGenerator generator = KeyGenerator.getInstance("AES");
        generator.init(256);
        SecretKey key = generator.generateKey();
        SecretKey wrong = generator.generateKey();
        String alias = "test.main";
        byte[] value = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".getBytes(StandardCharsets.US_ASCII);
        byte[] record = SecretEnvelope.seal(key, alias, value);
        check(Arrays.equals(value, SecretEnvelope.open(key, alias, record)));
        check(!Arrays.equals(record, SecretEnvelope.seal(key, alias, value)));
        rejected(() -> SecretEnvelope.open(wrong, alias, record));
        rejected(() -> SecretEnvelope.open(key, "test.sync", record));
        for (int i = 0; i < record.length; i++) {
            byte[] changed = record.clone(); changed[i] ^= 1;
            rejected(() -> SecretEnvelope.open(key, alias, changed));
        }
        for (int i = 0; i < record.length; i++) {
            final byte[] truncated = Arrays.copyOf(record, i);
            rejected(() -> SecretEnvelope.open(key, alias, truncated));
        }
        rejected(() -> SecretEnvelope.open(key, alias, Arrays.copyOf(record, record.length + 1)));
        byte[] max = new byte[4096]; Arrays.fill(max, (byte)'x');
        check(Arrays.equals(max, SecretEnvelope.open(key, alias, SecretEnvelope.seal(key, alias, max))));
        rejected(() -> SecretEnvelope.seal(key, alias, new byte[4097]));
        rejected(() -> SecretEnvelope.seal(key, alias, new byte[0]));
        check(SecretEnvelope.validAlias("app.main.db.key.v1"));
        check(!SecretEnvelope.validAlias("../x"));
        check(!SecretEnvelope.validAlias("x/y"));
        check(!SecretEnvelope.validAlias(""));
        check(!SecretEnvelope.validAlias(null));
        check(!SecretEnvelope.validAlias(new String(new char[129]).replace('\0','a')));
        check(SecretEnvelope.validValue("a-._0123!"));
        check(!SecretEnvelope.validValue("a b"));
        check(!SecretEnvelope.validValue("\n"));
        check(!SecretEnvelope.validValue("\u00e9"));
        check(!SecretEnvelope.validValue(""));
        check(!SecretEnvelope.validValue(null));
        System.out.println("Envelope tests passed: " + assertions + " assertions (desktop JCA, not Android Keystore).");
    }
}
