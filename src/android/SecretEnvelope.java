package nativevault.cordova.securestorage;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

/** Versioned, authenticated storage record. No Android or Cordova dependencies. */
final class SecretEnvelope {
    private static final int MAGIC = 0x45535331; // ESS1
    static final int MAX_SECRET = 4096;
    static final int MAX_RECORD = 4 + 12 + 4 + MAX_SECRET + 16;
    private static final String DOMAIN = "nativevault.cordova.securestorage:v1:";

    private SecretEnvelope() {}

    private static byte[] aad(String alias) {
        return (DOMAIN + alias).getBytes(StandardCharsets.US_ASCII);
    }

    static boolean validAlias(String alias) {
        return alias != null && alias.matches("[A-Za-z0-9][A-Za-z0-9._-]{0,127}");
    }

    static boolean validValue(String value) {
        if (value == null || value.length() < 1 || value.length() > MAX_SECRET) return false;
        for (int i = 0; i < value.length(); i++) {
            char ch = value.charAt(i);
            if (ch < 0x21 || ch > 0x7e) return false;
        }
        return true;
    }

    static byte[] seal(SecretKey key, String alias, byte[] value)
            throws GeneralSecurityException, IOException {
        if (value.length < 1 || value.length > MAX_SECRET) throw new IOException("Invalid length");
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        // Let the provider generate the IV. Android Keystore requires this for encryption.
        cipher.init(Cipher.ENCRYPT_MODE, key);
        byte[] iv = cipher.getIV();
        if (iv == null || iv.length != 12) throw new GeneralSecurityException("Invalid IV length");
        cipher.updateAAD(aad(alias));
        byte[] encrypted = cipher.doFinal(value);
        if (encrypted.length != value.length + 16) throw new GeneralSecurityException("Invalid tag length");
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        DataOutputStream out = new DataOutputStream(bytes);
        out.writeInt(MAGIC);
        out.write(iv);
        out.writeInt(encrypted.length);
        out.write(encrypted);
        out.flush();
        return bytes.toByteArray();
    }

    static byte[] open(SecretKey key, String alias, byte[] record)
            throws GeneralSecurityException, IOException {
        if (record.length < 37 || record.length > MAX_RECORD) throw new IOException("Invalid record length");
        DataInputStream in = new DataInputStream(new ByteArrayInputStream(record));
        if (in.readInt() != MAGIC) throw new IOException("Unknown record format");
        byte[] iv = new byte[12];
        in.readFully(iv);
        int length = in.readInt();
        if (length < 17 || length > MAX_SECRET + 16 || length != in.available()) {
            throw new IOException("Invalid ciphertext length");
        }
        byte[] encrypted = new byte[length];
        in.readFully(encrypted);
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(128, iv));
        cipher.updateAAD(aad(alias));
        return cipher.doFinal(encrypted);
    }
}
