import android.os.Build;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyInfo;
import android.security.keystore.KeyProperties;
import java.io.EOFException;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.KeyStore;
import java.security.Security;
import java.util.Arrays;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.GCMParameterSpec;

/** Termux UID only: wrap one Zephyr LAN PSK using the local AndroidKeyStore. */
public final class ZephyrLanKey {
    private static final String PROVIDER = "AndroidKeyStore";
    private static final String ALIAS = "io.github.eirawalker.zephyr.lan.v1";
    private static final byte[] CONTEXT = "zephyr-lan-keystore-v1".getBytes(StandardCharsets.US_ASCII);
    private static final int KEY_BYTES = 32, GCM_IV = 12, GCM_TAG = 16;

    public static void main(String[] args) {
        try {
            if (Build.VERSION.SDK_INT < 35 || args.length != 1) throw new IllegalArgumentException();
            run(args[0]);
        } catch (Exception | LinkageError failure) {
            System.err.println("Zephyr AndroidKeyStore: " + failure.getClass().getSimpleName());
            System.exit(1);
        }
    }

    private static byte[] readExact(int size) throws IOException {
        byte[] bytes = new byte[size];
        int pos = 0;
        try {
            while (pos < bytes.length) {
                int n = System.in.read(bytes, pos, bytes.length - pos);
                if (n <= 0) throw new EOFException();
                pos += n;
            }
            if (System.in.read() != -1) throw new IOException("Extra bytes");
            return bytes;
        } catch (IOException e) {
            Arrays.fill(bytes, (byte) 0);
            throw e;
        }
    }

    private static void run(String mode) throws Exception {
        boolean seal = "seal".equals(mode);
        if (!seal && !"open".equals(mode)) throw new IllegalArgumentException();
        byte[] input = readExact(seal ? KEY_BYTES : GCM_IV + KEY_BYTES + GCM_TAG);
        try {
            if (Security.getProvider(PROVIDER) == null) {
                Class.forName("android.security.keystore2.AndroidKeyStoreProvider").getMethod("install").invoke(null);
            }
            KeyStore store = KeyStore.getInstance(PROVIDER);
            store.load(null);
            SecretKey key;
            if (seal && !store.containsAlias(ALIAS)) {
                KeyGenerator generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, PROVIDER);
                generator.init(new KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
                        .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                        .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                        .setRandomizedEncryptionRequired(true).setUnlockedDeviceRequired(true).setKeySize(256).build());
                key = generator.generateKey();
            } else {
                key = (SecretKey) store.getKey(ALIAS, null);
            }
            if (key == null || key.getEncoded() != null) throw new IllegalStateException("No non-exportable key");
            KeyInfo info = (KeyInfo) SecretKeyFactory.getInstance("AES", PROVIDER).getKeySpec(key, KeyInfo.class);
            int level = info.getSecurityLevel();
            if (info.getKeySize() != KEY_BYTES * 8 || (level != KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT
                    && level != KeyProperties.SECURITY_LEVEL_STRONGBOX)) throw new IllegalStateException("Unsupported key");
            Cipher gcm = Cipher.getInstance("AES/GCM/NoPadding");
            if (seal) {
                gcm.init(Cipher.ENCRYPT_MODE, key);
                gcm.updateAAD(CONTEXT);
                byte[] iv = gcm.getIV();
                byte[] ct = gcm.doFinal(input);
                if (iv.length != GCM_IV || ct.length != KEY_BYTES + GCM_TAG) throw new IllegalStateException();
                System.out.write(iv);
                System.out.write(ct);
            } else {
                gcm.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(128, input, 0, GCM_IV));
                gcm.updateAAD(CONTEXT);
                byte[] decoded = gcm.doFinal(input, GCM_IV, input.length - GCM_IV);
                try {
                    if (decoded.length != KEY_BYTES) throw new IllegalStateException();
                    System.out.write(decoded);
                } finally {
                    Arrays.fill(decoded, (byte) 0);
                }
            }
            System.out.flush();
            if (System.out.checkError()) throw new IOException("Pipe write failed");
        } finally {
            Arrays.fill(input, (byte) 0);
        }
    }
}
