package de.webadmin.secondmind;

import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.util.Base64;

import com.getcapacitor.JSObject;
import com.getcapacitor.PluginCall;

import java.nio.charset.StandardCharsets;
import java.security.KeyStore;

import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

/**
 * Token-Speicher im Android-Keystore: AES-256-GCM mit Geraete-Schluessel.
 * Format: IV (12 Byte) || Chiffretext inkl. GCM-Tag, Base64-kodiert.
 */
public class SecureStore {

    private static final String KEY_ALIAS = "secondmind-secret";

    public void encrypt(PluginCall call) {
        String value = call.getString("value");
        if (value == null) { call.reject("Kein Wert"); return; }
        try {
            SecretKey key = getOrCreateKey();
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE, key);
            byte[] iv = cipher.getIV();
            byte[] ct = cipher.doFinal(value.getBytes(StandardCharsets.UTF_8));

            byte[] joined = new byte[iv.length + ct.length];
            System.arraycopy(iv, 0, joined, 0, iv.length);
            System.arraycopy(ct, 0, joined, iv.length, ct.length);

            JSObject res = new JSObject();
            res.put("value", Base64.encodeToString(joined, Base64.NO_WRAP));
            call.resolve(res);
        } catch (Exception e) {
            call.reject("Verschlüsselung fehlgeschlagen: " + e.getMessage());
        }
    }

    public void decrypt(PluginCall call) {
        String value = call.getString("value");
        if (value == null) { call.reject("Kein Wert"); return; }
        try {
            SecretKey key = getOrCreateKey();
            byte[] joined = Base64.decode(value, Base64.NO_WRAP);
            if (joined.length < 13) { call.reject("Ungültige Daten"); return; }

            byte[] iv = new byte[12];
            byte[] ct = new byte[joined.length - 12];
            System.arraycopy(joined, 0, iv, 0, 12);
            System.arraycopy(joined, 12, ct, 0, ct.length);

            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(128, iv));
            byte[] plain = cipher.doFinal(ct);

            JSObject res = new JSObject();
            res.put("value", new String(plain, StandardCharsets.UTF_8));
            call.resolve(res);
        } catch (Exception e) {
            call.reject("Entschlüsselung fehlgeschlagen: " + e.getMessage());
        }
    }

    private SecretKey getOrCreateKey() throws Exception {
        KeyStore ks = KeyStore.getInstance("AndroidKeyStore");
        ks.load(null);
        if (ks.containsAlias(KEY_ALIAS)) {
            return ((KeyStore.SecretKeyEntry) ks.getEntry(KEY_ALIAS, null)).getSecretKey();
        }
        KeyGenerator kg = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore");
        kg.init(new KeyGenParameterSpec.Builder(
                KEY_ALIAS,
                KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .build());
        return kg.generateKey();
    }
}
