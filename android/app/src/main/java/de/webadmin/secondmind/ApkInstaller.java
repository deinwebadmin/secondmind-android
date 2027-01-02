package de.webadmin.secondmind;

import android.content.Intent;
import android.net.Uri;
import android.provider.Settings;
import android.util.Log;

import androidx.core.content.FileProvider;

import com.getcapacitor.JSObject;
import com.getcapacitor.PluginCall;

import java.io.BufferedInputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.security.MessageDigest;

/**
 * In-App-Update: laedt die neue APK in den Cache, prueft die mitgelieferte
 * SHA-256-Pruefsumme und oeffnet den System-Installer. Bei Fehlern Fallback:
 * Download-URL im Browser oeffnen.
 */
public class ApkInstaller {

    public void installApk(SecondMindPlugin plugin, PluginCall call) {
        String url = call.getString("url");
        if (url == null || !url.startsWith("https://")) {
            call.reject("ungültige Download-URL");
            return;
        }

        if (!plugin.getContext().getPackageManager().canRequestPackageInstalls()) {
            try {
                Intent perm = new Intent(Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES,
                    Uri.parse("package:" + plugin.getContext().getPackageName()));
                plugin.getActivity().startActivity(perm);
            } catch (Exception e) {
                Log.w("secondmind", "Einstellungen für unbekannte Quellen nicht erreichbar", e);
            }
            call.reject("permission-required");
            return;
        }

        final PluginCall theCall = call;
        final String expectedDigest = call.getString("digest");
        new Thread(() -> {
            try {
                File out = new File(plugin.getContext().getCacheDir(), "secondmind-update.apk");
                HttpURLConnection con = (HttpURLConnection) new URL(url).openConnection();
                con.setConnectTimeout(15000);
                con.setReadTimeout(120000);
                con.setRequestProperty("User-Agent", "secondmind-updater");
                con.connect();
                try (InputStream in = new BufferedInputStream(con.getInputStream());
                     OutputStream os = new FileOutputStream(out)) {
                    byte[] buf = new byte[8192];
                    int n;
                    while ((n = in.read(buf)) > 0) os.write(buf, 0, n);
                }
                con.disconnect();
                if (out.length() < 1_000_000) {
                    throw new Exception("Datei unvollständig (" + out.length() + " Bytes)");
                }

                // Integrität: mitgelieferte SHA-256-Prüfsumme prüfen; bei Mismatch
                // wird die Installation abgebrochen (kein automatisches Öffnen).
                final boolean unverified = (expectedDigest == null || expectedDigest.isEmpty());
                if (!unverified) {
                    String actual = sha256(out);
                    if (!actual.equalsIgnoreCase(expectedDigest.trim())) {
                        plugin.getActivity().runOnUiThread(() -> theCall.reject("Prüfsumme falsch"));
                        return;
                    }
                }

                Uri uri = FileProvider.getUriForFile(plugin.getContext(),
                    plugin.getContext().getPackageName() + ".fileprovider", out);
                Intent i = new Intent(Intent.ACTION_VIEW);
                i.setDataAndType(uri, "application/vnd.android.package-archive");
                i.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION | Intent.FLAG_ACTIVITY_NEW_TASK);
                plugin.getActivity().startActivity(i);

                JSObject res = new JSObject();
                res.put("ok", true);
                res.put("file", out.getAbsolutePath());
                res.put("unverified", unverified);
                plugin.getActivity().runOnUiThread(() -> theCall.resolve(res));
            } catch (Exception e) {
                // Fallback: Download-URL im Browser öffnen – Chrome lädt die APK,
                // der Nutzer installiert sie aus den Benachrichtigungen/Downloads.
                try {
                    Intent b = new Intent(Intent.ACTION_VIEW, Uri.parse(url));
                    b.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
                    plugin.getContext().startActivity(b);
                    JSObject res = new JSObject();
                    res.put("ok", true);
                    res.put("fallback", "browser");
                    plugin.getActivity().runOnUiThread(() -> theCall.resolve(res));
                } catch (Exception e2) {
                    final String msg = e.getMessage();
                    plugin.getActivity().runOnUiThread(() -> theCall.reject("Download fehlgeschlagen: " + msg));
                }
            }
        }, "secondmind-update").start();
    }

    /** SHA-256 (Hex) einer Datei – für die Integritätsprüfung beim APK-Update. */
    private static String sha256(File f) {
        try (InputStream in = new BufferedInputStream(new FileInputStream(f))) {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] buf = new byte[8192];
            int n;
            while ((n = in.read(buf)) > 0) md.update(buf, 0, n);
            StringBuilder sb = new StringBuilder();
            for (byte b : md.digest()) sb.append(String.format("%02x", b & 0xff));
            return sb.toString();
        } catch (Exception e) {
            return "";
        }
    }
}
