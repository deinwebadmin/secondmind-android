package de.webadmin.secondmind;

import android.util.Log;

import com.getcapacitor.JSArray;
import com.getcapacitor.JSObject;
import com.getcapacitor.PluginCall;

import org.json.JSONException;

import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

/**
 * WLAN-Pairing (Stufe 3): schickt den verschluesselten Schluessel per POST
 * an die IPv4-Kandidaten aus dem QR-Code, je mit 2 s Timeout. Der Koerper ist
 * nur Chiffretext – das Session-Secret steht ausschliesslich im QR-Code.
 */
public class PairingTransport {

    private static final int PAIR_TIMEOUT_MS = 2000;      // je Zieladresse (D.5 Stufe 3)

    public void pairSend(SecondMindPlugin plugin, PluginCall call) {
        JSArray ips = call.getArray("ips");
        int port = call.getInt("port", 0);
        String body = call.getString("body");

        final List<String> ziele = new ArrayList<>();
        if (ips != null) {
            for (int i = 0; i < ips.length(); i++) {
                try {
                    String ip = ips.getString(i);
                    if (ip != null && ip.matches("\\d{1,3}(\\.\\d{1,3}){3}")) ziele.add(ip);
                } catch (JSONException e) {
                    // unbrauchbarer Eintrag wird übersprungen
                    Log.w("secondmind", "Ungültige IP im Pairing-QR", e);
                }
            }
        }
        if (ziele.isEmpty() || port <= 0 || body == null || body.isEmpty()) {
            call.reject("keine Zieladresse im QR-Code");
            return;
        }

        final PluginCall theCall = call;
        final byte[] bytes = body.getBytes(StandardCharsets.UTF_8);

        new Thread(() -> {
            for (String ip : ziele) {
                HttpURLConnection con = null;
                try {
                    URL url = new URL("http://" + ip + ":" + port + "/");
                    con = (HttpURLConnection) url.openConnection();
                    con.setConnectTimeout(PAIR_TIMEOUT_MS);
                    con.setReadTimeout(PAIR_TIMEOUT_MS);
                    con.setRequestMethod("POST");
                    con.setDoOutput(true);
                    con.setRequestProperty("Content-Type", "text/plain; charset=utf-8");
                    con.setFixedLengthStreamingMode(bytes.length);
                    try (OutputStream os = con.getOutputStream()) { os.write(bytes); }
                    int code = con.getResponseCode();
                    if (code >= 200 && code < 300) {
                        JSObject ok = new JSObject();
                        ok.put("ok", true);
                        plugin.getActivity().runOnUiThread(() -> theCall.resolve(ok));
                        return;
                    }
                } catch (Exception e) {
                    // nächster Kandidat
                    Log.w("secondmind", "Pairing-Ziel nicht erreichbar: " + ip, e);
                } finally {
                    if (con != null) con.disconnect();
                }
            }
            JSObject fehler = new JSObject();
            fehler.put("ok", false);
            fehler.put("error", "nicht_erreichbar");
            plugin.getActivity().runOnUiThread(() -> theCall.resolve(fehler));
        }, "secondmind-pair").start();
    }
}
