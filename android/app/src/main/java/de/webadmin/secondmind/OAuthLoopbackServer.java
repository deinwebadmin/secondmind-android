package de.webadmin.secondmind;

import android.content.Intent;
import android.net.Uri;
import android.os.Handler;
import android.os.Looper;
import android.util.Log;

import com.getcapacitor.JSObject;
import com.getcapacitor.PluginCall;

import java.io.BufferedReader;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.Map;

/**
 * OAuth-2.0-Loopback fuer Android (Installed-App-Flow).
 * Startet einen lokalen HTTP-Server auf 127.0.0.1, oeffnet den System-Browser
 * und liefert den Google-Redirect (Code/Fehler + State-Abgleich) zurueck an
 * die Web-App. Timeout nach 300 s, Socket wird nach dem Callback geschlossen.
 */
public class OAuthLoopbackServer {

    private static final String HTML_OK =
        "<!doctype html><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">"
        + "<body style=\"font-family:system-ui,sans-serif;display:grid;place-items:center;height:100vh;margin:0;background:#f2f2f7;color:#111\">"
        + "<div style=\"text-align:center;padding:24px\"><div style=\"font-size:44px\">%s</div>"
        + "<h1 style=\"font-size:22px;margin:12px 0\">%s</h1>"
        + "<p style=\"color:#555;margin:0\">Du kannst dieses Fenster schließen und zu secondmind zurückkehren.</p></div></body>";

    private final SecondMindPlugin plugin;
    private ServerSocket serverSocket;
    private PluginCall pendingCall;
    private String redirectUri = "";
    private String expectedState = "";
    private final Object lock = new Object();
    private final Handler handler = new Handler(Looper.getMainLooper());

    public OAuthLoopbackServer(SecondMindPlugin plugin) {
        this.plugin = plugin;
    }

    public void openAuth(PluginCall call) {
        String url = call.getString("url");
        if (url == null || url.isEmpty()) {
            call.reject("Keine Auth-URL übergeben");
            return;
        }

        try {
            ensureServer();
        } catch (Exception e) {
            call.reject("Lokaler Server konnte nicht gestartet werden: " + e.getMessage());
            return;
        }

        int port = serverSocket.getLocalPort();
        redirectUri = "http://127.0.0.1:" + port;

        String finalUrl = replaceRedirectUri(url, redirectUri);
        expectedState = queryParam(finalUrl, "state");

        synchronized (lock) {
            if (pendingCall != null) {
                JSObject old = new JSObject();
                old.put("error", "abgebrochen");
                pendingCall.resolve(old);
            }
            pendingCall = call;
        }
        scheduleAuthTimeout(call);

        try {
            Intent intent = new Intent(Intent.ACTION_VIEW, Uri.parse(finalUrl));
            intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
            plugin.getContext().startActivity(intent);
        } catch (Exception e) {
            synchronized (lock) { pendingCall = null; }
            handler.removeCallbacksAndMessages(null);
            call.reject("Browser konnte nicht geöffnet werden: " + e.getMessage());
        }
    }

    private void closeServer() {
        try {
            if (serverSocket != null && !serverSocket.isClosed()) serverSocket.close();
        } catch (Exception e) {
            Log.w("secondmind", "Server-Socket konnte nicht geschlossen werden", e);
        }
        serverSocket = null;
    }

    private void scheduleAuthTimeout(final PluginCall call) {
        handler.removeCallbacksAndMessages(null);
        handler.postDelayed(() -> {
            synchronized (lock) {
                if (pendingCall == call) {
                    pendingCall = null;
                    JSObject res = new JSObject();
                    res.put("error", "timeout");
                    call.resolve(res);
                }
            }
            closeServer();
        }, 300_000);
    }

    private void ensureServer() throws Exception {
        if (serverSocket != null && !serverSocket.isClosed()) return;
        serverSocket = new ServerSocket(0, 8, InetAddress.getByName("127.0.0.1"));
        Thread t = new Thread(this::acceptLoop, "secondmind-oauth");
        t.setDaemon(true);
        t.start();
    }

    private void acceptLoop() {
        while (serverSocket != null && !serverSocket.isClosed()) {
            try (Socket socket = serverSocket.accept()) {
                handleRequest(socket);
            } catch (Exception e) {
                // Socket geschlossen oder Verbindungsfehler -> nächste Verbindung abwarten
                Log.w("secondmind", "OAuth-Handler: " + (e.getMessage() == null ? e.getClass().getSimpleName() : e.getMessage()));
            }
        }
    }

    private void handleRequest(Socket socket) throws Exception {
        InputStream in = socket.getInputStream();
        BufferedReader reader = new BufferedReader(new InputStreamReader(in, StandardCharsets.UTF_8));
        String requestLine = reader.readLine();
        if (requestLine == null) return;

        // Header konsumieren
        String line;
        while ((line = reader.readLine()) != null && !line.isEmpty()) { /* leer */ }

        String[] parts = requestLine.split(" ");
        String target = parts.length > 1 ? parts[1] : "/";
        String query = target.contains("?") ? target.substring(target.indexOf('?') + 1) : "";

        Map<String, String> params = new HashMap<>();
        for (String p : query.split("&")) {
            int i = p.indexOf('=');
            if (i > 0) {
                params.put(URLDecoder.decode(p.substring(0, i), "UTF-8"),
                            URLDecoder.decode(p.substring(i + 1), "UTF-8"));
            }
        }

        String code = params.get("code");
        String error = params.get("error");
        String state = params.get("state");

        boolean isCallback = code != null || error != null;
        String body = isCallback
            ? String.format(HTML_OK, error != null ? "⚠️" : "✅",
                error != null ? "Anmeldung abgebrochen" : "Verbunden")
            : "<!doctype html><meta charset=\"utf-8\"><body style=\"font-family:system-ui;padding:24px\">"
              + "Öffne secondmind und führe die Anmeldung dort aus.</body>";

        byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
        String head = "HTTP/1.1 200 OK\r\n"
            + "Content-Type: text/html; charset=utf-8\r\n"
            + "Content-Length: " + bytes.length + "\r\n"
            + "Connection: close\r\n\r\n";
        OutputStream out = socket.getOutputStream();
        out.write(head.getBytes(StandardCharsets.US_ASCII));
        out.write(bytes);
        out.flush();

        if (!isCallback) return;

        JSObject res = new JSObject();
        if (error != null) {
            res.put("error", error);
        } else {
            boolean stateOk = expectedState.isEmpty() || expectedState.equals(state);
            if (!stateOk) res.put("error", "state-Abgleich fehlgeschlagen");
            else res.put("code", code);
        }
        res.put("redirectUri", redirectUri);

        PluginCall call;
        synchronized (lock) {
            call = pendingCall;
            pendingCall = null;
        }
        if (call != null) call.resolve(res);
        handler.removeCallbacksAndMessages(null);
        closeServer();
    }

    /** Platzhalter-Redirect der Web-App durch die echte Loopback-URI ersetzen. */
    private static String replaceRedirectUri(String url, String redirectUri) {
        try {
            Uri u = Uri.parse(url);
            StringBuilder sb = new StringBuilder();
            sb.append(u.getScheme()).append("://").append(u.getAuthority())
              .append(u.getPath() == null ? "" : u.getPath())
              .append('?');

            boolean first = true;
            for (String name : u.getQueryParameterNames()) {
                if ("redirect_uri".equals(name)) continue;
                for (String v : u.getQueryParameters(name)) {
                    if (!first) sb.append('&');
                    first = false;
                    sb.append(Uri.encode(name)).append('=').append(Uri.encode(v));
                }
            }
            if (!first) sb.append('&');
            sb.append("redirect_uri=").append(Uri.encode(redirectUri));
            return sb.toString();
        } catch (Exception e) {
            Log.w("secondmind", "Redirect-URI konnte nicht ersetzt werden", e);
            return url;
        }
    }

    private static String queryParam(String url, String name) {
        try {
            Uri u = Uri.parse(url);
            return u.getQueryParameter(name) == null ? "" : u.getQueryParameter(name);
        } catch (Exception e) {
            Log.w("secondmind", "Query-Parameter nicht lesbar", e);
            return "";
        }
    }

    /** Aufraeumen beim Plugin-Ende: Timeout-Callbacks entfernen, Socket schliessen. */
    public void destroy() {
        handler.removeCallbacksAndMessages(null);
        closeServer();
    }
}
