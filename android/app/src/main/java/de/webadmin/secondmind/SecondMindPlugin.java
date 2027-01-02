package de.webadmin.secondmind;

import android.Manifest;
import android.content.Intent;
import android.net.Uri;
import android.util.Log;

import androidx.activity.result.ActivityResult;

import com.getcapacitor.Plugin;
import com.getcapacitor.PluginCall;
import com.getcapacitor.PluginMethod;
import com.getcapacitor.annotation.ActivityCallback;
import com.getcapacitor.annotation.CapacitorPlugin;
import com.getcapacitor.annotation.Permission;
import com.getcapacitor.annotation.PermissionCallback;

/**
 * secondmind – native Schnittstelle für Android (Capacitor-Delegate).
 *
 * Die Arbeit liegt in eigenen Klassen; hier stehen nur die Capacitor-Einstiege:
 * 1) openAuth    -> OAuthLoopbackServer (Loopback-Server 127.0.0.1 + System-Browser)
 * 2) encrypt/decrypt -> SecureStore (Android-Keystore, AES-256-GCM)
 * 3) openExternal -> System-Browser oeffnen
 * 4) installApk  -> ApkInstaller (Download, SHA-256-Pruefung, System-Installer)
 * 5) scanQr      -> QrScanner (ZXing, offline)
 * 5) pairSend    -> PairingTransport (WLAN-Pairing, Chiffretext)
 */
@CapacitorPlugin(
    name = "SecondMind",
    permissions = @Permission(alias = "camera", strings = { Manifest.permission.CAMERA })
)
public class SecondMindPlugin extends Plugin {

    private final OAuthLoopbackServer oauth = new OAuthLoopbackServer(this);
    private final SecureStore secureStore = new SecureStore();
    private final QrScanner qrScanner = new QrScanner();
    private final PairingTransport pairingTransport = new PairingTransport();
    private final ApkInstaller apkInstaller = new ApkInstaller();

    @PluginMethod
    public void openAuth(PluginCall call) {
        oauth.openAuth(call);
    }

    @PluginMethod
    public void encrypt(PluginCall call) {
        secureStore.encrypt(call);
    }

    @PluginMethod
    public void decrypt(PluginCall call) {
        secureStore.decrypt(call);
    }

    @PluginMethod
    public void openExternal(PluginCall call) {
        String url = call.getString("url");
        if (url != null && url.matches("^https?://.*")) {
            try {
                Intent intent = new Intent(Intent.ACTION_VIEW, Uri.parse(url));
                intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
                getContext().startActivity(intent);
            } catch (Exception e) {
                Log.w("secondmind", "Keine Browser-App verfügbar", e);
            }
        }
        call.resolve();
    }

    @PluginMethod
    public void installApk(PluginCall call) {
        apkInstaller.installApk(this, call);
    }

    /* ---------------- QR-Scan (Schlüssel-Pairing, D.5) ---------------- */

    @PluginMethod
    public void scanQr(PluginCall call) {
        qrScanner.scanQr(this, call);
    }

    @PermissionCallback
    private void scanQrPermission(PluginCall call) {
        // Recht wurde gewährt (sonst wäre der Call bereits abgelehnt worden)
        qrScanner.permissionGranted(this, call);
    }

    @ActivityCallback
    private void scanQrResult(PluginCall call, ActivityResult result) {
        qrScanner.onResult(call, result);
    }

    /** Bruecke fuer QrScanner: requestPermissionForAlias ist in Plugin protected. */
    void requestCameraPermission(PluginCall call) {
        requestPermissionForAlias("camera", call, "scanQrPermission");
    }

    /* ---------------- Pairing über das WLAN (D.5 Stufe 3) ---------------- */

    @PluginMethod
    public void pairSend(PluginCall call) {
        pairingTransport.pairSend(this, call);
    }

    @Override
    protected void handleOnDestroy() {
        oauth.destroy();
        super.handleOnDestroy();
    }
}
