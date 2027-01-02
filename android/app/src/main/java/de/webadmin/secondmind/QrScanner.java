package de.webadmin.secondmind;

import android.Manifest;
import android.content.pm.PackageManager;

import androidx.activity.result.ActivityResult;
import androidx.core.content.ContextCompat;

import com.getcapacitor.JSObject;
import com.getcapacitor.PluginCall;
import com.google.zxing.integration.android.IntentIntegrator;
import com.google.zxing.integration.android.IntentResult;

/**
 * QR-Scanner fuer die Schluesseluebergabe (offline, ZXing-Erfassungs-Activity).
 * Die @PermissionCallback/@ActivityCallback-Methoden selbst liegen im
 * SecondMindPlugin (Capacitor ruft sie per Reflection auf der Plugin-Klasse auf)
 * und delegieren hierher.
 */
public class QrScanner {

    /** Startet den Scan; fordert zuvor bei Bedarf das Kamera-Recht an. */
    public void scanQr(SecondMindPlugin plugin, PluginCall call) {
        if (ContextCompat.checkSelfPermission(plugin.getContext(), Manifest.permission.CAMERA)
                != PackageManager.PERMISSION_GRANTED) {
            plugin.requestCameraPermission(call);
            return;
        }
        launch(plugin, call);
    }

    /** Vom @PermissionCallback im Plugin: Recht wurde gewaehrt -> Scanner starten. */
    public void permissionGranted(SecondMindPlugin plugin, PluginCall call) {
        launch(plugin, call);
    }

    private void launch(SecondMindPlugin plugin, PluginCall call) {
        try {
            IntentIntegrator integrator = new IntentIntegrator(plugin.getActivity());
            integrator.setDesiredBarcodeFormats(IntentIntegrator.QR_CODE);
            integrator.setPrompt("QR-Code in den Rahmen halten");
            integrator.setBeepEnabled(false);
            integrator.setBarcodeImageEnabled(false);
            integrator.setOrientationLocked(true);
            plugin.startActivityForResult(call, integrator.createScanIntent(), "scanQrResult");
        } catch (Exception e) {
            call.reject("Kamera konnte nicht gestartet werden: " + e.getMessage());
        }
    }

    /** Vom @ActivityCallback im Plugin: Ergebnis des Scans zurueckgeben. */
    public void onResult(PluginCall call, ActivityResult result) {
        IntentResult parsed = IntentIntegrator.parseActivityResult(result.getResultCode(), result.getData());
        if (parsed != null && parsed.getContents() != null) {
            JSObject res = new JSObject();
            res.put("value", parsed.getContents());
            call.resolve(res);
        } else {
            call.reject("abgebrochen");
        }
    }
}
