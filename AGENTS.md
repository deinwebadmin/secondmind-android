# AGENTS.md – secondmind

Notizen-/To-Do-App (Vanilla-JS/ES-Module) fuer Android (Capacitor) und Windows
(Electron). Kein Backend, kein Framework; lokale IndexedDB + Google-Drive-Sync,
Ende-zu-Ende-Verschluesselung (AES-256-GCM).

## Struktur (app/ ist in BEIDEN Repos identisch)
```
secondmind-android/           secondmind-windows/
  app/            <- Web-App (Spiegel-Pflicht, SHA-256-identisch, Ausnahme js/cap/)
    index.html, styles.css, manifest.webmanifest, assets/
    js/  main, router, ui, views, parts, sheets, db, sync, crypto,
         pairing, gemini, repeat, update, util, bridge
    js/vendor/    qrcode-gen.js, jsQR.js (nicht anfassen)
    js/cap/       index.js (gebundelte Capacitor-Runtime, NUR Android)
  android/         Gradle-Projekt + SecondMindPlugin.java + keystore/
  scripts/         scan-apk.ps1 (Scan-Qualitaets-Check)
```

## Commands (Windows; Node via %TEMP%\opencode\tools ODER electron-as-node)
- Node-Ersatz (falls kein node.exe im PATH):
  `$el = "<win>\node_modules\electron\dist\electron.exe"; $env:ELECTRON_RUN_AS_NODE = "1"`
- Web-Preview: `& $el serve.mjs <workspace-root> 8085`  (serve.mjs ggf. minimaler http+fs)
- Syntax-Check: `& $el --check <datei>`   (ESM: erst als <name>.mjs nach $env:TEMP kopieren)
- Android: `npx.cmd cap sync android`  dann  `cd android; .\gradlew.bat assembleRelease`
  (ANDROID_HOME = $env:LOCALAPPDATA\Android\Sdk; npm/npx IMMER als .cmd)
- App-Spiegel: `robocopy "<win>\app" "<android>\app" /MIR /XD cap` (exit 0-7 = OK)
  DANACH SHA-256-Vergleich ALLER Dateien beider app/-Baeume (ohne js/cap/) - muss 100 % identisch sein
- Scan: `powershell -File scripts/scan-apk.ps1 <versionName> <versionCode> [-Markers "Label=marker,..."]`

## Release-Routine (Reihenfolge zwingend)
1. Version an DREI Stellen: app/js/util.js (APP_VERSION), windows package.json,
   android/app/build.gradle (versionCode+1 / versionName)
2. Identischen Changelog in BEIDE READMEs (byte-identisch, Plattform-Links duerfen abweichen)
3. Builds (dist / cap sync + assembleRelease) + Scan-Skripte -> 0 Fehlschlaege
4. ASCII-Commits (kein Versions-Bump vorher), Tag vX.Y.Z, Push mit Token-Header
5. Assets unter KONVENTIONS-Namen hochladen:
   `secondmind-Setup-<v>.exe` | `secondmind-<v>-portable.exe` | `secondmind-<v>.apk`
6. PFICHT-CHECK nach Release: GitHub-API Asset-Namen gegen update.js-Klassifikation
   pruefen (NICHT nur HTTP 200!) + SHA-256-Pruefsummen ins Release (Abschnitt "Pruefsummen")

## Harte Regeln
- app/ in beiden Repos byte-identisch (Ausnahme js/cap/) - vor jedem Commit pruefen
- Eine OAuth-Client-ID je Nutzer; keine neuen Scopes; kein GIS-Web-Button; Loopback
  ist das einzige OAuth-Tor; genau EIN Google-Button pro Bildschirm
- Krypto NUR WebCrypto (AES-256-GCM, PBKDF2 >= 310.000); Schlüsselmaterial/Secrets/
  Tokens NIE loggen, nie in Export/Drive/Commits
- Jeder user-generierte Wert in Templates durch esc() - kein Roh-innerHTML fuer Daten
- Kein console.log (console.warn/error erlaubt)
- Sync-Semantik (60-s-Takt, LWW, sealed/versiegelt) NICHT ohne ausdruecklichen Auftrag aendern
- Neue Dateien <= 300 Zeilen, sonst splitten; Geschaeftslogik nicht in ui/views/sheets
- Vor jedem Commit: Syntax-Check + Smoke-Test (App laedt, 0 Konsolenfehler, Routen rendern)
- Commit-Nachrichten ASCII; Antworten auf Deutsch
