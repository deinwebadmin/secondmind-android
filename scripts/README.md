# scripts

- `scan-apk.ps1 <versionName> <versionCode> [-Markers "Label=marker,…"]` – prüft das Release-APK auf kritische Merkmale (Exit 1 bei Fehlschlag); `Label=!marker` prüft, dass ein Marker fehlt.
- `sync-app.mjs <anderes-repo> [--check]` – spiegelt `app/` in das Schwester-Repo (ohne `js/cap/`).
- Beispiel: `powershell -File scripts/scan-apk.ps1 1.0.28 29`
