# Prüft das gebaute Release-APK auf kritische secondmind-Merkmale.
# Aufruf: powershell -File scripts/scan-apk.ps1 <versionName> <versionCode>
# Beispiel: powershell -File scripts/scan-apk.ps1 1.0.27 28
param([Parameter(Mandatory=$true)][string]$VersionName, [Parameter(Mandatory=$true)][string]$VersionCode)

Add-Type -AssemblyName System.IO.Compression.FileSystem
$apk = "C:\Users\Felix\Desktop\Aktuelle Projekte\Coding\opencode1\secondmind-android\android\app\build\outputs\apk\release\app-release.apk"
$zip = [IO.Compression.ZipFile]::OpenRead($apk)

function Read-ZipText($pattern) {
  $e = $zip.Entries | Where-Object { $_.FullName -like $pattern } | Select-Object -First 1
  if (-not $e) { return $null }
  $ms = New-Object IO.MemoryStream; $e.Open().CopyTo($ms)
  return [Text.Encoding]::UTF8.GetString($ms.ToArray())
}

$fehler = 0
function Check($ok, $label) { if ($ok) { "OK   $label" } else { $script:fehler++; "FEHL $label" } }

$util = Read-ZipText "*/js/util.js"
Check ($util -and $util.Contains("APP_VERSION = '$VersionName'")) "APK: Version $VersionName"
$db = Read-ZipText "*/js/db.js"
Check ($db -and $db.Contains('sealedKv') -and $db.Contains('settingsSealed')) "APK: Settings-Schutz + Seal"
Check ($db -and $db.Contains('adoptJournal')) "APK: Crash-sicheres Journal"
$idx = Read-ZipText "*/index.html"
Check ($idx -and $idx.Contains('Content-Security-Policy')) "APK: CSP gesetzt"
$pair = Read-ZipText "*/js/pairing.js"
Check ($pair -and $pair.Contains('smk1:') -and $pair.Contains('smp1:')) "APK: Pairing-Praeambel"

$dexSb = New-Object System.Text.StringBuilder
foreach ($de in ($zip.Entries | Where-Object { $_.FullName -like "classes*.dex" })) {
  $ms = New-Object IO.MemoryStream; $de.Open().CopyTo($ms)
  [void]$dexSb.Append([Text.Encoding]::ASCII.GetString($ms.ToArray()))
}
Check $dexSb.ToString().Contains('journeyapps') "DEX: ZXing enthalten"

$zip.Dispose()
$meta = Get-Content "C:\Users\Felix\Desktop\Aktuelle Projekte\Coding\opencode1\secondmind-android\android\app\build\outputs\apk\release\output-metadata.json" -Raw
Check ($meta -match '"versionCode":\s*' + $VersionCode) "versionCode $VersionCode"
Check ($meta -match '"versionName":\s*"' + $VersionName + '"') "versionName $VersionName"

""
if ($fehler -eq 0) { "ALLES OK" } else { "$fehler FEHLSCHLAEGE" }
exit $fehler
