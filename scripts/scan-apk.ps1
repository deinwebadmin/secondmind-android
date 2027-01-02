# Prüft das gebaute Release-APK auf kritische secondmind-Merkmale.
# Aufruf: powershell -File scripts/scan-apk.ps1 <versionName> <versionCode> [-Markers "Label=text,Label2=!text"]
# Beispiel: powershell -File scripts/scan-apk.ps1 1.0.28 29
# Markliste optional per -Markers oder Umgebungsvariable SCAN_MARKERS ("Label=text" muss vorkommen, "Label=!text" darf nicht vorkommen).
# Exit 0 = alles grün, sonst 1.
param(
  [Parameter(Mandatory=$true)][string]$VersionName,
  [Parameter(Mandatory=$true)][string]$VersionCode,
  [string]$Markers = $env:SCAN_MARKERS
)

Add-Type -AssemblyName System.IO.Compression.FileSystem
$repo = Split-Path $PSScriptRoot -Parent
$apkDir = Join-Path $repo "android\app\build\outputs\apk\release"
$apk = Join-Path $apkDir "app-release.apk"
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
$sync = Read-ZipText "*/js/sync.js"
Check ($sync -and $sync.Contains('fmtAuthError')) "APK: fmtAuthError"
$auth = Read-ZipText "*/js/auth.js"
Check ($auth -and $auth.Contains('openClientIdSheet')) "APK: openClientIdSheet"

$dexSb = New-Object System.Text.StringBuilder
foreach ($de in ($zip.Entries | Where-Object { $_.FullName -like "classes*.dex" })) {
  $ms = New-Object IO.MemoryStream; $de.Open().CopyTo($ms)
  [void]$dexSb.Append([Text.Encoding]::ASCII.GetString($ms.ToArray()))
}
$dexText = $dexSb.ToString()
Check $dexText.Contains('journeyapps') "DEX: ZXing enthalten"

$zip.Dispose()

# Zusaetzliche Markierungen aus der Markliste (Label=text bzw. Label=!text)
$allText = (@($util, $db, $idx, $pair, $dexText) -join "`n")
foreach ($part in @(($Markers -split ',') | ForEach-Object { $_.Trim() } | Where-Object { $_ })) {
  $i = $part.IndexOf('=')
  if ($i -lt 1) { Check $false "Ungueltige Markierung: $part"; continue }
  $label = $part.Substring(0, $i).Trim()
  $needle = $part.Substring($i + 1).Trim()
  $want = $true
  if ($needle.StartsWith('!')) { $want = $false; $needle = $needle.Substring(1) }
  Check (($allText.Contains($needle)) -eq $want) "Marke: $label"
}

$meta = Get-Content (Join-Path $apkDir "output-metadata.json") -Raw
Check ($meta -match '"versionCode":\s*' + $VersionCode) "versionCode $VersionCode"
Check ($meta -match '"versionName":\s*"' + $VersionName + '"') "versionName $VersionName"

""
if ($fehler -eq 0) { "ALLES OK" } else { "$fehler FEHLSCHLAEGE" }
exit $fehler
