<#
  Сборка MeterVPN для Android одной командой:   .\Build-Android.ps1
  Результат: папка dist\ — MeterVPN-release.apk, MeterVPN-debug.apk, MeterVPN-release.aab

  Нужно на компьютере: Node.js 18+, Git, JDK 21, Android SDK (+ NDK, платформа android-35).
  Проще всего поставить Android Studio: SDK Manager → SDK Platforms: Android 15 (API 35); SDK Tools: NDK (Side by side), Build-Tools.
  Параметры:  -Clean  (очистить прежнюю сборку)   -SkipTests   -ForceNative  (заново скачать Xray и собрать tun2socks)
#>
param([switch]$Clean, [switch]$SkipTests, [switch]$ForceNative)
$ErrorActionPreference = 'Stop'
Set-Location $PSScriptRoot

function Fail($m) { Write-Host "ОШИБКА: $m" -ForegroundColor Red; exit 1 }
function Step($m) { Write-Host "`n==> $m" -ForegroundColor Cyan }
function Run($exe, [string[]]$a) { & $exe @a; if ($LASTEXITCODE -ne 0) { Fail "Команда не выполнилась: $exe $($a -join ' ')" } }

Step 'Проверка инструментов'
foreach ($t in 'node', 'npm', 'git') { if (-not (Get-Command $t -ErrorAction SilentlyContinue)) { Fail "Не найден $t. Установите его и повторите." } }
$nodeMajor = [int]((node -v).TrimStart('v').Split('.')[0]); if ($nodeMajor -lt 18) { Fail 'Нужен Node.js 18 или новее' }
if (-not $env:JAVA_HOME) {
  $studioJbr = "$env:ProgramFiles\Android\Android Studio\jbr"
  if (Test-Path $studioJbr) { $env:JAVA_HOME = $studioJbr } 
}
if ($env:JAVA_HOME) { $env:PATH = "$env:JAVA_HOME\bin;$env:PATH" }
if (-not (Get-Command java -ErrorAction SilentlyContinue)) { Fail 'Не найдена Java (JDK 21). Установите JDK 21 или Android Studio.' }
if (-not (Get-Command keytool -ErrorAction SilentlyContinue)) { Fail 'Не найден keytool (нужен JDK, не JRE).' }
if (-not $env:ANDROID_HOME) { foreach ($p in "$env:LOCALAPPDATA\Android\Sdk", "$env:USERPROFILE\AppData\Local\Android\Sdk") { if (Test-Path $p) { $env:ANDROID_HOME = $p; break } } }
if (-not $env:ANDROID_HOME -or -not (Test-Path $env:ANDROID_HOME)) { Fail 'Не найден Android SDK. Установите Android Studio или задайте ANDROID_HOME.' }
$env:ANDROID_SDK_ROOT = $env:ANDROID_HOME
Write-Host "JDK: $((java -version 2>&1)[0])`nSDK: $env:ANDROID_HOME"

# local.properties для Gradle
$sdkEsc = $env:ANDROID_HOME -replace '\\', '/'
Set-Content -Path 'android\local.properties' -Value "sdk.dir=$sdkEsc" -Encoding ASCII

if ($Clean) { Step 'Очистка'; Remove-Item -Recurse -Force 'dist', 'build', 'android\app\build', 'android\.gradle' -ErrorAction SilentlyContinue }

Step 'Зависимости npm'
if (Test-Path package-lock.json) { Run npm @('ci') } else { Run npm @('install') }

if (-not $SkipTests) { Step 'Проверки'; Run npm @('test') }

Step 'Ядро Xray и tun2socks'
$nargs = @('scripts/get-native.js'); if ($ForceNative) { $nargs += '--force' }
Run node $nargs

Step 'Интерфейс и синхронизация Capacitor'
Run node @('scripts/prepare-www.js')
Run npx @('cap', 'sync', 'android')

Step 'Ключ подписи'
$ksDir = Join-Path $PSScriptRoot 'signing'; New-Item -ItemType Directory -Force $ksDir | Out-Null
$ksFile = Join-Path $ksDir 'metervpn.jks'
$ksProps = Join-Path $PSScriptRoot 'android\keystore.properties'
if (-not (Test-Path $ksFile) -or -not (Test-Path $ksProps)) {
  Remove-Item $ksFile, $ksProps -ErrorAction SilentlyContinue
  $pass = -join ((48..57) + (97..122) | Get-Random -Count 20 | ForEach-Object { [char]$_ })
  Run keytool @('-genkeypair', '-keystore', $ksFile, '-alias', 'metervpn', '-keyalg', 'RSA', '-keysize', '2048', '-validity', '10000', '-storepass', $pass, '-keypass', $pass, '-dname', 'CN=MeterVPN, O=MeterVPN, C=FI')
  $ksPosix = $ksFile -replace '\\', '/'
  Set-Content -Path $ksProps -Value "storeFile=$ksPosix`nstorePassword=$pass`nkeyAlias=metervpn`nkeyPassword=$pass" -Encoding ASCII
  Write-Host 'Создан новый ключ подписи: signing\metervpn.jks. СОХРАНИТЕ его копию и файл android\keystore.properties: без них приложение нельзя будет обновить поверх установленного.' -ForegroundColor Yellow
} else { Write-Host 'Используется существующий ключ signing\metervpn.jks' }

Step 'Сборка APK и AAB'
Push-Location android
try { Run .\gradlew.bat @('assembleDebug', 'assembleRelease', 'bundleRelease') } finally { Pop-Location }

Step 'Сбор файлов'
New-Item -ItemType Directory -Force dist | Out-Null
Copy-Item 'android\app\build\outputs\apk\release\app-release.apk' 'dist\MeterVPN-release.apk' -Force
Copy-Item 'android\app\build\outputs\apk\debug\app-debug.apk' 'dist\MeterVPN-debug.apk' -Force
Copy-Item 'android\app\build\outputs\bundle\release\app-release.aab' 'dist\MeterVPN-release.aab' -Force
Get-ChildItem dist | ForEach-Object { Write-Host ("  {0}  ({1:N1} МБ)" -f $_.FullName, ($_.Length / 1MB)) }
Write-Host "`nГотово. Установка на телефон: adb install -r dist\MeterVPN-release.apk" -ForegroundColor Green
