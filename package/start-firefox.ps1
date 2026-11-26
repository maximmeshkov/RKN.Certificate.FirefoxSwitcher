# Подключает эту папку к Firefox и открывает страницу загрузки расширения.
# Запускается из «Запустить Firefox.cmd», лежащего рядом.
$ErrorActionPreference = 'Stop'

function Get-ModuleRegistration([string]$KeyName) {
    # Путь к манифесту модуля, который Firefox найдёт в реестре текущего пользователя.
    $hive = [Microsoft.Win32.RegistryKey]::OpenBaseKey('CurrentUser', 'Registry64')
    try {
        $key = $hive.OpenSubKey($KeyName)
        if (-not $key) { return $null }
        try { return $key.GetValue('') } finally { $key.Dispose() }
    } finally { $hive.Dispose() }
}

function Set-ModuleRegistration([string]$KeyName, [string]$Manifest) {
    # Записывает путь к манифесту модуля для Firefox.
    $hive = [Microsoft.Win32.RegistryKey]::OpenBaseKey('CurrentUser', 'Registry64')
    try {
        $key = $hive.CreateSubKey($KeyName)
        try { $key.SetValue('', $Manifest, 'String') } finally { $key.Dispose() }
    } finally { $hive.Dispose() }
}

function Test-KitPathLength([string]$Folder) {
    # DLL сообщает папку в описании слота PKCS #11: не больше 64 байт UTF-8 (native/module.cpp).
    return [Text.Encoding]::UTF8.GetByteCount($Folder) -le 64
}

function Copy-AddonPath([string]$Path) {
    Set-Clipboard -Value $Path
}

function Open-DebuggingPage {
    try { Start-Process 'firefox.exe' 'about:debugging#/runtime/this-firefox' }
    catch { throw 'Firefox не найден. Откройте about:debugging#/runtime/this-firefox вручную.' }
}

$keyName  = 'Software\Mozilla\PKCS11Modules\ru_ca_folder'
$manifest = Join-Path $PSScriptRoot 'ru_ca_folder.json'
$addon    = Join-Path $PSScriptRoot 'firefox-switcher.xpi'

foreach ($file in $manifest, $addon, (Join-Path $PSScriptRoot 'ru_ca_list.dll')) {
    if (-not (Test-Path -LiteralPath $file -PathType Leaf)) {
        throw "Нет файла $(Split-Path $file -Leaf). Распакуйте весь ZIP в постоянную папку и запустите оттуда."
    }
}

$current = Get-ModuleRegistration $keyName
if ($current -ne $manifest) {
    $replace = -not $current
    if ($current) {
        Write-Host "Firefox сейчас берёт сертификаты из другой папки:`n  $current"
        $replace = (Read-Host 'Подключить эту папку вместо неё? (Д/Н)') -match '^\s*[ДдYy]'
    }
    if ($replace) {
        Set-ModuleRegistration $keyName $manifest
        Write-Host "Папка подключена к Firefox: $PSScriptRoot"
    } else {
        Write-Host 'Оставлена прежняя папка.'
    }
}
if (-not (Test-KitPathLength $PSScriptRoot)) {
    Write-Host ('Путь к папке длиннее 64 байт. Сертификаты работают, но настройки расширения ' +
                'не покажут папку. Перенесите её туда, где путь короче.') -ForegroundColor Yellow
}

Copy-AddonPath $addon
Open-DebuggingPage
Write-Host ''
Write-Host 'Firefox открыт на странице about:debugging. Дальше:'
Write-Host '  1. Нажмите «Загрузить временное дополнение…» (Load Temporary Add-on…).'
Write-Host '  2. В поле «Имя файла» нажмите Ctrl+V, затем Enter: путь уже скопирован.'
Write-Host '  3. Щёлкните значок «Сертификаты HTTPS» на панели: зелёный — включены.'
Write-Host 'После каждого перезапуска Firefox запускайте этот файл снова.'
