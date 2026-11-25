param([switch]$Remove)
$ErrorActionPreference = 'Stop'
$manifest = Join-Path $PSScriptRoot 'ru_ca_switch.json'
$keyName = 'Software\Mozilla\PKCS11Modules\ru_ca_switch'
$registry = [Microsoft.Win32.RegistryKey]::OpenBaseKey('CurrentUser', 'Registry64')
$key = $null
try {
    $key = $registry.OpenSubKey($keyName)
    if ($key -and $key.GetValue('') -ne $manifest) {
        throw 'A module from another directory is registered. Run uninstall.cmd there first.'
    }
    if ($key) { $key.Dispose() }
    if ($Remove) {
        $registry.DeleteSubKey($keyName, $false)
        Write-Host 'Module registration removed.'
    } else {
        foreach ($name in 'ru_ca_switch.json','ru_ca_switch.dll') {
            if (-not (Test-Path -LiteralPath (Join-Path $PSScriptRoot $name) -PathType Leaf)) {
                throw "Missing package file: $name"
            }
        }
        $key = $registry.CreateSubKey($keyName)
        $key.SetValue('', $manifest, 'String')
        Write-Host 'Firefox module registered for the current user.'
    }
} finally {
    if ($key) { $key.Dispose() }
    $registry.Dispose()
}
