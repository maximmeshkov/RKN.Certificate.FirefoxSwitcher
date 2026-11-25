param([Parameter(Mandatory=$true)] [string]$Setup, [Parameter(Mandatory=$true)] [string]$Directory)
$ErrorActionPreference = 'Stop'
# Run the installer's actual handlers against a private hive and temporary files.
Add-Type -TypeDefinition @"
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
public static class PrivateHive {
    [DllImport("advapi32", CharSet=CharSet.Unicode)]
    public static extern int RegLoadAppKey(string path, out SafeRegistryHandle hive, int access, int options, int reserved);
}
"@
$handle = $null
$hiveFile = Join-Path $Directory ('test-' + [guid]::NewGuid() + '.dat')
$result = [PrivateHive]::RegLoadAppKey($hiveFile, [ref]$handle, 0xf003f, 1, 0)
if ($result) { throw "RegLoadAppKey failed ($result)" }
$private = [Microsoft.Win32.RegistryKey]::FromHandle($handle, 'Registry64')
try {
    $assembly = [Reflection.Assembly]::LoadFrom($Setup)
    $folder = [FirefoxModules]::Folder($private, $Directory)
    [FirefoxModules]::Install($private, $folder)
    [FirefoxModules]::Install($private, $folder)
    $keys = @()
    foreach ($name in $assembly.GetManifestResourceNames()) {
        if (-not (Test-Path -LiteralPath (Join-Path $folder $name) -PathType Leaf)) { throw "Missing $name" }
        if ($name.EndsWith('.json')) {
            $key = 'Software\Mozilla\PKCS11Modules\' + [IO.Path]::GetFileNameWithoutExtension($name)
            $keys += $key
            $entry = $private.OpenSubKey($key)
            if ($entry.GetValue('') -ne (Join-Path $folder $name)) { throw "Incorrect path for $name" }
            $entry.Dispose()
        }
    }
    if ([FirefoxModules]::Folder($private, (Join-Path $Directory 'another location')) -ne $folder) {
        throw 'Existing registration would be moved.'
    }
    [FirefoxModules]::Remove($private, $folder)
    foreach ($key in $keys) {
        if ($private.OpenSubKey($key)) { throw "Registration remained: $key" }
    }
    foreach ($name in $assembly.GetManifestResourceNames()) {
        if (Test-Path -LiteralPath (Join-Path $folder $name)) { throw "Payload remained: $name" }
    }
    [FirefoxModules]::Install($private, $folder)
    Write-Output 'PASS native setup: install, repeat, maintain existing path, uninstall and reinstall in private hive'
} finally {
    $private.Dispose()
    $handle.Dispose()
}
