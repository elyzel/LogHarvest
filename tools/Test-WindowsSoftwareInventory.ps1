[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

Add-Type -TypeDefinition @'
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

public static class SoftwareFixtureHive {
    [DllImport("advapi32.dll", ExactSpelling = true, CharSet = CharSet.Unicode)]
    public static extern int RegLoadAppKeyW(string file, out SafeRegistryHandle key, int access, int options, int reserved);
}
'@

$module = Import-Module (Join-Path $PSScriptRoot '../src/Forensics/Providers/Provider.Windows.psm1') -PassThru -Force
$fixture = Join-Path ([IO.Path]::GetTempPath()) ('logharvest-software-fixture-' + [guid]::NewGuid().ToString('N'))
$fixtureSid = 'S-1-5-21-999999999-555555555-444444444-8837'
$missingSid = 'S-1-5-21-999999999-555555555-444444444-8838'
[void][IO.Directory]::CreateDirectory($fixture)
$path = Join-Path $fixture 'NTUSER.DAT'
try {
    $handle = $null
    $root = $null
    try {
        $access = [int][Security.AccessControl.RegistryRights]::FullControl
        $status = [SoftwareFixtureHive]::RegLoadAppKeyW($path, [ref]$handle, $access, 1, 0)
        if ($status -ne 0) { throw [ComponentModel.Win32Exception]::new($status) }
        $root = [Microsoft.Win32.RegistryKey]::FromHandle($handle)
        foreach ($branch in 'Software','Software\WOW6432Node') {
            $key = $root.CreateSubKey("$branch\Microsoft\Windows\CurrentVersion\Uninstall\Example")
            try {
                $key.SetValue('DisplayName', "Example ($branch)")
                $key.SetValue('DisplayVersion', '2.4')
            }
            finally { $key.Dispose() }
        }
        $separate = $root.CreateSubKey('Software\Example')
        try { $separate.SetValue('DisplayName', 'Out of scope') }
        finally { $separate.Dispose() }
        foreach ($mapping in @(@{ Drive = 'Z'; Path = '\\server\docs'; Type = 131072 }, @{ Drive = 'W'; Path = '\\web@SSL\DavWWWRoot'; Type = 3014656 })) {
            $network = $root.CreateSubKey("Network\$($mapping.Drive)")
            try {
                $network.SetValue('RemotePath', $mapping.Path)
                $network.SetValue('ProviderType', $mapping.Type, [Microsoft.Win32.RegistryValueKind]::DWord)
            }
            finally { $network.Dispose() }
        }
    }
    finally {
        if ($root) { $root.Dispose() }
        if ($handle) { $handle.Dispose() }
    }

    $original = (Get-FileHash -LiteralPath $path).Hash
    & $module {
        param($Path, $FixtureSid, $MissingSid)
        $script:fixtureProfile = $Path
        $script:fixtureSid = $FixtureSid
        $script:missingSid = $MissingSid
        function script:Get-WindowsProfileRegistration {
            [pscustomobject]@{ SID = $script:fixtureSid; ProfilePath = $script:fixtureProfile }
            [pscustomobject]@{ SID = $script:missingSid; ProfilePath = (Join-Path $script:fixtureProfile 'missing') }
        }
    } $fixture $fixtureSid $missingSid
    $collector = Get-WindowsForensicCollector | Where-Object Key -eq 'softwares'
    $result = Get-WindowsForensicInventory -Collector $collector -WarningAction SilentlyContinue -WarningVariable limits
    $apps = @($result.Data | Where-Object UserSid -eq $fixtureSid)
    if ($apps.Count -ne 2 -or 'Example (Software)' -notin $apps.DisplayName -or 'Example (Software\WOW6432Node)' -notin $apps.DisplayName -or
        @($apps | Where-Object { $_.RegistrySource -ne 'Offline' -or $_.Scope -ne 'User' -or $_.DisplayVersion -ne '2.4' }).Count) {
        throw 'Software from the offline fixture was not collected correctly.'
    }
    if ('Out of scope' -in $result.Data.DisplayName -or $original -ne (Get-FileHash -LiteralPath $path).Hash -or
        [Microsoft.Win32.Registry]::Users.GetSubKeyNames() -contains $fixtureSid) {
        throw 'The source hive changed, was globally loaded, or unrelated keys were read.'
    }
    if (-not (@($limits) -match $missingSid)) { throw 'The missing profile did not produce a coverage warning.' }
    if (@($limits) -match 'cópia temporária') { throw 'The copied hive was not removed.' }
    $collector = Get-WindowsForensicCollector | Where-Object Key -eq 'smb-saida-perfis'
    $result = Get-WindowsForensicInventory -Collector $collector -WarningAction SilentlyContinue -WarningVariable limits
    $mappings = @($result.Data | Where-Object UserSid -eq $fixtureSid)
    if ($mappings.Count -ne 1 -or $mappings[0].RemotePath -ne '\\server\docs' -or $mappings[0].RegistrySource -ne 'Offline' -or
        $mappings[0].State -ne 'Saved' -or $mappings[0].Protocol -ne 'SMB' -or -not (@($limits) -match $missingSid) -or
        $original -ne (Get-FileHash -LiteralPath $path).Hash) {
        throw 'Offline SMB mapping did not preserve the source or exclude WebDAV.'
    }
    if ([IO.File]::Exists((Join-Path $env:SystemRoot 'System32/offreg.dll'))) {
        $networkFallback = @([LogHarvest.RegistrySnapshot]::ReadOfflineNetwork($path))
        if (@($networkFallback | Where-Object { $_['KeyName'] -eq 'Z' -and $_['ProviderType'] -eq '131072' }).Count -ne 1) {
            throw 'The offline registry fallback missed the network mapping provider type.'
        }
        $fallback = @([LogHarvest.RegistrySnapshot]::ReadOfflineUninstall($path))
        $fallbackNames = @($fallback | ForEach-Object { $_['DisplayName'] })
        if ($fallback.Count -ne 2 -or 'Example (Software)' -notin $fallbackNames -or
            'Example (Software\WOW6432Node)' -notin $fallbackNames -or
            @($fallback | Where-Object { $_['DisplayVersion'] -ne '2.4' }).Count -or
            $original -ne (Get-FileHash -LiteralPath $path).Hash) {
            throw 'The offline registry fallback did not preserve the same software entries and source file.'
        }
    }
    "Offline software and SMB inventories passed on PowerShell $($PSVersionTable.PSVersion)"
}
finally {
    Remove-Module -ModuleInfo $module
    foreach ($file in [IO.Directory]::EnumerateFiles($fixture)) { [IO.File]::Delete($file) }
    [IO.Directory]::Delete($fixture)
}
