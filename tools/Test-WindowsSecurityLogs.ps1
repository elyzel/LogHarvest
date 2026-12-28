$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$module = Import-Module (Join-Path $PSScriptRoot '../src/Forensics/Providers/WindowsSecurityLogs.psm1') -PassThru -Force
$root = Join-Path ([IO.Path]::GetTempPath()) ('logharvest-security-' + [guid]::NewGuid().ToString('N'))
[void][IO.Directory]::CreateDirectory($root)
$fixture = Join-Path $root 'pfirewall.log'
$product = Join-Path $root 'Bitdefender/Endpoint Security/Logs'
$raw = Join-Path $root 'raw'
$artifactModule = $null
try {
    @'
#Time Format: UTC
#Fields: date time action protocol src-ip dst-ip src-port dst-port path
2025-03-18 10:00:00 DROP TCP 192.0.2.1 198.51.100.1 50000 443 RECEIVE
2025-03-18 11:05:00 ALLOW TCP 192.0.2.2 198.51.100.2 50001 443 SEND
#Fields: action date time dst-ip protocol src-ip path
DROP 2025-03-18 11:07:00 2001:db8::2 UDP 2001:db8::1 RECEIVE
bad line
#Time Format: Local
DROP 2025-03-18 11:09:00 2001:db8::2 UDP 2001:db8::1 RECEIVE
'@ | Set-Content -LiteralPath $fixture -Encoding Ascii
    $range = @{ Start = [DateTimeOffset]::Parse('2025-03-18T11:00:00Z'); End = [DateTimeOffset]::Parse('2025-03-18T11:10:00Z') }
    $rows = @(& $module {
        param($Path, $Range)
        Read-WindowsFirewallTraffic -Path $Path -Range $Range -WarningVariable issues -WarningAction SilentlyContinue
        if ($issues.Count -ne 1 -or [string]$issues[0] -notlike '*1 linha*') { throw 'Malformed row warning is missing.' }
    } $fixture $range)
    if ($rows.Count -lt 2 -or $rows[0].Action -ne 'ALLOW' -or $rows[0].DstPort -ne '443' -or $rows[0].Direction -ne 'SEND' -or
        $rows[1].SrcIp -ne '2001:db8::1' -or $rows[1].DstIp -ne '2001:db8::2' -or $rows[1].SourceLine -ne 6 -or $rows[1].DstPort) {
        throw 'Firewall header changes, time window, addresses or source lines were not preserved.'
    }

    & $module {
        param($Path, $Range)
        $script:fixtureFirewallPath = $Path
        function script:Get-NetFirewallProfile { throw 'CIM unavailable in fixture' }
        function script:Get-WindowsFirewallLoggingFromNetsh {
            [pscustomobject]@{ Name = 'Domain'; LogAllowed = 'Desabilitar'; LogBlocked = 'Desabilitar'; LogFileName = $script:fixtureFirewallPath }
            [pscustomobject]@{ Name = 'Private'; LogAllowed = 'Disable'; LogBlocked = 'Enable'; LogFileName = $script:fixtureFirewallPath }
            [pscustomobject]@{ Name = 'Public'; LogAllowed = 'True'; LogBlocked = 'True'; LogFileName = $script:fixtureFirewallPath }
        }
        $rows = @(Get-WindowsFirewallTraffic -Range $Range -WarningVariable issues -WarningAction SilentlyContinue)
        if ($rows.Count -lt 2 -or -not (@($issues) -match "'Domain'.*permitidas e bloqueadas") -or
            -not (@($issues) -match "'Private'.*permitidas\.") -or (@($issues) -match "'Public'.*desabilitado")) {
            throw 'Firewall warnings did not reflect policy or prevented existing logs from being read.'
        }
    } $fixture $range

    $component = Join-Path $product 'EPSecurityService/Archive'
    [void][IO.Directory]::CreateDirectory($component)
    $endpoint = Join-Path $component 'agent.log.1'
    [IO.File]::WriteAllText($endpoint, 'Synthetic endpoint log')
    $settings = Join-Path $component 'settings.ini'
    [IO.File]::WriteAllText($settings, 'Excluded fixture')
    $older = Join-Path $component 'old.log'
    [IO.File]::WriteAllText($older, 'Outside the collection window')
    $locked = Join-Path $component 'locked.log'
    [IO.File]::WriteAllText($locked, 'Locked fixture')
    foreach ($file in $endpoint,$settings,$older,$locked) {
        [IO.File]::SetCreationTimeUtc($file, $range.Start.UtcDateTime.AddDays(-2))
        [IO.File]::SetLastWriteTimeUtc($file, $range.Start.UtcDateTime.AddMinutes(1))
    }
    [IO.File]::SetLastWriteTimeUtc($older, $range.Start.UtcDateTime.AddDays(-1))
    $artifactModule = Import-Module (Join-Path $PSScriptRoot '../src/Forensics/FileArtifacts.psm1') -PassThru -Force
    $lock = [IO.File]::Open($locked, 'Open', 'ReadWrite', 'None')
    try { $result = & $artifactModule {
        param($Root, $Raw, $Range)
        function Get-ForensicArtifactSource { [CmdletBinding()]param($Platform, $Profile) }
        function Get-WindowsFirewallLogSource {
            [CmdletBinding()]param()
            @{ Key = 'firewall-traffic'; Path = $Root; Pattern = 'pfirewall.log'; Depth = 0; Filter = 'WholeFile' }
        }
        $envBefore = $env:ProgramData
        try {
            $env:ProgramData = $Root
            $sources = @(Get-WindowsEndpointLogSource | Where-Object { $_.Path.StartsWith($Root, [StringComparison]::OrdinalIgnoreCase) })
            function Get-WindowsEndpointLogSource { $sources }
            Export-ForensicFileArtifacts -Platform Windows -Profile Full -Range $Range -Directory $Raw
        }
        finally { $env:ProgramData = $envBefore }
    } $root $raw $range }
    finally { $lock.Dispose() }
    if ($result.Files.Count -ne 2) { throw 'The raw file selection included unrelated files or missed a log.' }
    foreach ($file in $result.Files) {
        $published = Join-Path $raw $file.File
        if ((Get-FileHash -LiteralPath $file.SourcePath).Hash -ne (Get-FileHash -LiteralPath $published).Hash) {
            throw 'A captured security log differs from the original.'
        }
    }
    $log = $result.Files | Where-Object Source -eq 'endpoint-logs'
    if ($log.Product -ne 'Bitdefender BEST' -or $log.SourcePath -ne $endpoint -or $log.Filter -ne 'FileWindow') {
        throw 'The published endpoint file lost its product, path or filter.'
    }
    if (-not ($result.Steps | Where-Object { $_.Source -eq 'endpoint-logs' -and $_.Detail.Contains($locked) })) {
        throw 'The report omitted the inaccessible source path.'
    }
    "Firewall parser and raw security logs passed on PowerShell $($PSVersionTable.PSVersion)"
}
finally {
    if ($artifactModule) { Remove-Module -ModuleInfo $artifactModule }
    Remove-Module -ModuleInfo $module
    $resolved = [IO.Path]::GetFullPath($root)
    $expectedParent = [IO.Path]::GetFullPath([IO.Path]::GetTempPath()).TrimEnd('\', '/')
    if ([IO.Path]::GetDirectoryName($resolved) -eq $expectedParent -and [IO.Path]::GetFileName($resolved) -like 'logharvest-security-*') {
        [IO.Directory]::Delete($resolved, $true)
    }
}
