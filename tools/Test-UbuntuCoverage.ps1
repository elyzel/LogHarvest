Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if ($PSVersionTable.PSVersion.Major -lt 7 -or -not $IsLinux) { throw 'Este teste usa arquivos e comandos do Ubuntu.' }

$repo = Split-Path -Parent $PSScriptRoot
$provider = Import-Module (Join-Path $repo 'src/Forensics/Providers/Provider.Ubuntu.psm1') -PassThru -Force
$root = Join-Path ([IO.Path]::GetTempPath()) ('logharvest-ubuntu-fixture-' + [guid]::NewGuid().ToString('N'))
$include = Join-Path $root 'sites'
New-Item -ItemType Directory -Path $include -Force | Out-Null
$configuration = Join-Path $root 'nginx.conf'
$site = Join-Path $root 'primary.conf'
$access = Join-Path $root 'quoted access.log'
$errors = Join-Path $root 'error.log'
@'
include sites/*.conf;
error_log error.log;
# access_log /tmp/disabled.log;
'@ | Set-Content -LiteralPath $configuration
@'
server {
    access_log "quoted access.log";
    include nginx.conf;
    access_log $host;
    error_log stderr;
    access_log syslog:server=127.0.0.1;
}
'@ | Set-Content -LiteralPath $site
New-Item -ItemType SymbolicLink -Path (Join-Path $include 'active.conf') -Target $site | Out-Null
'127.0.0.1 - - [09/Dec/2026:01:02:03 +0000] "GET /?password=EXAMPLE_ONLY HTTP/1.1" 403 123' |
    Set-Content -LiteralPath $access
$localErrorTime = [datetimeoffset]::Parse('2026-12-09T01:02:04Z').ToLocalTime().ToString('yyyy/MM/dd HH:mm:ss')
"$localErrorTime [error] upstream failed token=EXAMPLE_ONLY" | Set-Content -LiteralPath $errors
'2026-12-09T01:02:05Z daemon AUTH_FAILED username=sample password=EXAMPLE_ONLY' |
    Set-Content -LiteralPath (Join-Path $root 'vpn.log')
[void](New-Item -ItemType SymbolicLink -Path (Join-Path $root 'vpn.log.1') -Target $access)

$configResults = & $provider {
    param($Config, $Root)
    Get-UbuntuNginxLogPath -Configuration $Config -Prefix $Root
} $configuration $root -WarningAction SilentlyContinue
if (@($configResults).Count -ne 2 -or $access -cnotin $configResults -or $errors -cnotin $configResults) {
    throw 'Leitura dos includes, caminho com espaco ou ciclo incorretos.'
}

$range = [pscustomobject]@{
    Start = [datetimeoffset]::Parse('2026-12-08T00:00:00Z').UtcDateTime
    End = [datetimeoffset]::Parse('2026-12-10T00:00:00Z').UtcDateTime
}
$logs = @(& $provider {
    param($Access, $Errors, $Root, $Range)
    Get-UbuntuObservedLogFiles 'Nginx' @($Access,$Errors) $Range -Nginx
    Get-UbuntuObservedLogFiles 'OpenVPN' @((Join-Path $Root 'vpn.log')) $Range
} $access $errors $root $range 3>$null)
$events = @($logs | Where-Object TimeCreatedUtc)
if ($events.Count -ne 3 -or $events[0].HttpStatus -ne 403 -or $events[1].Level -ne 'error' -or
    $events[2].EventKind -ne 'AuthenticationFailure' -or ($logs | ConvertTo-Json -Depth 6) -match 'EXAMPLE_ONLY') {
    throw 'Projecao de logs, descarte de link ou protecao de credenciais incorretos.'
}

$limit = @(& $provider { param($Rows) Limit-UbuntuObservedLog $Rows 1 } $logs)
if (@($limit | Where-Object TimeCreatedUtc).Count -ne 1 -or $limit[-1].EventKind -ne 'AuthenticationFailure') {
    throw 'O limite deve manter o evento mais recente e preservar os metadados dos arquivos.'
}

$aptModule = Import-Module (Join-Path $repo 'src/Forensics/Providers/UbuntuCoverage.psm1') -PassThru
$aptList = Join-Path $root 'samples.list'
$aptSources = Join-Path $root 'samples.sources'
'deb [arch=amd64] https://sample:EXAMPLE_ONLY@repo.example/private suite component' | Set-Content -LiteralPath $aptList
@'
Types: deb
URIs: https://repo2.example/private?token=EXAMPLE_ONLY
 https://repo3.example/
Suites: noble
Signed-By: /etc/apt/keyrings/example.gpg
'@ | Set-Content -LiteralPath $aptSources
$aptRows = @(& $aptModule {
    param($Files)
    function Get-UbuntuCoverageFile($Directory,$Pattern) {
        $Files | Where-Object { $_.Name -like $Pattern }
    }
    Get-UbuntuAptSources
} @(Get-Item -LiteralPath $aptList,$aptSources))
$repositories = @($aptRows | ForEach-Object Repositories | Sort-Object)
if (($repositories -join ',') -ne 'https://repo.example,https://repo2.example,https://repo3.example' -or
    ($aptRows | ConvertTo-Json -Depth 4) -match 'EXAMPLE_ONLY|Signed-By') {
    throw 'Sanitizacao das origens APT incorreta.'
}

foreach ($collector in (Get-UbuntuForensicCollector | Where-Object Key -in 'bitdefender-best','vpn-openvpn','vpn-wireguard','vpn-ipsec')) {
    $null = & $collector.Read $range 1 3>$null
}

'OK includes Nginx, logs com campos permitidos, limite, links e origens APT'
