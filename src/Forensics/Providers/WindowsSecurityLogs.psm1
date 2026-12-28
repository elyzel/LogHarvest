Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Get-WindowsEndpointLogSource {
    $programFiles = @($env:ProgramFiles, ${env:ProgramFiles(x86)}, $env:ProgramW6432) |
        Where-Object { $_ } | Sort-Object -Unique
    $locations = @(
        foreach ($root in $programFiles) {
            foreach ($product in 'Endpoint Security', 'Endpoint Security Tools') {
                @{ Product = 'Bitdefender BEST'; Path = Join-Path $root "Bitdefender/$product/logs" }
            }
        }
        if ($env:ProgramData) {
            foreach ($product in 'Endpoint Security', 'Endpoint Security Tools') {
                @{ Product = 'Bitdefender BEST'; Path = Join-Path $env:ProgramData "Bitdefender/$product/Logs" }
            }
            @{ Product = 'Sophos'; Path = Join-Path $env:ProgramData 'Sophos/Endpoint Defense/Logs' }
            @{ Product = 'Sophos'; Path = Join-Path $env:ProgramData 'Sophos/Sophos Anti-Virus/Logs' }
        }
    )
    foreach ($location in $locations) {
        $best = $location.Product -eq 'Bitdefender BEST'
        @{
            Key = 'endpoint-logs'; Product = $location.Product; Path = $location.Path
            Pattern = '*'; FileNameRegex = '\.(?:log(?:\..+)?|txt)$'
            Depth = $(if ($best) { 4 } else { 0 })
            Filter = $(if ($best) { 'FileWindow' } else { 'WholeFile' })
        }
    }
}

function Get-WindowsFirewallLoggingFromNetsh {
    $netsh = Join-Path $env:SystemRoot 'System32/netsh.exe'
    foreach ($name in 'Domain','Private','Public') {
        $lines = @(& $netsh advfirewall show ($name.ToLowerInvariant() + 'profile') logging)
        if ($LASTEXITCODE -ne 0) { throw "netsh retornou $LASTEXITCODE ao consultar o perfil $name." }
        $values = @{}
        foreach ($line in $lines) {
            if ($line -match '^\s*(LogAllowedConnections|LogDroppedConnections|FileName)\s+(.+?)\s*$') {
                $values[$Matches[1]] = $Matches[2]
            }
        }
        if (-not $values.ContainsKey('LogAllowedConnections') -or -not $values.ContainsKey('LogDroppedConnections')) {
            Write-Warning "Configuração de logs do firewall não identificada para o perfil $name."
        }
        [pscustomobject]@{
            Name = $name; LogFileName = $values['FileName']
            LogAllowed = $values['LogAllowedConnections']; LogBlocked = $values['LogDroppedConnections']
        }
    }
}

function Get-WindowsFirewallLogSource {
    [CmdletBinding()]
    param([switch]$ReportDisabled)

    $paths = @(Join-Path $env:SystemRoot 'System32/LogFiles/Firewall/pfirewall.log')
    $profiles = @()
    try {
        $profiles = @(Get-NetFirewallProfile -PolicyStore ActiveStore -ErrorAction Stop)
        if (-not $profiles.Count) { throw 'Nenhum perfil retornado pelo ActiveStore.' }
    }
    catch [System.Management.Automation.PipelineStoppedException] { throw }
    catch {
        try { $profiles = @(Get-WindowsFirewallLoggingFromNetsh) }
        catch [System.Management.Automation.PipelineStoppedException] { throw }
        catch { Write-Warning "Configuração de logs do firewall indisponível. $($_.Exception.Message)" }
    }

    foreach ($profile in $profiles) {
        $paths += $profile.LogFileName
        if (-not $ReportDisabled) { continue }
        $disabled = @(
            if ([string]$profile.LogAllowed -match '^(?:False|0|Disable(?:d)?|Desabilitar|Desabilitado)$') { 'permitidas' }
            if ([string]$profile.LogBlocked -match '^(?:False|0|Disable(?:d)?|Desabilitar|Desabilitado)$') { 'bloqueadas' }
        )
        if ($disabled.Count) {
            Write-Warning "Registro de tráfego do Windows Firewall desabilitado no perfil '$($profile.Name)' para conexões $($disabled -join ' e '). Arquivos existentes ainda serão consultados."
        }
    }

    $seen = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($configured in $paths) {
        if (-not $configured) { continue }
        $path = [Environment]::ExpandEnvironmentVariables($configured.Trim('"'))
        if ($path -notmatch '^[a-z]:[\\/].+[^\\/]$' -or $path -match '[*?\[\]]') {
            Write-Warning "Caminho de log do firewall fora do escopo local: '$path'."
            continue
        }
        try {
            $path = [IO.Path]::GetFullPath($path)
            $root = [IO.DriveInfo]::new([IO.Path]::GetPathRoot($path))
            if ($root.DriveType -eq [IO.DriveType]::Network) {
                Write-Warning "Unidade de rede ignorada para o log do firewall: '$path'."
                continue
            }
        }
        catch [System.Management.Automation.PipelineStoppedException] { throw }
        catch { Write-Warning "Caminho de log do firewall inválido: '$path'. $($_.Exception.Message)"; continue }
        foreach ($candidate in $path,"$path.old") {
            if ($seen.Add($candidate)) {
                @{ Key = 'firewall-traffic'; Path = [IO.Path]::GetDirectoryName($candidate); Pattern = [IO.Path]::GetFileName($candidate); Depth = 0; Filter = 'WholeFile' }
            }
        }
    }
}

function Get-WindowsEndpointLogEvent {
    param([psobject]$Range, [int]$MaxEvents)

    $providers = @{
        'Bitdefender BEST' = 'Bitdefender|^EP(AG|Security)(?:Service)?$'
        'Microsoft Defender Antivirus' = '^Microsoft-Windows-Windows Defender$'
        'Sophos' = 'Sophos'
        'ESET' = '\bESET\b'
        'Trend Micro' = 'Trend Micro|OfficeScan'
        'Symantec Endpoint Protection' = 'Symantec Endpoint Protection|^SEP(?:MasterService)?$'
        'McAfee/Trellix' = 'McAfee|Trellix'
        'CrowdStrike' = 'CrowdStrike|^CSFalconService$'
        'SentinelOne' = 'SentinelOne'
        'Kaspersky' = 'Kaspersky'
    }
    $logs = @{}
    foreach ($providerName in [Diagnostics.Eventing.Reader.EventLogSession]::GlobalSession.GetProviderNames()) {
        $product = $providers.Keys | Where-Object { $providerName -match $providers[$_] } | Select-Object -First 1
        if (-not $product) { continue }
        try {
            $provider = Get-WinEvent -ListProvider $providerName -ErrorAction Stop
            foreach ($link in $provider.LogLinks) {
                if (-not $link.LogName -or $link.LogName -match '/(?:Debug|Analytic)$') { continue }
                if (-not $logs.ContainsKey($link.LogName)) { $logs[$link.LogName] = @{} }
                $logs[$link.LogName][$providerName] = $product
            }
        }
        catch [System.Management.Automation.PipelineStoppedException] { throw }
        catch {
            Write-Warning "Provedor de proteção '$providerName' indisponível. $($_.Exception.Message)"
        }
    }
    foreach ($channel in ($logs.Keys | Sort-Object)) {
        $query = @{ LogName = $channel; ProviderName = @($logs[$channel].Keys); StartTime = $Range.Start; EndTime = $Range.End }
        $options = @{ FilterHashtable = $query; ErrorAction = 'Stop' }
        if ($MaxEvents -gt 0) { $options.MaxEvents = $MaxEvents }
        try {
            Get-WinEvent @options | ForEach-Object {
                $event = $_
                try {
                    $message = $null
                    try { $message = $event.FormatDescription() }
                    catch [System.Management.Automation.PipelineStoppedException] { throw }
                    catch { }
                    $time = $null
                    if ($event.TimeCreated) { $time = $event.TimeCreated.ToUniversalTime().ToString('o') }
                    [pscustomobject]@{
                        Name = "$($logs[$channel][$event.ProviderName]) / Evento $($event.Id)"
                        Product = $logs[$channel][$event.ProviderName]; Source = $channel; Provider = $event.ProviderName
                        EventId = $event.Id; RecordId = [string]$event.RecordId; Level = $event.LevelDisplayName; Message = $message
                        ObservedUtc = $time; EventXml = $event.ToXml()
                    }
                }
                catch [System.Management.Automation.PipelineStoppedException] { throw }
                catch { Write-Warning "Registro de proteção ilegível em '$channel'. $($_.Exception.Message)" }
                finally { $event.Dispose() }
            }
        }
        catch [System.Management.Automation.PipelineStoppedException] { throw }
        catch {
            if ($_.FullyQualifiedErrorId -notmatch '^(NoMatchingEventsFound|NoMatchingLogsFound),') {
                Write-Warning "Falha ao ler eventos em '$channel'. $($_.Exception.Message)"
            }
        }
    }
}

function Read-WindowsFirewallTraffic {
    [CmdletBinding()]
    param([string]$Path, [psobject]$Range)

    $fields = @()
    $format = ''
    $lineNumber = 0
    $invalid = 0
    $start = $Range.Start.ToUniversalTime().Ticks
    $end = $Range.End.ToUniversalTime().Ticks
    $stream = [IO.File]::Open($Path, 'Open', 'Read', ([IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete))
    try {
        $reader = [IO.StreamReader]::new($stream)
        try {
            while ($null -ne ($line = $reader.ReadLine())) {
                $lineNumber++
                if ($line -match '^#Fields:\s*(.+)') { $fields = @($Matches[1].Trim() -split '\s+'); continue }
                if ($line -match '^#Time Format:\s*(.+)') { $format = $Matches[1].Trim(); continue }
                if (-not $line.Trim() -or $line.StartsWith('#')) { continue }

                $values = $line.Trim() -split '\s+'
                if (-not $fields.Count -or $values.Count -ne $fields.Count) { $invalid++; continue }
                $record = @{}
                for ($index = 0; $index -lt $fields.Count; $index++) {
                    if ($values[$index] -ne '-') { $record[$fields[$index]] = $values[$index] }
                }
                $date = [datetime]::MinValue
                $reported = "$($record['date']) $($record['time'])"
                if (-not $record['action'] -or -not [datetime]::TryParseExact($reported, 'yyyy-MM-dd HH:mm:ss',
                        [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::None, [ref]$date)) {
                    $invalid++
                    continue
                }
                $utc = $null
                if ($format -in 'UTC','GMT') { $utc = [datetime]::SpecifyKind($date, [DateTimeKind]::Utc) }
                elseif ($format -eq 'Local' -and -not [TimeZoneInfo]::Local.IsInvalidTime($date) -and -not [TimeZoneInfo]::Local.IsAmbiguousTime($date)) {
                    $utc = [TimeZoneInfo]::ConvertTimeToUtc($date)
                }
                if (-not $utc) { $invalid++; continue }
                if ($utc.Ticks -lt $start -or $utc.Ticks -gt $end) { continue }
                [pscustomobject]@{
                    Name = "$($record['action']) $($record['protocol'])".Trim(); Action = $record['action']; Protocol = $record['protocol']
                    SrcIp = $record['src-ip']; DstIp = $record['dst-ip']; SrcPort = $record['src-port']; DstPort = $record['dst-port']
                    Direction = $record['path']; ObservedUtc = $utc.ToString('o'); ReportedTime = $reported; TimeFormat = $format
                    SourcePath = $Path; SourceLine = $lineNumber
                }
            }
        }
        finally { $reader.Dispose() }
    }
    finally { $stream.Dispose() }
    if ($invalid) { Write-Warning "'$Path': $invalid linha(s) sem campos ou horário interpretável. Consulte o arquivo bruto." }
}

function Get-WindowsFirewallTraffic {
    [CmdletBinding()]
    param([psobject]$Range)

    foreach ($spec in Get-WindowsFirewallLogSource -ReportDisabled) {
        $path = Join-Path $spec.Path $spec.Pattern
        try {
            $attributes = [IO.File]::GetAttributes($path)
            if ($attributes -band ([IO.FileAttributes]::Directory -bor [IO.FileAttributes]::ReparsePoint)) { continue }
            Read-WindowsFirewallTraffic -Path $path -Range $Range
        }
        catch [IO.FileNotFoundException], [IO.DirectoryNotFoundException] { }
        catch [System.Management.Automation.PipelineStoppedException] { throw }
        catch { Write-Warning "Falha ao ler '$path'. $($_.Exception.Message)" }
    }
}

Export-ModuleMember -Function Get-WindowsEndpointLogSource,Get-WindowsFirewallLogSource,Get-WindowsEndpointLogEvent,Get-WindowsFirewallTraffic
