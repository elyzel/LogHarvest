Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot '../../Windows/EventQuery.psm1')
Import-Module (Join-Path $PSScriptRoot '../../Windows/EventExport.psm1')
Import-Module (Join-Path $PSScriptRoot 'WindowsInventory.psm1')
Import-Module (Join-Path $PSScriptRoot 'WindowsStorage.psm1')
Import-Module (Join-Path $PSScriptRoot '../UserProfiles.psm1')

function Get-TcpSnapshotFromNetstat {
    $lines = @(& (Join-Path $env:SystemRoot 'System32/netstat.exe') -ano 2>&1)
    if ($LASTEXITCODE -ne 0) { throw "netstat retornou $LASTEXITCODE. $($lines -join ' ')" }

    foreach ($line in $lines -match '^\s*TCP\s+') {
        if ($line -notmatch '^\s*TCP\s+(?<local>\S+):(?<port>\d+)\s+(?<remote>\S+):(?<remotePort>\d+)\s+(?<state>\S+)\s+(?<pid>\d+)\s*$') {
            throw 'netstat retornou uma conexão TCP em formato desconhecido.'
        }
        [pscustomobject]@{
            LocalAddress = $Matches.local.Trim('[', ']'); LocalPort = [int]$Matches.port
            RemoteAddress = $Matches.remote.Trim('[', ']'); RemotePort = [int]$Matches.remotePort
            State = $Matches.state; OwningProcess = [int]$Matches.pid
        }
    }
}

function Get-NetworkSnapshotFromDotNet {
    foreach ($adapter in [Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces()) {
        $properties = $adapter.GetIPProperties()
        $ipv4 = if ($adapter.Supports('IPv4')) { $properties.GetIPv4Properties() }
        $ipv6 = if ($adapter.Supports('IPv6')) { $properties.GetIPv6Properties() }
        $index = if ($null -ne $ipv4) { $ipv4.Index } elseif ($null -ne $ipv6) { $ipv6.Index }
        [pscustomobject]@{
            InterfaceAlias = $adapter.Name; InterfaceIndex = $index
            IPv4Address = @($properties.UnicastAddresses | Where-Object { $_.Address.AddressFamily -eq 'InterNetwork' } | ForEach-Object { $_.Address.ToString() })
            IPv6Address = @($properties.UnicastAddresses | Where-Object { $_.Address.AddressFamily -eq 'InterNetworkV6' } | ForEach-Object { $_.Address.ToString() })
            IPv4DefaultGateway = @($properties.GatewayAddresses | Where-Object { $_.Address.AddressFamily -eq 'InterNetwork' } | ForEach-Object { $_.Address.ToString() })
            DNSServer = @($properties.DnsAddresses | ForEach-Object { $_.ToString() })
        }
    }
}

function Get-LocalUserSnapshot {
    $computer = [Environment]::MachineName
    foreach ($user in Get-LocalUser) {
        $account = [ADSI]"WinNT://$computer/$($user.Name),user"
        $locked = $null
        try {
            $account.RefreshCache(@('UserFlags'))
            $locked = [bool]([int]$account.Properties['UserFlags'].Value -band 0x10)
        }
        catch [System.Management.Automation.PipelineStoppedException] { throw }
        catch { Write-Warning 'Não foi possível verificar o bloqueio de uma conta local via ADSI.' }
        finally { $account.Dispose() }

        [pscustomobject]@{
            Name = $user.Name; Disabled = -not $user.Enabled; Lockout = $locked
            SID = $user.SID.Value; Domain = $computer
        }
    }
}

function Get-SystemSnapshotFromRegistry {
    $version = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    $build = [int]$version.CurrentBuildNumber
    $caption = $version.ProductName
    if ($version.InstallationType -eq 'Client' -and $build -ge 22000) {
        $caption = $caption -replace '^Windows 10\b', 'Windows 11'
    }
    $architecture = if ([Environment]::Is64BitOperatingSystem) { '64-bit' } else { '32-bit' }
    $bootTime = $null
    try {
        $event = Get-WinEvent -FilterHashtable @{
            LogName = 'System'; ProviderName = 'Microsoft-Windows-Kernel-General'; Id = 12
        } -MaxEvents 1
        try {
            $xml = [xml]$event.ToXml()
            $start = $xml.SelectSingleNode('//*[local-name()="EventData"]/*[local-name()="Data"][@Name="StartTime"]')
            if ($null -eq $start) { throw 'O evento de inicialização não contém StartTime.' }
            $bootTime = [datetimeoffset]::Parse($start.InnerText, [cultureinfo]::InvariantCulture).LocalDateTime
        }
        finally { $event.Dispose() }
    }
    catch [System.Management.Automation.PipelineStoppedException] { throw }
    catch { Write-Warning "Hora de inicialização indisponível no log Sistema. $($_.Exception.Message)" }

    [pscustomobject]@{
        Caption = $caption; Version = '{0}.{1}.{2}' -f $version.CurrentMajorVersionNumber, $version.CurrentMinorVersionNumber, $build
        BuildNumber = [string]$build; OSArchitecture = $architecture; LastBootUpTime = $bootTime; Volume = $env:SystemDrive
    }
}

function Get-ServiceSnapshotFromScm {
    $lines = @(& (Join-Path $env:SystemRoot 'System32/sc.exe') queryex 'type=' service 'state=' all 'bufsize=' 262144 2>&1)
    if ($LASTEXITCODE -ne 0) { throw "sc.exe retornou $LASTEXITCODE. $($lines -join ' ')" }

    # Cada bloco começa com o nome interno do serviço, mesmo com rótulos localizados.
    $processes = @{}
    $serviceName = $null
    foreach ($line in $lines) {
        if ([string]::IsNullOrWhiteSpace($line)) { $serviceName = $null }
        elseif (-not $serviceName -and $line -match '^\S[^:]*:\s*(?<name>\S.*?)\s*$') { $serviceName = $Matches.name }
        elseif ($serviceName -and $line -match '^\s+PID\s*:\s*(?<pid>\d+)\s*$') { $processes[$serviceName] = [int]$Matches.pid }
    }
    $startModes = @{ 0 = 'Boot'; 1 = 'System'; 2 = 'Auto'; 3 = 'Manual'; 4 = 'Disabled' }
    $incomplete = 0
    foreach ($service in Get-Service) {
        $key = $null
        $startMode = $null
        $startName = $null
        $pathName = $null
        $processId = $processes[$service.Name]
        try {
            $key = Get-Item -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Services\$($service.Name)"
            $start = $key.GetValue('Start')
            if ($null -ne $start) { $startMode = $startModes[$start] }
            $startName = $key.GetValue('ObjectName')
            $pathName = $key.GetValue('ImagePath')
        }
        catch [System.Management.Automation.PipelineStoppedException] { throw }
        catch { Write-Verbose $_.Exception.Message }
        finally { if ($null -ne $key) { $key.Dispose() } }

        if ($null -eq $key -or $null -eq $processId) { $incomplete++ }
        [pscustomobject]@{
            Name = $service.Name; State = $service.Status.ToString(); StartMode = $startMode
            StartName = $startName; PathName = $pathName; ProcessId = $processId
        }
    }
    if ($incomplete -gt 0) { Write-Warning "$incomplete serviço(s) sem configuração no Registro ou PID no instantâneo do SCM." }
}

function Get-LocalGroupSnapshot {
    param([Parameter(Mandatory)][object]$Group)

    $members = [Collections.Generic.List[object]]::new()
    $status = 'Completa'
    $failure = $null
    try {
        Get-LocalGroupMember -SID $Group.SID -ErrorAction Stop | ForEach-Object {
            $members.Add([pscustomobject]@{
                Name = [string]$_.Name
                SID = [string]$_.SID
                ObjectClass = [string]$_.ObjectClass
                PrincipalSource = [string]$_.PrincipalSource
            })
        }
    }
    catch [System.Management.Automation.PipelineStoppedException] { throw }
    catch {
        $status = if ($members.Count) { 'Parcial' } else { 'Falhou' }
        $failure = $_.Exception.Message
        Write-Warning "Não foi possível concluir a leitura dos membros de $($Group.Name) ($($Group.SID)): $failure"
    }
    [pscustomobject]@{
        Name = $Group.Name; SID = [string]$Group.SID; Domain = $Group.Domain
        MembershipStatus = $status; MembershipError = $failure; Members = $members.ToArray()
    }
}

function Get-WindowsForensicInventory {
    [CmdletBinding()]
    param([Parameter(Mandatory)][hashtable]$Collector, [switch]$Quick, [psobject]$Range, [int]$MaxEvents)

    $ErrorActionPreference = 'Stop'
    try {
        $read = if ($Quick -and $Collector.ContainsKey('ReadQuick')) { $Collector.ReadQuick } else { $Collector.Read }
        if ($Collector.ContainsKey('UseRange')) { return @{ Data = @(& $read $Range $MaxEvents) } }
        return @{ Data = @(& $read) }
    }
    catch [Microsoft.Management.Infrastructure.CimException] {
        if (-not $Collector.ContainsKey('Fallback')) { throw }
        $primaryError = $_.Exception.Message
        $fallback = $Collector.Fallback
        try {
            return @{ Data = @(& $fallback.Read); Method = $fallback.Method; PrimaryError = $primaryError }
        }
        catch [System.Management.Automation.PipelineStoppedException] { throw }
        catch { throw "CIM: $primaryError Método alternativo ($($fallback.Method)): $($_.Exception.Message)" }
    }
}

function Get-WindowsForensicCollector {
    <#
    .SYNOPSIS
    Retorna inventários locais, com os dados mais voláteis primeiro.
    .EXAMPLE
    Get-WindowsForensicCollector
    #>
    [CmdletBinding()]
    param()

    @{
        Key = 'conexoes-tcp'; Profiles = @('Access','Persistence')
        Read = { Get-NetTCPConnection -ErrorAction Stop | Select-Object LocalAddress,LocalPort,RemoteAddress,RemotePort,State,OwningProcess }
        Fallback = @{ Method = 'netstat -ano'; Read = { Get-TcpSnapshotFromNetstat } }
    }
    @{ Key = 'processos'; Profiles = @('Persistence'); Read = { Get-WindowsProcessEvidence }; ReadQuick = { Get-WindowsProcessEvidence -Quick } }
    @{ Key = 'sessoes'; Profiles = @('Access'); Read = {
        $rows = & (Join-Path $env:SystemRoot 'System32\quser.exe') 2>&1
        if ($LASTEXITCODE -ne 0) { throw "quser retornou $LASTEXITCODE. $($rows -join ' ')" }
        $rows
    } }
    @{ Key = 'cache-dns'; Profiles = @('Access'); Read = {
        Get-DnsClientCache -ErrorAction Stop | Select-Object Entry,Name,Type,Status,TimeToLive,Data
    } }
    @{
        Key = 'rede'; Profiles = @('Access')
        Read = { Get-NetIPConfiguration -ErrorAction Stop | Select-Object InterfaceAlias,InterfaceIndex,IPv4Address,IPv6Address,IPv4DefaultGateway,DNSServer }
        Fallback = @{ Method = 'NetworkInterface (.NET)'; Read = { Get-NetworkSnapshotFromDotNet } }
    }
    @{
        Key = 'servicos'; Profiles = @('Persistence')
        Read = { Get-CimInstance Win32_Service -ErrorAction Stop | Select-Object Name,State,StartMode,StartName,PathName,ProcessId }
        Fallback = @{ Method = 'Service Control Manager e Registro'; Read = { Get-ServiceSnapshotFromScm } }
    }
    @{ Key = 'tarefas-agendadas'; Profiles = @('Persistence'); Read = {
        Get-ScheduledTask -ErrorAction Stop | Select-Object TaskName,TaskPath,State,Actions,Principal
    } }
    @{
        Key = 'usuarios-locais'; Profiles = @('Access')
        Read = {
            $accounts = @(Get-CimInstance Win32_UserAccount -Filter 'LocalAccount = TRUE' -ErrorAction Stop | Select-Object Name,Disabled,Lockout,SID,Domain)
            Add-WindowsAccountCreationEvidence -Accounts $accounts
        }
        Fallback = @{ Method = 'Get-LocalUser e ADSI'; Read = { Add-WindowsAccountCreationEvidence -Accounts @(Get-LocalUserSnapshot) } }
    }
    @{ Key = 'perfis-usuarios'; Profiles = @(); Read = { Get-WindowsRegisteredUserProfile } }
    @{
        Key = 'grupos-locais'; Profiles = @('Access')
        Read = {
            Get-CimInstance Win32_Group -Filter 'LocalAccount = TRUE' -ErrorAction Stop |
                ForEach-Object { Get-LocalGroupSnapshot -Group $_ }
        }
        Fallback = @{ Method = 'Get-LocalGroup'; Read = {
            foreach ($group in Get-LocalGroup) {
                $domain = if ($group.SID.Value -like 'S-1-5-32-*') { 'BUILTIN' } else { [Environment]::MachineName }
                Get-LocalGroupSnapshot -Group ([pscustomobject]@{ Name = $group.Name; SID = $group.SID.Value; Domain = $domain })
            }
        } }
    }
    @{ Key = 'run-runonce'; Profiles = @('Persistence'); Read = {
        foreach ($branch in 'HKLM:\Software','HKLM:\Software\WOW6432Node','HKCU:\Software') {
            foreach ($name in 'Run','RunOnce') {
                $path = Join-Path $branch "Microsoft\Windows\CurrentVersion\$name"
                if (Test-Path -LiteralPath $path) {
                    $key = Get-Item -LiteralPath $path
                    try {
                        foreach ($value in $key.GetValueNames()) {
                            [pscustomobject]@{ Path = $path; Name = $value; Data = $key.GetValue($value) }
                        }
                    }
                    finally { $key.Dispose() }
                }
            }
        }
    } }
    @{ Key = 'assinaturas-wmi'; Profiles = @('Persistence'); Read = {
        Get-CimInstance -Namespace 'root/subscription' -ClassName '__FilterToConsumerBinding' -ErrorAction Stop |
            Select-Object Filter,Consumer
    } }
    @{
        Key = 'sistema'; Profiles = @()
        Read = {
            Get-CimInstance Win32_OperatingSystem -ErrorAction Stop |
                Select-Object Caption,Version,BuildNumber,OSArchitecture,LastBootUpTime,@{ Name = 'Volume'; Expression = { $_.SystemDrive } }
        }
        Fallback = @{ Method = 'Registro e evento de inicialização'; Read = { Get-SystemSnapshotFromRegistry } }
    }
    @{ Key = 'armazenamento'; Profiles = @(); Read = {
        [IO.DriveInfo]::GetDrives() | Where-Object { $_.IsReady -and $_.DriveType -ne [IO.DriveType]::Network } |
            Select-Object Name,DriveFormat,TotalSize,AvailableFreeSpace,DriveType,@{ Name = 'IsRemovable'; Expression = { $_.DriveType -eq [IO.DriveType]::Removable } }
    } }
    @{ Key = 'discos-presentes'; Profiles = @(); Read = { Get-WindowsStorageDisk } }
    @{ Key = 'particoes'; Profiles = @(); Read = { Get-WindowsStoragePartition } }
    @{ Key = 'instalacoes-so'; Profiles = @(); Read = { Get-WindowsOtherOperatingSystem } }
    @{ Key = 'historico-armazenamento'; Profiles = @(); UseRange = $true; Read = {
        param($Range,$MaxEvents)
        Get-WindowsStorageHistory -Range $Range -MaxEvents $MaxEvents
    } }
    @{ Key = 'softwares'; Profiles = @('Persistence'); Read = {
        $roots = @(
            'HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall',
            'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall',
            'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall'
        )
        foreach ($root in $roots) {
            if (Test-Path -LiteralPath $root) {
                Get-ItemProperty -Path (Join-Path $root '*') | Select-Object DisplayName,DisplayVersion,Publisher,InstallDate
            }
        }
    } }
    @{ Key = 'prefetch-inventario'; Profiles = @('Persistence'); Read = {
        $path = Join-Path $env:SystemRoot 'Prefetch'
        if (-not (Test-Path -LiteralPath $path)) { throw 'A pasta Prefetch não está disponível.' }
        Get-ChildItem -LiteralPath $path -Filter '*.pf' -File | Select-Object Name,Length,CreationTimeUtc,LastWriteTimeUtc
    } }
    @{ Key = 'antivirus'; Profiles = @('Persistence'); Read = {
        Get-CimInstance -Namespace 'root/SecurityCenter2' -ClassName AntiVirusProduct -ErrorAction Stop | Select-Object displayName,productState
    } }
    Get-WindowsAdditionalCollector
}

function Get-WindowsForensicSourceStatus {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Channel)

    Get-LogAvailability -LogName $Channel
}

function Get-WindowsForensicEvent {
    <#
    .SYNOPSIS
    Consulta o canal com os filtros do plano e do caso.
    .PARAMETER Source
    Canal e IDs definidos no catálogo.
    .PARAMETER Range
    Intervalo validado.
    .PARAMETER MaxEvents
    Limite por fonte, com zero para consulta completa.
    .EXAMPLE
    Get-WindowsForensicEvent -Source $source -Range $range -MaxEvents 100
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][ValidateNotNullOrEmpty()][hashtable]$Source,
        [Parameter(Mandatory)][psobject]$Range,
        [ValidateRange(0,2147483647)][int]$MaxEvents,
        [psobject]$ChannelStatus,
        [switch]$Quick,
        [scriptblock]$OnProgress
    )

    $filter = @{ LogName = $Source.Channel; Start = $Range.Start; End = $Range.End }
    if ($Source.ContainsKey('Ids')) { $filter.Id = $Source.Ids }
    Invoke-LogQuery @filter -MaxEvents $MaxEvents -ChannelStatus $ChannelStatus -Silent -IncludeLogonContext -Quick:$Quick -IncludeTriageContext:$Quick -OnProgress $OnProgress
}

function Export-WindowsForensicRaw {
    <#
    .SYNOPSIS
    Preserva os registros nativos selecionados em EVTX.
    .PARAMETER Source
    Canal e IDs definidos no catálogo.
    .PARAMETER Range
    Intervalo validado.
    .PARAMETER Directory
    Diretório de evidências brutas.
    .PARAMETER Events
    Registros já selecionados e normalizados para conferência.
    .EXAMPLE
    Export-WindowsForensicRaw -Source $source -Range $range -Directory $raw -Events $events
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][ValidateNotNullOrEmpty()][hashtable]$Source,
        [Parameter(Mandatory)][psobject]$Range,
        [Parameter(Mandatory)][ValidateNotNullOrEmpty()][string]$Directory,
        [Parameter(Mandatory)][ValidateNotNullOrEmpty()][object[]]$Events,
        [scriptblock]$OnValidationProgress
    )

    $filter = @{ LogName = $Source.Channel; Start = $Range.Start; End = $Range.End }
    if ($Source.ContainsKey('Ids')) { $filter.Id = $Source.Ids }
    Export-LogEvent @filter -Events $Events -LogType $Source.Key -Directory $Directory -Format evtx -OnValidationProgress $OnValidationProgress
}

function Get-WindowsLogCoverage {
    param([string[]]$Channels, [datetime]$RequestedStart)

    foreach ($channel in ($Channels | Sort-Object -Unique)) {
        $configuration = $null
        $oldest = $null
        try {
            $configuration = Get-WinEvent -ListLog $channel -ErrorAction Stop
            $info = [Diagnostics.Eventing.Reader.EventLogSession]::GlobalSession.GetLogInformation($channel, 'LogName')
            $oldestTime = $null
            $oldestError = $null
            if ($configuration.IsEnabled -and $info.RecordCount -gt 0) {
                try {
                    $oldest = Get-WinEvent -LogName $channel -Oldest -MaxEvents 1 -ErrorAction Stop
                    if ($oldest.TimeCreated) { $oldestTime = $oldest.TimeCreated.ToUniversalTime() }
                }
                catch [System.Management.Automation.PipelineStoppedException] { throw }
                catch { $oldestError = $_.Exception.Message }
            }
            [pscustomobject][ordered]@{
                Channel = $channel; Enabled = $configuration.IsEnabled; Records = $info.RecordCount
                FileSize = $info.FileSize; MaximumSize = $configuration.MaximumSizeInBytes; LogMode = $configuration.LogMode.ToString()
                OldestRecordNumber = $info.OldestRecordNumber; OldestEventUtc = $oldestTime
                OldestAfterRequestedStart = $(if ($null -ne $oldestTime) { $oldestTime -gt $RequestedStart.ToUniversalTime() })
                Error = $oldestError
            }
        }
        catch [System.Management.Automation.PipelineStoppedException] { throw }
        catch { [pscustomobject]@{ Channel = $channel; Error = $_.Exception.Message } }
        finally {
            if ($oldest) { $oldest.Dispose() }
            if ($configuration) { $configuration.Dispose() }
        }
    }
}

Export-ModuleMember -Function Get-WindowsForensicCollector,Get-WindowsForensicInventory,
    Get-WindowsForensicSourceStatus,Get-WindowsForensicEvent,Export-WindowsForensicRaw,Get-WindowsLogCoverage
