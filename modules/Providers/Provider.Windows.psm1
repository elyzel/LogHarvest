Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$modules = Split-Path -Parent $PSScriptRoot
Import-Module (Join-Path $modules 'LogQuery.psm1')
Import-Module (Join-Path $modules 'Exporter.psm1')

function Get-WindowsForensicCollector {
    <#
    .SYNOPSIS
    Retorna inventários locais, com os dados mais voláteis primeiro.
    .EXAMPLE
    Get-WindowsForensicCollector
    #>
    [CmdletBinding()]
    param()

    @{ Key = 'conexoes-tcp'; Profiles = @('Access','Persistence'); Read = {
        Get-NetTCPConnection | Select-Object LocalAddress,LocalPort,RemoteAddress,RemotePort,State,OwningProcess
    } }
    @{ Key = 'processos'; Profiles = @('Persistence'); Read = {
        try { Get-CimInstance Win32_Process | Select-Object ProcessId,ParentProcessId,Name,ExecutablePath,CreationDate }
        catch [Microsoft.Management.Infrastructure.CimException] {
            Get-Process | Select-Object @{n='ProcessId';e={$_.Id}},Name,@{n='ExecutablePath';e={$_.Path}}
        }
    } }
    @{ Key = 'sessoes'; Profiles = @('Access'); Read = {
        $rows = & (Join-Path $env:SystemRoot 'System32\quser.exe') 2>&1
        if ($LASTEXITCODE -ne 0) { throw "quser retornou $LASTEXITCODE. $($rows -join ' ')" }
        $rows
    } }
    @{ Key = 'cache-dns'; Profiles = @('Access'); Read = {
        Get-DnsClientCache | Select-Object Entry,Name,Type,Status,TimeToLive,Data
    } }
    @{ Key = 'rede'; Profiles = @('Access'); Read = {
        Get-NetIPConfiguration | Select-Object InterfaceAlias,InterfaceIndex,IPv4Address,IPv6Address,IPv4DefaultGateway,DNSServer
    } }
    @{ Key = 'servicos'; Profiles = @('Persistence'); Read = {
        Get-CimInstance Win32_Service | Select-Object Name,State,StartMode,StartName,PathName,ProcessId
    } }
    @{ Key = 'tarefas-agendadas'; Profiles = @('Persistence'); Read = {
        Get-ScheduledTask | Select-Object TaskName,TaskPath,State,Actions,Principal
    } }
    @{ Key = 'usuarios-locais'; Profiles = @('Access'); Read = {
        Get-CimInstance Win32_UserAccount -Filter 'LocalAccount = TRUE' | Select-Object Name,Disabled,Lockout,SID,Domain
    } }
    @{ Key = 'grupos-locais'; Profiles = @('Access'); Read = {
        Get-CimInstance Win32_Group -Filter 'LocalAccount = TRUE' | Select-Object Name,SID,Domain
    } }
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
        Get-CimInstance -Namespace 'root/subscription' -ClassName '__FilterToConsumerBinding' |
            Select-Object Filter,Consumer
    } }
    @{ Key = 'sistema'; Profiles = @(); Read = {
        Get-CimInstance Win32_OperatingSystem | Select-Object Caption,Version,BuildNumber,OSArchitecture,LastBootUpTime
    } }
    @{ Key = 'armazenamento'; Profiles = @(); Read = {
        [IO.DriveInfo]::GetDrives() | Where-Object { $_.IsReady -and $_.DriveType -ne [IO.DriveType]::Network } |
            Select-Object Name,DriveFormat,TotalSize,AvailableFreeSpace,DriveType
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
        Get-CimInstance -Namespace 'root/SecurityCenter2' -ClassName AntiVirusProduct | Select-Object displayName,productState
    } }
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
        [ValidateRange(0,2147483647)][int]$MaxEvents
    )

    $filter = @{ LogName = $Source.Channel; Start = $Range.Start; End = $Range.End }
    if ($Source.ContainsKey('Ids')) { $filter.Id = $Source.Ids }
    Invoke-LogQuery @filter -MaxEvents $MaxEvents -Silent -IncludeLogonContext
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
        [Parameter(Mandatory)][ValidateNotNullOrEmpty()][object[]]$Events
    )

    $filter = @{ LogName = $Source.Channel; Start = $Range.Start; End = $Range.End }
    if ($Source.ContainsKey('Ids')) { $filter.Id = $Source.Ids }
    Export-LogEvent @filter -Events $Events -LogType $Source.Key -Directory $Directory -Format evtx
}

Export-ModuleMember -Function Get-WindowsForensicCollector,Get-WindowsForensicEvent,Export-WindowsForensicRaw
