Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$script:LevelNumbers = @{ Critical = 1; Error = 2; Warning = 3; Information = 4; Verbose = 5 }
$script:LevelLabels = @{ 0 = 'Sempre'; 1 = 'Crítico'; 2 = 'Erro'; 3 = 'Aviso'; 4 = 'Informação'; 5 = 'Detalhado' }

function Get-EventLevelNumber {
    <#
    .SYNOPSIS
    Converte seletores de nível em códigos do Windows.
    .PARAMETER Level
    Níveis aceitos na linha de comando.
    .EXAMPLE
    Get-EventLevelNumber -Level Error, Warning
    #>
    [CmdletBinding()]
    param(
        [ValidateSet('Critical', 'Error', 'Warning', 'Information', 'Verbose')]
        [string[]]$Level
    )

    foreach ($name in $Level) { $script:LevelNumbers[$name] }
}

function Get-LogAvailability {
    <#
    .SYNOPSIS
    Identifica se um canal existe, está habilitado e pode ser listado.
    .PARAMETER LogName
    Nome literal do canal ou * para representar todos os logs.
    .EXAMPLE
    Get-LogAvailability -LogName System
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][ValidateNotNullOrEmpty()][string]$LogName)

    $result = [pscustomobject]@{ Available = $true; Detail = ''; Oldest = $false; AccessDenied = $false; Missing = $false; Disabled = $false }
    if ($LogName -eq '*') { return $result }

    $channel = $null
    try {
        $channel = Get-WinEvent -ListLog $LogName
        if (-not $channel.IsEnabled) {
            $result.Available = $false
            $result.Disabled = $true
            $result.Detail = 'canal desabilitado'
        }
        $result.Oldest = $channel.LogType -in 'Analytical', 'Debug'
    }
    catch {
        $result.Available = $false
        # O Windows PowerShell 5.1 encapsula a exceção de acesso.
        if ($_.Exception.GetBaseException() -is [UnauthorizedAccessException]) {
            $result.AccessDenied = $true
            $result.Detail = 'acesso negado'
        }
        elseif ($_.FullyQualifiedErrorId -like 'NoMatchingLogsFound,*') {
            $result.Missing = $true
            $result.Detail = 'canal inexistente'
        }
        else { throw }
    }
    finally {
        if ($null -ne $channel) { $channel.Dispose() }
    }
    return $result
}

function Invoke-LogQuery {
    <#
    .SYNOPSIS
    Consulta eventos no Windows e devolve registros normalizados.
    .PARAMETER LogName
    Nome do canal ou * para consultar os canais ativos com registros.
    .PARAMETER Start
    Limite inferior do intervalo.
    .PARAMETER End
    Limite superior do intervalo.
    .PARAMETER Id
    IDs de evento aceitos.
    .PARAMETER Level
    Códigos de nível aceitos.
    .PARAMETER MaxEvents
    Limite de eventos no resultado, com zero para ausência de limite.
    .PARAMETER Silent
    Oculta o progresso.
    .PARAMETER SkipDetails
    Lê apenas metadados para preservar os eventos nativos na exportação EVTX.
    .PARAMETER Quick
    Mantém o nível e o SID original e pula a renderização da mensagem e do nome do nível.
    .PARAMETER ChannelStatus
    Resultado de Get-LogAvailability para um canal individual já verificado.
    .PARAMETER IncludeLogonContext
    Inclui conta e endereço de origem dos eventos de logon de Segurança.
    .PARAMETER OnProgress
    Recebe o canal atual, a quantidade de canais e a contagem de eventos lidos.
    .PARAMETER ChannelResults
    Referência que recebe o estado, a contagem lida e os identificadores de erro de cada canal consultado.
    .EXAMPLE
    Invoke-LogQuery -LogName System -Start (Get-Date).AddHours(-1) -End (Get-Date) -MaxEvents 20
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][ValidateNotNullOrEmpty()][string]$LogName,
        [Parameter(Mandatory)][datetime]$Start,
        [Parameter(Mandatory)][ValidateScript({ $_.Year -ge 1601 })][datetime]$End,
        [ValidateRange(0, 65535)][int[]]$Id,
        [ValidateRange(1, 5)][int[]]$Level,
        [ValidateRange(0, 2147483647)][int]$MaxEvents,
        [switch]$Silent,
        [switch]$SkipDetails,
        [switch]$Quick,
        [psobject]$ChannelStatus,
        [switch]$IncludeLogonContext,
        [scriptblock]$OnProgress,
        [ref]$ChannelResults,
        [switch]$IncludeTriageContext
    )

    if ($Start -gt $End) { throw 'A data inicial deve ser anterior à data final.' }
    $warningAction = 'Continue'
    if ($Silent) { $warningAction = 'SilentlyContinue' }
    $allLogs = $LogName -eq '*'
    $channels = [Collections.Generic.List[object]]::new()
    if ($allLogs) {
        # Alguns canais recusam a leitura da configuração para usuários sem elevação.
        $listErrors = @()
        Get-WinEvent -ListLog '*' -Force -ErrorAction SilentlyContinue -ErrorVariable listErrors | ForEach-Object {
            try {
                if ($_.IsEnabled -and $_.RecordCount -gt 0) {
                    $channels.Add(@{ Name = $_.LogName; Oldest = ($_.LogType -in 'Analytical', 'Debug') })
                }
            }
            finally { $_.Dispose() }
        }
        if ($listErrors.Count -gt 0) {
            Write-Warning "$($listErrors.Count) canal(is) ignorado(s) por falha ao ler a configuração. Use -Verbose para ver os detalhes." -WarningAction $warningAction
            foreach ($failure in $listErrors) { Write-Verbose $failure.Exception.Message }
        }
    }
    else {
        $status = $ChannelStatus
        if ($null -eq $status) { $status = Get-LogAvailability -LogName $LogName }
        if (-not $status.Available) { throw "Canal '$LogName' indisponível ($($status.Detail))." }
        $channels.Add(@{ Name = $LogName; Oldest = $status.Oldest })
    }

    $events = [Collections.Generic.List[object]]::new()
    $channelResultsList = [Collections.Generic.List[object]]::new()
    $sidCache = @{
        'S-1-5-18' = 'NT AUTHORITY\SYSTEM'
        'S-1-5-19' = 'NT AUTHORITY\LOCAL SERVICE'
        'S-1-5-20' = 'NT AUTHORITY\NETWORK SERVICE'
    }
    $localAccountsLoaded = $false
    $channelIndex = 0
    try {
        foreach ($channel in $channels) {
            $channelIndex++
            $processed = 0
            $activity = 'Consultando eventos do Windows'
            if ($OnProgress) {
                $progressTimer = [Diagnostics.Stopwatch]::StartNew()
                $null = & $OnProgress @{ Channel = $channel.Name; ChannelIndex = $channelIndex; ChannelCount = $channels.Count; Processed = 0 }
            }
            elseif (-not $Silent) {
                Write-Progress -Activity $activity -Status $channel.Name -PercentComplete ([int](100 * ($channelIndex - 1) / $channels.Count))
            }

            $filter = @{ LogName = $channel.Name; StartTime = $Start; EndTime = $End }
            if ($null -ne $Id -and $Id.Count -gt 0) { $filter.Id = $Id }
            if ($Level) { $filter.Level = $Level }

            $query = @{ FilterHashtable = $filter; Oldest = $channel.Oldest }
            if ($MaxEvents -gt 0 -and -not $channel.Oldest) { $query.MaxEvents = $MaxEvents }

            $readErrors = @()
            try {
                # Capture os erros do cmdlet por canal. No Windows PowerShell 5.1,
                # tratar NoMatchingEventsFound apenas no catch do pipeline pode abortar All.
                Get-WinEvent @query -ErrorAction SilentlyContinue -ErrorVariable +readErrors | ForEach-Object {
                    $event = $_
                    try {
                        $processed++
                        if ($OnProgress -and (($processed % 32) -eq 0 -or $progressTimer.ElapsedMilliseconds -ge 500)) {
                            $null = & $OnProgress @{ Channel = $channel.Name; ChannelIndex = $channelIndex; ChannelCount = $channels.Count; Processed = $processed }
                            $progressTimer.Restart()
                        }
                        elseif (-not $Silent -and -not $OnProgress -and ($processed % 200) -eq 0) {
                            Write-Progress -Activity $activity -Status "$($channel.Name) - $processed eventos lidos"
                        }
                        $entry = [ordered]@{
                            TimeCreated = $event.TimeCreated
                            Id = $event.Id
                            Level = $null
                            LevelDisplayName = $null
                            ProviderName = $event.ProviderName
                            LogName = $event.LogName
                            MachineName = $event.MachineName
                            UserId = $null
                            Message = $null
                            RecordId = $event.RecordId
                        }
                        if (-not $SkipDetails) {
                            if ($null -ne $event.Level) {
                                $entry.Level = $script:LevelLabels[[int]$event.Level]
                                if (-not $entry.Level) { $entry.Level = "Nível $($event.Level)" }
                            }
                            $sid = $event.UserId
                            if ($null -ne $sid) { $entry.UserId = $sid.Value }
                            if (-not $Quick) {
                                try { $entry.LevelDisplayName = $event.LevelDisplayName }
                                catch [System.Diagnostics.Eventing.Reader.EventLogException] { Write-Verbose 'Nome de nível indisponível.' }

                                if ($null -ne $sid -and -not $localAccountsLoaded -and -not $sidCache.ContainsKey($sid.Value)) {
                                    $localAccountsLoaded = $true
                                    # Consulta apenas a base local. SIDs de domínio ficam no formato original.
                                    foreach ($class in 'Win32_UserAccount', 'Win32_Group') {
                                        try {
                                            Get-CimInstance -ClassName $class -Filter 'LocalAccount = TRUE' -Property SID, Name, Domain | ForEach-Object {
                                                $sidCache[$_.SID] = '{0}\{1}' -f $_.Domain, $_.Name
                                            }
                                        }
                                        catch [System.Management.Automation.PipelineStoppedException] { throw }
                                        catch { Write-Verbose "Não foi possível consultar as contas locais: $($_.Exception.Message)" }
                                    }
                                }
                                if ($null -ne $sid -and $sidCache.ContainsKey($sid.Value)) { $entry.UserId = $sidCache[$sid.Value] }

                                try { $entry.Message = $event.FormatDescription() }
                                catch [System.Diagnostics.Eventing.Reader.EventLogException] { Write-Verbose 'Descrição do provedor indisponível.' }
                            }
                        }
                        if ($IncludeLogonContext) {
                            $entry.Account = ''
                            $entry.RemoteAddress = ''
                            $entry.PasswordAudit = $null
                            if ($entry.LogName -eq 'Security' -and $entry.Id -in 4624,4625,4723,4724) {
                                try {
                                    $xml = [xml]$event.ToXml()
                                    $fields = @{}
                                    foreach ($field in $xml.SelectNodes('//*[local-name()="EventData"]/*[local-name()="Data"]')) {
                                        $name = $field.GetAttribute('Name')
                                        if ($name -in 'TargetUserName','TargetDomainName','TargetUserSid','TargetSid',
                                            'IpAddress','Status','SubStatus','LogonType','ProcessName','WorkstationName','AuthenticationPackageName') {
                                            $fields[$name] = $field.InnerText
                                        }
                                    }
                                    $entry.Account = [string]$fields['TargetUserName']
                                    $entry.RemoteAddress = [string]$fields['IpAddress']
                                    if ($entry.Id -ne 4624) {
                                        $fields['AuditSuccess'] = $false
                                        if ($entry.Id -in 4723,4724) {
                                            $success = [long][Diagnostics.Eventing.Reader.StandardEventKeywords]::AuditSuccess
                                            $fields['AuditSuccess'] = ($event.Keywords -band $success) -ne 0
                                        }
                                        $entry.PasswordAudit = $fields
                                    }
                                }
                                catch [System.Management.Automation.PipelineStoppedException] { throw }
                                catch { Write-Verbose 'Contexto de autenticação do evento indisponível.' }
                            }
                        }
                        if ($IncludeTriageContext -and $entry.Id -eq 4104 -and
                            $entry.LogName -eq 'Microsoft-Windows-PowerShell/Operational') {
                            try {
                                $xml = [xml]$event.ToXml()
                                $block = $xml.SelectSingleNode('//*[local-name()="EventData"]/*[local-name()="Data"][@Name="ScriptBlockText"]')
                                if ($block -and $block.InnerText -match '(?i)\b(?:FromBase64String|Invoke-Expression)\b|(?:^|\s)-EncodedCommand\b') {
                                    $entry.TriageScriptMarker = $true
                                }
                            }
                            catch [System.Management.Automation.PipelineStoppedException] { throw }
                            catch { Write-Warning 'Campo ScriptBlockText indisponível para revisão de triagem.' -WarningAction $warningAction }
                        }
                        $events.Add([pscustomobject]$entry)
                    }
                    finally { $event.Dispose() }
                }
            }
            catch [System.Management.Automation.PipelineStoppedException] { throw }
            catch [OperationCanceledException] { throw }
            catch {
                if ($readErrors -notcontains $_) { $readErrors = @($readErrors) + $_ }
            }

            if ($OnProgress -and $processed) {
                $null = & $OnProgress @{ Channel = $channel.Name; ChannelIndex = $channelIndex; ChannelCount = $channels.Count; Processed = $processed }
            }
            $channelErrors = @($readErrors | Where-Object FullyQualifiedErrorId -notlike 'NoMatchingEventsFound,*')
            if ($ChannelResults) {
                $state = if ($channelErrors.Count) {
                    if ($processed) { 'Parcial' } else { 'Falhou' }
                }
                elseif ($processed) { 'Completa' }
                else { 'Sem resultados' }
                $channelResultsList.Add([pscustomobject]@{
                    Source = $channel.Name; Status = $state; RecordsRead = $processed
                    ErrorIds = @($channelErrors | ForEach-Object FullyQualifiedErrorId)
                })
            }
            foreach ($readError in $channelErrors) {
                $detail = $readError.Exception.Message
                if ($readError.Exception.GetBaseException() -is [UnauthorizedAccessException]) { $detail = 'acesso negado' }
                elseif ($readError.FullyQualifiedErrorId -like 'NoMatchingLogsFound,*') { $detail = 'canal inexistente ou removido' }
                $message = "Falha na consulta ao canal '$($channel.Name)' ($detail)."
                if (-not $allLogs) { throw [InvalidOperationException]::new($message, $readError.Exception) }
                Write-Warning $message -WarningAction $warningAction
            }

            # Mantém o limite global sem descartar um canal só pela ordem da enumeração.
            if ($MaxEvents -gt 0 -and $events.Count -gt $MaxEvents) {
                $kept = @($events | Sort-Object -Property TimeCreated, RecordId -Descending | Select-Object -First $MaxEvents)
                $events.Clear()
                $events.AddRange($kept)
            }
        }
        $events | Sort-Object -Property TimeCreated, RecordId -Descending
    }
    finally {
        if ($ChannelResults) { $ChannelResults.Value = $channelResultsList.ToArray() }
        if (-not $Silent -and -not $OnProgress) { Write-Progress -Activity 'Consultando eventos do Windows' -Completed }
    }
}

Export-ModuleMember -Function Get-EventLevelNumber, Get-LogAvailability, Invoke-LogQuery
