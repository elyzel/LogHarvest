Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$script:Utf8Bom = [Text.UTF8Encoding]::new($true)
Import-Module (Join-Path $PSScriptRoot '../Terminal/Terminal.Progress.psm1')
Import-Module (Join-Path $PSScriptRoot 'CaseArtifacts.psm1')
Import-Module (Join-Path $PSScriptRoot 'HarvestHistory.psm1')

function Save-CaseHarvestSteps {
    param(
        [hashtable]$History, $Metadata, [int]$From, [string]$Method,
        [string]$TimeCriterion, [string]$Channel, [Nullable[long]]$Count,
        [Diagnostics.Stopwatch]$Timer, [string]$Validation
    )

    if ($From -ge $Metadata.Steps.Count) { return }
    $steps = $Metadata.Steps.GetRange($From, $Metadata.Steps.Count - $From)
    foreach ($group in ($steps | Group-Object Phase,Source)) {
        $entry = $group.Group[0]
        $export = Get-CaseExportHistory -Steps @($group.Group)
        if (-not $export -or ($export.Status -eq 'Completa' -and -not $export.Files.Count)) { continue }
        $state = $export.Status
        $reason = ''
        $code = ''
        switch ($state) {
            'Sem resultados' { $state = 'Vazio'; $reason = 'Nenhum resultado elegível.' }
            'Ignorada' {
                $state = 'Ignorado'
                $reason = 'Fonte opcional ou etapa dependente indisponível.'
                $code = 'LH-SRC-001'
                if ($entry.Detail -like 'Canal opcional desabilitado*') {
                    $reason = 'Canal opcional desabilitado.'
                    $code = 'LH-SRC-002'
                }
            }
            'Parcial' { $reason = 'Cobertura incompleta. Consulte collection.log.'; $code = 'LH-RES-001' }
            'Falhou' { $reason = 'Falha de aquisição. Consulte collection.log.' }
            'Cancelada' { $state = 'Cancelado'; $reason = 'Coleta interrompida.'; $code = 'LH-RES-002' }
        }
        $elapsed = if ($Timer) { $Timer.ElapsedMilliseconds }
        $window = if ($TimeCriterion -in 'Query','LastWriteUtc') {
            @{ StartUtc = $Metadata.RequestedStartUtc; EndUtc = $Metadata.RequestedEndUtc }
        }
        $record = @{
            History = $History; Phase = $entry.Phase; SourceKey = $entry.Source
            Status = $state; Files = $export.Files; Reason = $reason; Code = $code
            Method = $Method; ChannelOrPath = $Channel
            RecordCount = $Count; DurationMs = $elapsed; Validation = $Validation; Window = $window
            Limits = @{ MaxEvents = $Metadata.MaxEventsPerSource }
        }
        if ($TimeCriterion) { $record.TimeCriterion = $TimeCriterion }
        Add-HarvestRecord @record
    }
}

function Invoke-ForensicCollection {
    <#
    .SYNOPSIS
    Coleta evidências locais e fecha o manifesto com SHA-256.
    .PARAMETER Platform
    Plataforma local Windows ou Ubuntu.
    .PARAMETER Profile
    Perfil do caso.
    .PARAMETER Depth
    Profundidade completa por padrão ou triagem por prioridade.
    .PARAMETER CaseId
    Identificador sem separadores de caminho.
    .PARAMETER CaseName
    Nome exibido no relatório e no manifesto.
    .PARAMETER Examiner
    Nome do examinador.
    .PARAMETER Notes
    Observações do caso.
    .PARAMETER Range
    Intervalo de eventos.
    .PARAMETER Directory
    Diretório de destino já validado.
    .PARAMETER MaxEvents
    Limite de eventos por fonte.
    .PARAMETER Privilege
    Nível de privilégio detectado no host.
    .PARAMETER Silent
    Oculta o progresso.
    .PARAMETER TerminalProgress
    Usa o painel de progresso do terminal.
    .PARAMETER Ascii
    Usa o tema ASCII.
    .PARAMETER ReturnFailedResult
    Retorna o resultado e o histórico mesmo se a coleta falhar após criar o caso.
    .EXAMPLE
    Invoke-ForensicCollection -Platform Windows -Profile Access -CaseId INC-01 -Examiner Ana -Range $range -Directory $output
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][ValidateSet('Windows','Ubuntu')][string]$Platform,
        [Parameter(Mandatory)][ValidateSet('Full','Access','Persistence')][string]$Profile,
        [Parameter(Mandatory)][ValidatePattern('^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$')][string]$CaseId,
        [string]$CaseName,
        [Parameter(Mandatory)][ValidateNotNullOrEmpty()][string]$Examiner,
        [string]$Notes,
        [string[]]$DomainControllerAudit = @(),
        [Parameter(Mandatory)][psobject]$Range,
        [Parameter(Mandatory)][ValidateNotNullOrEmpty()][string]$Directory,
        [ValidateRange(0,2147483647)][int]$MaxEvents,
        [string]$Privilege,
        [switch]$Silent,
        [switch]$TerminalProgress,
        [switch]$Ascii,
        [switch]$ReturnFailedResult,
        [ValidateSet('Full','Triage')][string]$Depth = 'Full'
    )

    $isWindowsHost = [Environment]::OSVersion.Platform -eq [PlatformID]::Win32NT
    if (($Platform -eq 'Windows') -ne $isWindowsHost -or ($Platform -eq 'Ubuntu' -and ($PSVersionTable.PSVersion.Major -lt 7 -or -not $IsLinux))) {
        throw 'A plataforma indicada deve corresponder ao sistema local.'
    }
    $providerPath = Join-Path (Join-Path $PSScriptRoot 'Providers') "Provider.$Platform.psm1"
    Import-Module -Name $providerPath
    $planPath = Join-Path $PSScriptRoot "../../config/Forensic.$Platform.psd1"
    $plan = Import-PowerShellDataFile -LiteralPath $planPath
    $triage = $Depth -eq 'Triage'
    if ($DomainControllerAudit.Count -and (-not $isWindowsHost -or $Profile -eq 'Persistence' -or $triage)) {
        throw 'Os eventos de controlador exigem Análise Forense Completa no Windows, com perfil Completo ou Acesso e autenticação.'
    }
    $sources = @($plan.Sources | Where-Object { $Profile -eq 'Full' -or $Profile -in $_.Profiles })
    $collectors = @(& "Get-${Platform}ForensicCollector" | Where-Object { $_.Profiles.Count -eq 0 -or $Profile -eq 'Full' -or $Profile -in $_.Profiles })
    $unavailableInventory = [Collections.Generic.List[hashtable]]::new()
    if ($triage) {
        $sources = @(foreach ($item in ($sources | Where-Object { $_.Tier -eq 1 } | Sort-Object { $_.Priority }, { $_.Key })) {
            $selection = $item.Clone()
            if ($item.ContainsKey('TriageIds')) { $selection.Ids = $item.TriageIds }
            $selection
        })
        $collectorByKey = @{}
        foreach ($collector in $collectors) { $collectorByKey[$collector.Key] = $collector }
        $collectors = @(foreach ($item in ($plan.Inventory | Where-Object { $_.Tier -eq 0 } | Sort-Object { $_.Priority }, { $_.Key })) {
            if ($collectorByKey.ContainsKey($item.Key)) { $collectorByKey[$item.Key] }
            elseif ($item.ContainsKey('Optional') -and $item.Optional -and ($Profile -eq 'Full' -or $Profile -in $item.Profiles)) {
                $unavailableInventory.Add($item)
            }
        })
    }
    else {
        $sources = @($sources | Where-Object { -not $_.ContainsKey('TriageOnly') -or -not $_.TriageOnly })
        $collectors = @($collectors | Where-Object { -not $_.ContainsKey('TriageOnly') -or -not $_.TriageOnly })
    }
    $batches = @(if ($triage) {
        foreach ($source in $sources) { @{ Sources = @($source) } }
    }
    else { @{ Sources = $sources } })
    $includeBrowsers = -not $triage -and $Profile -in 'Access','Full'

    $stamp = [datetime]::UtcNow.ToString("yyyyMMdd-HHmmssfff'Z'",[cultureinfo]::InvariantCulture)
    $hostName = [Environment]::MachineName -replace '[^A-Za-z0-9._-]','_'
    $root = Join-Path $Directory "CASE-${CaseId}_${hostName}_$stamp"
    [void](New-Item -Path $root -ItemType Directory -ErrorAction Stop)
    $manifest = Join-Path $root '00_manifest'
    $volatile = Join-Path $root '01_volatile'
    $eventsDir = Join-Path $root '02_events'
    $raw = Join-Path $root '03_raw'
    $report = Join-Path $root '04_report'
    foreach ($folder in $manifest,$volatile,$eventsDir,$raw,$report) { [void][IO.Directory]::CreateDirectory($folder) }

    $log = Join-Path $manifest 'collection.log'
    $casePath = Join-Path $manifest 'case.json'
    $hashPath = Join-Path $manifest 'SHA256SUMS.txt'
    $history = New-HarvestHistory -Root $root
    $harvestRecords = @()
    $indicators = @()
    if ([string]::IsNullOrWhiteSpace($CaseName)) { $CaseName = $CaseId }
    $metadata = [ordered]@{
        CaseId = $CaseId; CaseName = $CaseName; Examiner = $Examiner; Notes = $Notes; Platform = $Platform; Profile = $Profile
        Host = $hostName; OS = [Environment]::OSVersion.VersionString; TimeZone = [TimeZoneInfo]::Local.Id
        Privilege = $Privilege; StartedUtc = [datetime]::UtcNow.ToString('o'); EndedUtc = $null
        RequestedStartUtc = $Range.Start.ToUniversalTime().ToString('o')
        RequestedEndUtc = $Range.End.ToUniversalTime().ToString('o')
        MaxEventsPerSource = $MaxEvents; EventCount = 0; Status = 'Em andamento'
        HarvestHistory = '00_manifest/harvest-history.jsonl'; RunId = $history.RunId; Depth = $Depth
        Steps = [Collections.Generic.List[object]]::new()
    }
    $terminal = $null
    $progressArgs = @{ Activity = 'Análise Forense' }
    $failure = $null
    try {
        $acquisitionUser = [Environment]::UserName
        if ($isWindowsHost) {
            $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
            try { $acquisitionUser = $identity.Name }
            finally { $identity.Dispose() }
        }
        $metadata.AcquisitionUser = $acquisitionUser
        $metadata.FileArtifactCount = 0
        if ($includeBrowsers) { $metadata.BrowserVisitCount = 0; $metadata.BrowserDownloadCount = 0 }
        Write-CaseJson -Path $casePath -Value $metadata
        Add-CaseStep $metadata $log 'Manifesto' 'Identificação do caso' 'Concluído' -Files '00_manifest/case.json','00_manifest/collection.log'
        $toolRoot = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '../..')).ProviderPath
        $toolFiles = @(Get-Item -LiteralPath (Join-Path $toolRoot 'LogHarvest.ps1'), (Join-Path $toolRoot 'WinLogExtractor.ps1')
            Get-ChildItem -LiteralPath (Join-Path $toolRoot 'src'), (Join-Path $toolRoot 'config') -Recurse -File)
        $toolHashes = @(foreach ($file in ($toolFiles | Sort-Object FullName)) {
            [ordered]@{ File = $file.FullName.Substring($toolRoot.Length + 1).Replace('\','/')
                SHA256 = (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash.ToLowerInvariant() }
        })
        Write-CaseJson -Path (Join-Path $manifest 'tool-info.json') -Value @{
            Tool = 'LogHarvest'; ForensicSchema = 1; PowerShell = $PSVersionTable.PSVersion.ToString(); SourceHashes = $toolHashes
        }
        Add-CaseStep $metadata $log 'Manifesto' 'Versão e hashes da ferramenta' 'Concluído' -Files '00_manifest/tool-info.json'

        $rows = [Collections.Generic.List[object]]::new()
        $triageRecords = [Collections.Generic.List[object]]::new()
        $selectedBySource = @{}
        $skippedSources = @{}
        $channelStatus = @{}
        $total = $collectors.Count + $sources.Count * 2
        if (-not $triage) { $total++ }
        if ($includeBrowsers) { $total += 2 }
        $completed = 0
        if (-not $Silent -and $TerminalProgress) {
            $phaseNames = @(
                foreach ($collector in $collectors) { 'Voláteis / ' + $collector.Key }
                foreach ($batch in $batches) {
                    foreach ($source in $batch.Sources) { 'Eventos / ' + $source.Key }
                    foreach ($source in $batch.Sources) { 'Brutos / ' + $source.Key }
                }
                if (-not $triage) { 'Arquivos forenses' }
                if ($includeBrowsers) {
                    'Visitas e downloads dos navegadores'
                    'Armazenamento de credenciais'
                }
            )
            $terminal = New-LogHarvestProgress -Names $phaseNames -Ascii:$Ascii -Unit etapas
        }
        foreach ($item in $unavailableInventory) {
            $stepStart = $metadata.Steps.Count
            Add-CaseStep $metadata $log 'Voláteis' $item.Key 'Ignorado' "Pré-requisito opcional não encontrado: $($item.Requires)."
            Save-CaseHarvestSteps $history $metadata $stepStart -Method $item.Requires -TimeCriterion Snapshot
        }
        foreach ($collector in $collectors) {
            if ($TerminalProgress) { Assert-LogHarvestContinue }
            $stepStart = $metadata.Steps.Count
            $stepTimer = [Diagnostics.Stopwatch]::StartNew()
            $method = 'Inventário local'
            if ($terminal) {
                Update-LogHarvestProgress -Session $terminal -Index $completed -Phase Starting
            }
            elseif (-not $Silent) {
                Write-Progress @progressArgs -Status "Voláteis / $($collector.Key)" -PercentComplete ([int](100 * $completed / $total))
            }
            $completed++
            $stageCount = 0
            $stageState = 'Done'
            $warnings = @()
            try {
                if ($Platform -eq 'Windows') {
                    $inventoryArgs = @{ Collector = $collector }
                    if ($collector.ContainsKey('UseRange')) {
                        $inventoryArgs.Range = $Range
                        $inventoryArgs.MaxEvents = $MaxEvents
                    }
                    if ($triage) { $inventoryArgs.Quick = $true }
                    $snapshot = Get-WindowsForensicInventory @inventoryArgs -WarningAction SilentlyContinue -WarningVariable warnings
                }
                else {
                    $read = $collector.Read
                    $onProgress = $null
                    if ($collector.ContainsKey('ReportsProgress') -and ($TerminalProgress -or -not $Silent)) {
                        $progressIndex = $completed - 1
                        $checkBack = Get-Command Assert-LogHarvestContinue -CommandType Function
                        $updateProgress = Get-Command Update-LogHarvestProgress -CommandType Function
                        $onProgress = {
                            param([timespan]$Elapsed)
                            if ($TerminalProgress) { & $checkBack }
                            $detail = 'Verificando arquivos dos pacotes ({0:mm\:ss})' -f $Elapsed
                            if ($terminal) {
                                & $updateProgress -Session $terminal -Index $progressIndex -Phase Starting -Detail $detail
                            }
                            elseif (-not $Silent) {
                                Write-Progress @progressArgs -Status $detail -PercentComplete ([int](100 * $progressIndex / $total))
                            }
                        }.GetNewClosure()
                    }
                    $snapshot = @{ Data = @(& {
                        [CmdletBinding()]
                        param($ReadCollector, $CollectorRange, $CollectorLimit, $ProgressCallback)
                        if ($ProgressCallback) { & $ReadCollector $CollectorRange $CollectorLimit $ProgressCallback }
                        else { & $ReadCollector $CollectorRange $CollectorLimit }
                    } $read $Range $MaxEvents $onProgress -WarningAction SilentlyContinue -WarningVariable warnings) }
                }
                $snapshot.CapturedUtc = [datetime]::UtcNow.ToString('o')
                $stageCount = $snapshot.Data.Count
                if ($collector.ContainsKey('ReportsProgress') -and $warnings.Count) { $stageState = 'Partial' }
                Write-CaseJson -Path (Join-Path $volatile "$($collector.Key).json") -Value $snapshot
                $detail = "$stageCount item(ns)"
                if (-not $stageCount -and $collector.ContainsKey('EmptyDetail')) { $detail = $collector.EmptyDetail }
                if ($snapshot.ContainsKey('Method')) { $method = $snapshot.Method; $detail += " via $method" }
                $status = if ($stageCount) { 'Concluído' } else { 'Vazio' }
                Add-CaseStep $metadata $log 'Voláteis' $collector.Key $status $detail -Files "01_volatile/$($collector.Key).json"
            }
            catch [System.Management.Automation.PipelineStoppedException], [OperationCanceledException] { $stageState = $null; throw }
            catch { $stageState = 'Failed'; Add-CaseStep $metadata $log 'Voláteis' $collector.Key 'Falhou' $_.Exception.Message }
            finally {
                if ($terminal -and $stageState) {
                    Update-LogHarvestProgress -Session $terminal -Index ($completed - 1) -Phase $stageState -Count $stageCount -DurationMs $stepTimer.ElapsedMilliseconds
                }
            }
            foreach ($warning in $warnings) { Add-CaseStep $metadata $log 'Voláteis' $collector.Key 'Atenção' ([string]$warning) }
            Save-CaseHarvestSteps $history $metadata $stepStart -Method $method -TimeCriterion Snapshot -Count $stageCount -Timer $stepTimer
        }

        foreach ($batch in $batches) {
            foreach ($source in $batch.Sources) {
                if ($TerminalProgress) { Assert-LogHarvestContinue }
                $stepStart = $metadata.Steps.Count
                $stepTimer = [Diagnostics.Stopwatch]::StartNew()
                $method = if ($isWindowsHost) { 'Get-WinEvent' } else { 'journalctl ou log de texto' }
                $channel = if ($isWindowsHost) { $source.Channel } else { $source.Key }
                if ($terminal) {
                    Update-LogHarvestProgress -Session $terminal -Index $completed -Phase Starting
                }
                elseif (-not $Silent) {
                    Write-Progress @progressArgs -Status "Eventos / $($source.Key)" -PercentComplete ([int](100 * $completed / $total))
                }
                $completed++
                $stageCount = 0
                $stageState = 'Done'
                $warnings = @()
                try {
                    $query = @{ Source = $source; Range = $Range; MaxEvents = $MaxEvents }
                    if ($Platform -eq 'Windows') {
                        if ($triage) { $query.Quick = $true }
                        if (-not $channelStatus.ContainsKey($source.Channel)) {
                            $channelStatus[$source.Channel] = Get-WindowsForensicSourceStatus -Channel $source.Channel
                        }
                        $query.ChannelStatus = $channelStatus[$source.Channel]
                        if ($source.ContainsKey('Optional') -and $source.Optional -and ($query.ChannelStatus.Missing -or $query.ChannelStatus.Disabled)) {
                            $skippedSources[$source.Key] = if ($query.ChannelStatus.Missing) { 'Canal opcional inexistente neste host.' }
                            else { 'Canal opcional desabilitado neste host.' }
                            $stageState = 'Empty'
                            Add-CaseStep $metadata $log 'Eventos' $source.Key 'Ignorado' $skippedSources[$source.Key]
                            continue
                        }
                        if ($TerminalProgress) {
                            $progressIndex = $completed - 1
                            $checkBack = Get-Command Assert-LogHarvestContinue -CommandType Function
                            $updateProgress = Get-Command Update-LogHarvestProgress -CommandType Function
                            $query.OnProgress = {
                                param($progress)
                                & $checkBack
                                if ($terminal) {
                                    & $updateProgress -Session $terminal -Index $progressIndex -Phase Reading -Count $progress.Processed
                                }
                            }.GetNewClosure()
                        }
                    }
                    $entries = @(& "Get-${Platform}ForensicEvent" @query -WarningAction SilentlyContinue -WarningVariable warnings)
                    if ($MaxEvents -gt 0 -and $entries.Count -gt $MaxEvents) {
                        $entries = @($entries | Sort-Object TimeCreated -Descending | Select-Object -First $MaxEvents)
                    }
                    $stageCount = $entries.Count
                    foreach ($event in $entries) {
                        if ($null -eq $event.TimeCreated) { continue }
                        $utc = ([datetime]$event.TimeCreated).ToUniversalTime()
                        $account = ''
                        $address = ''
                        if ($Platform -eq 'Windows') { $account = $event.Account; $address = $event.RemoteAddress }
                        elseif ($event.Message -match '(?i)(?:failed password for (?:invalid user )?|accepted \S+ for )(?<account>\S+) from (?<address>\S+)') {
                            $account = $Matches.account
                            $address = $Matches.address
                        }
                        $row = [pscustomobject][ordered]@{
                            TimeCreatedUtc = $utc.ToString('o')
                            TimeLocal = $utc.ToLocalTime().ToString('o')
                            Platform = $Platform; LogName = $event.LogName; EventId = $event.Id
                            Level = $event.Level; ProviderName = $event.ProviderName
                            MachineName = $event.MachineName; UserId = $event.UserId
                            Account = $account; RemoteAddress = $address; Message = $event.Message
                        }
                        $rows.Add($row)
                        if ($triage) {
                            $recordId = if ($event.PSObject.Properties['RecordId']) { $event.RecordId }
                            $scriptMarker = $event.PSObject.Properties['TriageScriptMarker'] -and $event.TriageScriptMarker
                            $triageRecords.Add([pscustomobject]@{
                                Event = $row; RecordId = $recordId; SourceKey = $source.Key; ScriptMarker = $scriptMarker
                            })
                        }
                    }
                    if ($Platform -eq 'Windows') { $selectedBySource[$source.Key] = $entries }
                    $status = 'Concluído'
                    if ($entries.Count -eq 0) { $status = 'Vazio' }
                    Add-CaseStep $metadata $log 'Eventos' $source.Key $status "$($entries.Count) evento(s)"
                }
                catch [System.Management.Automation.PipelineStoppedException], [OperationCanceledException] { $stageState = $null; throw }
                catch { $stageState = 'Failed'; Add-CaseStep $metadata $log 'Eventos' $source.Key 'Falhou' $_.Exception.Message }
                finally {
                    if ($terminal -and $stageState) {
                        Update-LogHarvestProgress -Session $terminal -Index ($completed - 1) -Phase $stageState -Count $stageCount -DurationMs $stepTimer.ElapsedMilliseconds
                    }
                }
                foreach ($warning in $warnings) { Add-CaseStep $metadata $log 'Eventos' $source.Key 'Atenção' ([string]$warning) }
                if (-not $stageCount -or $warnings.Count) {
                    Save-CaseHarvestSteps $history $metadata $stepStart -Method $method -TimeCriterion Query -Channel $channel -Count $stageCount -Timer $stepTimer
                }
            }

            foreach ($source in $batch.Sources) {
                if ($TerminalProgress) { Assert-LogHarvestContinue }
                $stepStart = $metadata.Steps.Count
                $stepTimer = [Diagnostics.Stopwatch]::StartNew()
                $method = if ($isWindowsHost) { 'wevtutil' } else { 'journalctl ou cópia de log' }
                $channel = if ($isWindowsHost) { $source.Channel } else { $source.Key }
                $validation = $null
                $rawCount = $null
                if ($terminal) {
                    Update-LogHarvestProgress -Session $terminal -Index $completed -Phase Starting
                }
                elseif (-not $Silent) {
                    Write-Progress @progressArgs -Status "Brutos / $($source.Key)" -PercentComplete ([int](100 * $completed / $total))
                }
                $completed++
                $stageCount = 0
                $stageState = 'Done'
                $warnings = @()
                try {
                    $export = @{ Source = $source; Range = $Range; Directory = $raw }
                    if ($triage -and -not $isWindowsHost -and $source.ContainsKey('TriageRawFiles')) {
                        $export.Source = $source.Clone()
                        $export.Source.Files = $source.Files + $source.TriageRawFiles
                    }
                    if ($Platform -eq 'Windows') {
                        if (-not $selectedBySource.ContainsKey($source.Key)) {
                            $reason = 'Exportação EVTX não executada porque a consulta da fonte falhou.'
                            if ($skippedSources.ContainsKey($source.Key)) { $reason = $skippedSources[$source.Key] }
                            $stageState = 'Empty'
                            Add-CaseStep $metadata $log 'Brutos' $source.Key 'Ignorado' $reason
                            continue
                        }
                        if ($selectedBySource[$source.Key].Count -eq 0) {
                            Add-CaseStep $metadata $log 'Brutos' $source.Key 'Vazio' 'Sem registros selecionados para EVTX.'
                            continue
                        }
                        $export.Events = $selectedBySource[$source.Key]
                        $rawCount = $export.Events.Count
                        if ($TerminalProgress) {
                            $progressIndex = $completed - 1
                            $checkBack = Get-Command Assert-LogHarvestContinue -CommandType Function
                            $updateProgress = Get-Command Update-LogHarvestProgress -CommandType Function
                            if ($terminal) {
                                & $updateProgress -Session $terminal -Index $progressIndex -Phase Exporting
                            }
                            $export.OnValidationProgress = {
                                param($validated, $expected)
                                & $checkBack
                                if ($terminal) {
                                    $percent = [int][math]::Floor(100 * $validated / $expected)
                                    & $updateProgress -Session $terminal -Index $progressIndex -Phase Validating -Count $validated -Total $expected -SubPercent $percent
                                }
                            }.GetNewClosure()
                        }
                    }
                    $files = @(& "Export-${Platform}ForensicRaw" @export -WarningAction SilentlyContinue -WarningVariable warnings)
                    $status = 'Concluído'
                    $stageCount = $files.Count
                    if ($files.Count -eq 0) { $status = 'Vazio' }
                    $prefixLength = [IO.Path]::GetFullPath($root).Length + 1
                    $relativeFiles = @($files | ForEach-Object { [IO.Path]::GetFullPath($_).Substring($prefixLength).Replace('\','/') })
                    if ($isWindowsHost -and $files.Count) { $validation = 'EVTX: IDs conferidos' }
                    Add-CaseStep $metadata $log 'Brutos' $source.Key $status "$($files.Count) arquivo(s)" -Files $relativeFiles
                }
                catch [System.Management.Automation.PipelineStoppedException], [OperationCanceledException] { $stageState = $null; throw }
                catch { $stageState = 'Failed'; Add-CaseStep $metadata $log 'Brutos' $source.Key 'Falhou' $_.Exception.Message }
                finally {
                    if ($stageState) {
                        foreach ($warning in $warnings) { Add-CaseStep $metadata $log 'Brutos' $source.Key 'Atenção' ([string]$warning) }
                        $criterion = if ($isWindowsHost) { 'Query' }
                        Save-CaseHarvestSteps $history $metadata $stepStart -Method $method -TimeCriterion $criterion -Channel $channel -Count $rawCount -Timer $stepTimer -Validation $validation
                    }
                    if ($terminal -and $stageState) {
                        Update-LogHarvestProgress -Session $terminal -Index ($completed - 1) -Phase $stageState -Count $stageCount -DurationMs $stepTimer.ElapsedMilliseconds
                    }
                }
            }
        }

        if (-not $triage) {
            if ($TerminalProgress) { Assert-LogHarvestContinue }
            $stepStart = $metadata.Steps.Count
            if ($terminal) { Update-LogHarvestProgress -Session $terminal -Index $completed -Phase Starting }
            elseif (-not $Silent) { Write-Progress @progressArgs -Status 'Arquivos forenses' -PercentComplete ([int](100 * $completed / $total)) }
            $artifactCount = 0
            $artifactState = 'Done'
            try {
                Import-Module (Join-Path $PSScriptRoot 'FileArtifacts.psm1')
                $artifactPath = Join-Path $raw 'artifacts'
                [void][IO.Directory]::CreateDirectory($artifactPath)
                $fileArtifacts = Export-ForensicFileArtifacts -Platform $Platform -Profile $Profile -Range $Range -Directory $artifactPath
                $artifactCount = $fileArtifacts.Files.Count
                $metadata.FileArtifactCount = $artifactCount
                if (-not $artifactCount) { $artifactState = 'Empty' }
                $filesBySource = @{}
                foreach ($group in ($fileArtifacts.Files | Group-Object Source)) { $filesBySource[$group.Name] = @($group.Group | ForEach-Object { "03_raw/artifacts/$($_.File)" }) }
                foreach ($step in $fileArtifacts.Steps) {
                    $published = if ($step.Status -eq 'Concluído' -and $filesBySource.ContainsKey($step.Source)) { $filesBySource[$step.Source] }
                    Add-CaseStep $metadata $log 'Artefatos' $step.Source $step.Status $step.Detail -Files @($published | Where-Object { $_ })
                    if ($step.Status -eq 'Atenção') { $artifactState = 'Partial' }
                }
                Write-CaseJson -Path (Join-Path $artifactPath 'index.json') -Value $fileArtifacts.Files
                Add-CaseStep $metadata $log 'Artefatos' 'Índice' 'Concluído' -Files '03_raw/artifacts/index.json'
                $endpointFiles = @(foreach ($file in $fileArtifacts.Files | Where-Object Source -eq 'endpoint-logs') {
                    [pscustomobject]@{
                        Name = "$($file.Product) / $([IO.Path]::GetFileName($file.SourcePath))"
                        Product = $file.Product; SourcePath = $file.SourcePath; ArchivePath = "03_raw/artifacts/$($file.File)"
                        Length = $file.Length; LastWriteUtc = $file.LastWriteUtc; EvidenceType = 'File'
                    }
                })
                if ($endpointFiles.Count) {
                    $relative = '01_volatile/protecao-endpoint-arquivos.json'
                    Write-CaseJson -Path (Join-Path $root $relative) -Value @{ CapturedUtc = [datetime]::UtcNow.ToString('o'); Data = $endpointFiles }
                    Add-CaseStep $metadata $log 'Artefatos' 'protecao-endpoint-arquivos' 'Concluído' "$($endpointFiles.Count) arquivo(s)." -Files $relative
                }
            }
            catch [System.Management.Automation.PipelineStoppedException] { throw }
            catch {
                $artifactState = 'Failed'
                Add-CaseStep $metadata $log 'Artefatos' 'Arquivos' 'Falhou' "$($_.Exception.Message) [$($_.FullyQualifiedErrorId)]"
            }
            if ($terminal) { Update-LogHarvestProgress -Session $terminal -Index $completed -Phase $artifactState -Count $artifactCount }
            Save-CaseHarvestSteps $history $metadata $stepStart -Method 'Cópia de arquivos'
            $completed++
        }

        if ($includeBrowsers) {
            if ($TerminalProgress) { Assert-LogHarvestContinue }
            if ($terminal) { Update-LogHarvestProgress -Session $terminal -Index $completed -Phase Starting }
            elseif (-not $Silent) { Write-Progress @progressArgs -Status 'Visitas e downloads dos navegadores' -PercentComplete ([int](100 * $completed / $total)) }
            $visits = @()
            $downloads = @()
            $browserContext = @()
            $browserSteps = @()
            $stageState = 'Done'
            try {
                Import-Module (Join-Path $PSScriptRoot 'BrowserHistory.psm1')
                $browserResult = Get-ForensicBrowserHistory -Platform $Platform -Range $Range -MaxEvents $MaxEvents
                $visits = $browserResult.Visits
                $downloads = $browserResult.Downloads
                $browserContext = $browserResult.Context
                $browserSteps = $browserResult.Steps
                foreach ($step in $browserSteps) {
                    Add-CaseStep $metadata $log 'Navegação' $step.Source $step.Status $step.Detail
                }
                $statuses = @($browserResult.Steps | ForEach-Object { $_.Status })
                if ('Falhou' -in $statuses -and 'Concluído' -notin $statuses -and 'Vazio' -notin $statuses) { $stageState = 'Failed' }
                elseif ('Atenção' -in $statuses -or 'Falhou' -in $statuses) { $stageState = 'Partial' }
                elseif ('Concluído' -notin $statuses) { $stageState = 'Empty' }
            }
            catch [System.Management.Automation.PipelineStoppedException] { throw }
            catch {
                $stageState = 'Failed'
                Add-CaseStep $metadata $log 'Navegação' 'Histórico de navegação' 'Falhou' "$($_.Exception.Message) [$($_.FullyQualifiedErrorId)]"
            }
            $stepStart = $metadata.Steps.Count
            $metadata.BrowserVisitCount = $visits.Count
            $metadata.BrowserDownloadCount = $downloads.Count
            $browserCounts = @{ Visits = $visits.Count; Downloads = $downloads.Count; Context = $browserContext.Count }
            $browserUnits = @{ Visits = 'visita(s)'; Downloads = 'download(s)'; Context = 'item(ns)' }
            $browserExports = @{}
            foreach ($kind in $browserCounts.Keys) {
                $count = $browserCounts[$kind]
                $detail = "$count $($browserUnits[$kind])"
                $limitations = @($browserSteps | Where-Object { $_.Kind -in $kind,'Discovery' -and $_.Status -in 'Falhou','Atenção' })
                $status = if ($stageState -eq 'Failed' -or $limitations.Count) {
                    $detail += '. A cobertura está incompleta. Consulte as etapas de navegação.'
                    'Atenção'
                }
                elseif ($count) { 'Concluído' }
                else { 'Vazio' }
                $browserExports[$kind] = @{ Status = $status; Detail = $detail }
            }
            Write-CaseJson -Path (Join-Path $eventsDir 'browser-history.json') -Value $visits
            $export = $browserExports.Visits
            Add-CaseStep $metadata $log 'Navegação' 'Exportação de visitas' @export -Files '02_events/browser-history.json'
            Write-CaseCsv -Path (Join-Path $eventsDir 'browser-history.csv') -Rows $visits `
                -Columns TimeCreatedUtc,Browser,UserProfile,Profile,Database,VisitId,Url,Title
            Add-CaseStep $metadata $log 'Navegação' 'Exportação de visitas' @export -Files '02_events/browser-history.csv'
            Write-CaseJson -Path (Join-Path $eventsDir 'browser-downloads.json') -Value $downloads
            $export = $browserExports.Downloads
            Add-CaseStep $metadata $log 'Navegação' 'Exportação de downloads' @export -Files '02_events/browser-downloads.json'
            Write-CaseJson -Path (Join-Path $eventsDir 'browser-context.json') -Value $browserContext
            $export = $browserExports.Context
            Add-CaseStep $metadata $log 'Navegação' 'Exportação de contexto' @export -Files '02_events/browser-context.json'
            Write-CaseCsv -Path (Join-Path $eventsDir 'browser-downloads.csv') -Rows $downloads `
                -Columns TimeCreatedUtc,EndTimeUtc,Browser,Engine,UserProfile,Profile,Database,DownloadId,Url,FinalUrl,Target,State,ReceivedBytes,TotalBytes
            $export = $browserExports.Downloads
            Add-CaseStep $metadata $log 'Navegação' 'Exportação de downloads' @export -Files '02_events/browser-downloads.csv'
            Save-CaseHarvestSteps $history $metadata $stepStart -Method 'SQLite' -TimeCriterion Query
            if ($terminal) {
                Update-LogHarvestProgress -Session $terminal -Index $completed -Phase $stageState -Count ($visits.Count + $downloads.Count + $browserContext.Count)
            }
            $completed++

            if ($TerminalProgress) { Assert-LogHarvestContinue }
            if ($terminal) { Update-LogHarvestProgress -Session $terminal -Index $completed -Phase Starting }
            elseif (-not $Silent) { Write-Progress @progressArgs -Status 'Armazenamento de credenciais' -PercentComplete ([int](100 * $completed / $total)) }
            $stageState = 'Done'
            $present = 0
            $stepStart = $metadata.Steps.Count
            $stepTimer = [Diagnostics.Stopwatch]::StartNew()
            try {
                Import-Module (Join-Path $PSScriptRoot 'CredentialStorage.psm1')
                $warnings = @()
                $storage = Get-ForensicCredentialStorage -Platform $Platform -WarningAction SilentlyContinue -WarningVariable warnings
                Write-CaseJson -Path (Join-Path $volatile 'credential-storage.json') -Value $storage
                $present = $storage.PresentIndicators
                $metadata.CredentialStorageIndicators = $present
                $issues = @($storage.Stores | Where-Object { $_.Status -in 'Unavailable','SkippedLink','UnexpectedType' }).Count
                $issues += @($storage.WindowsPolicies | Where-Object { $_.Status -in 'Unavailable','UnexpectedValue' }).Count
                foreach ($warning in $warnings) {
                    Add-CaseStep $metadata $log 'Credenciais' 'Armazenamento' 'Atenção' ([string]$warning)
                }
                $status = if ($issues -or $warnings.Count) { 'Atenção' } elseif ($present) { 'Concluído' } else { 'Vazio' }
                if ($status -eq 'Atenção') { $stageState = 'Partial' }
                elseif ($status -eq 'Vazio') { $stageState = 'Empty' }
                Add-CaseStep $metadata $log 'Credenciais' 'Armazenamento' $status "$present indicador(es) presente(s), $issues verificação(ões) inconclusiva(s)." -Files '01_volatile/credential-storage.json'
            }
            catch [System.Management.Automation.PipelineStoppedException] { throw }
            catch {
                $stageState = 'Failed'
                Add-CaseStep $metadata $log 'Credenciais' 'Armazenamento' 'Falhou' "$($_.Exception.Message) [$($_.FullyQualifiedErrorId)]"
            }
            if ($terminal) {
                Update-LogHarvestProgress -Session $terminal -Index $completed -Phase $stageState -Count $present
            }
            Save-CaseHarvestSteps $history $metadata $stepStart -Method 'Inventário de presença' -TimeCriterion Snapshot -Count $present -Timer $stepTimer
        }

        if ($TerminalProgress) { Assert-LogHarvestContinue }
        if ($isWindowsHost) {
            $coverageStart = $metadata.Steps.Count
            $retention = @(Get-WindowsLogCoverage -Channels @($sources.Channel) -RequestedStart $Range.Start)
            Write-CaseJson -Path (Join-Path $manifest 'log-coverage.json') -Value $retention
            Add-CaseStep $metadata $log 'Manifesto' 'Cobertura de logs' 'Concluído' "$($retention.Count) canal(is) consultado(s)" -Files '00_manifest/log-coverage.json'
            $queriedChannels = @($sources | Where-Object { -not $skippedSources.ContainsKey($_.Key) } | ForEach-Object Channel)
            foreach ($channel in $retention) {
                if ($channel.Channel -in $queriedChannels -and $channel.Error) {
                    Add-CaseStep $metadata $log 'Manifesto' 'Cobertura de logs' 'Atenção' "$($channel.Channel). $($channel.Error)"
                }
            }
            Save-CaseHarvestSteps $history $metadata $coverageStart -Method 'Windows Event Log' -TimeCriterion Snapshot -Count $retention.Count
            if ($selectedBySource.ContainsKey('SecurityAccess')) {
                $stepStart = $metadata.Steps.Count
                Import-Module (Join-Path $PSScriptRoot 'PasswordChangeAudit.psm1')
                $securityEvents = $selectedBySource['SecurityAccess']
                $dcStep = 'Eventos de senha do controlador de domínio'
                $product = Get-ItemPropertyValue -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\ProductOptions' -Name ProductType -ErrorAction SilentlyContinue
                if ($product -eq 'LanmanNT') {
                    $dcEvidence = [pscustomobject]@{
                        SchemaVersion = 1; CaseId = $CaseId; ComputerName = $hostName
                        Changes = @(Get-DomainPasswordChanges -Events $securityEvents -ComputerName $hostName)
                    }
                    Write-CaseJson -Path (Join-Path $eventsDir 'domain-password-changes.json') -Value $dcEvidence
                    $state = if ($dcEvidence.Changes.Count) { 'Concluído' } else { 'Vazio' }
                    Add-CaseStep $metadata $log 'Eventos' $dcStep $state "$($dcEvidence.Changes.Count) alteração(ões) observada(s) no controlador local." -Files '02_events/domain-password-changes.json'
                    Save-CaseHarvestSteps $history $metadata $stepStart -Method 'Auditoria Windows' -TimeCriterion Query -Count $dcEvidence.Changes.Count
                }
                $domainChanges = @()
                if ($DomainControllerAudit.Count) {
                    $stepStart = $metadata.Steps.Count
                    $importStep = 'Eventos importados de controladores'
                    $referenced = @{}
                    $imported = @(foreach ($inputPath in ($DomainControllerAudit | Select-Object -Unique)) {
                        try { Import-DomainPasswordChanges -Path $inputPath -CaseId $CaseId }
                        catch [System.Management.Automation.PipelineStoppedException] { throw }
                        catch {
                            Add-CaseStep $metadata $log 'Eventos' $importStep 'Falhou' "$([IO.Path]::GetFileName($inputPath)). $($_.Exception.Message)"
                        }
                    })
                    if ($imported.Count) {
                        foreach ($package in $imported) {
                            foreach ($change in $package.Changes) {
                                $key = "$($change.Host)|$($change.EventId)|$($change.RecordId)|$($change.TimeUtc)"
                                $referenced[$key] = $change
                            }
                        }
                        $domainChanges = @($referenced.Values)
                        $importPath = '02_events/domain-password-changes-imported.json'
                        Write-CaseJson -Path (Join-Path $root $importPath) -Value $imported
                        $state = if ($domainChanges.Count) { 'Concluído' } else { 'Vazio' }
                        Add-CaseStep $metadata $log 'Eventos' $importStep $state "$($domainChanges.Count) alteração(ões) importada(s) de $($imported.Count) arquivo(s)." -Files $importPath
                    }
                    Save-CaseHarvestSteps $history $metadata $stepStart -Method 'Importação de artefatos LogHarvest' -Count $domainChanges.Count
                }
                $stepStart = $metadata.Steps.Count
                $audit = Get-PasswordChangeAudit -Events $securityEvents -DomainChanges $domainChanges
                Write-CaseJson -Path (Join-Path $eventsDir 'password-change-auth-failures.json') -Value $audit
                Add-CaseStep $metadata $log 'Eventos' 'Auditoria de troca de senha' 'Concluído' "$($audit.RelevantFailures) falha(s) relevante(s)" -Files '02_events/password-change-auth-failures.json'
                $metadata.PasswordChangeAudit = [ordered]@{
                    SuccessfulChanges = $audit.SuccessfulChanges
                    RelevantFailures = $audit.RelevantFailures
                    FailuresAfterObservedChange = $audit.FailuresAfterObservedChange
                }
                Save-CaseHarvestSteps $history $metadata $stepStart -Method 'Correlação de eventos' -TimeCriterion Query -Count $audit.RelevantFailures
            }
            elseif ($DomainControllerAudit.Count) {
                $message = 'Eventos de falha da estação indisponíveis para cruzar com os registros fornecidos.'
                Add-CaseStep $metadata $log 'Eventos' 'Eventos de senha do controlador de domínio' 'Ignorado' $message
                Add-HarvestRecord -History $history -Phase 'Eventos' -SourceKey 'Eventos de senha do controlador de domínio' -Status Ignorado -Reason $message
            }
        }
        if ($isWindowsHost) {
            $stepStart = $metadata.Steps.Count
            $timer = [Diagnostics.Stopwatch]::StartNew()
            $source = 'Possível reuso de credencial antiga'
            $storagePath = Join-Path $volatile 'credential-storage.json'
            $auditPath = Join-Path $eventsDir 'password-change-auth-failures.json'
            if (-not ([IO.File]::Exists($storagePath) -and [IO.File]::Exists($auditPath))) {
                $reason = 'Inventário de credenciais ou auditoria de troca de senha indisponível para este caso.'
                Add-CaseStep $metadata $log 'Relatório' $source 'Ignorado' $reason
                Add-HarvestRecord -History $history -Phase 'Relatório' -SourceKey $source -Status Ignorado -Reason $reason
            }
            else {
                try {
                    Import-Module (Join-Path $PSScriptRoot 'CredentialReuse.psm1')
                    $credentialReport = Get-CredentialReuseReport -ComputerName $hostName `
                        -Storage (Get-Content -LiteralPath $storagePath -Raw | ConvertFrom-Json) `
                        -Audit (Get-Content -LiteralPath $auditPath -Raw | ConvertFrom-Json)
                    Write-CaseJson -Path (Join-Path $eventsDir 'credential-reuse-signals.json') -Value $credentialReport
                    Write-CredentialReuseHtml -Path (Join-Path $report 'credential-reuse.html') -Report $credentialReport
                    $details = @($credentialReport.Counts.GetEnumerator() | ForEach-Object { "$($_.Key): $($_.Value)" }) -join ', '
                    $state = if ($credentialReport.Signals.Count) { 'Concluído' } else { 'Vazio' }
                    Add-CaseStep $metadata $log 'Relatório' $source $state $details -Files '02_events/credential-reuse-signals.json','04_report/credential-reuse.html'
                    Save-CaseHarvestSteps $history $metadata $stepStart -Method 'Correlação de eventos e inventário' -TimeCriterion Query -Timer $timer -Count $credentialReport.Signals.Count -Validation $details
                }
                catch [System.Management.Automation.PipelineStoppedException] { throw }
                catch {
                    Add-CaseStep $metadata $log 'Relatório' $source 'Falhou' $_.Exception.Message
                    Save-CaseHarvestSteps $history $metadata $stepStart -Method 'Correlação de eventos e inventário' -TimeCriterion Query -Timer $timer
                }
            }
        }
        if ($triage) {
            $triageOrdered = @($triageRecords | Sort-Object { $_.Event.TimeCreatedUtc }, { $_.RecordId }, { $_.Event.LogName }, SourceKey)
            $ordered = @($triageOrdered | ForEach-Object Event)
            $signalTimer = [Diagnostics.Stopwatch]::StartNew()
            $triageSignals = @(Get-CaseTriageSignals -Records $triageOrdered)
            $metadata.TriageSignalCount = $triageSignals.Count
            $stepStart = $metadata.Steps.Count
            Write-CaseJson -Path (Join-Path $eventsDir 'triage-signals.json') -Value $triageSignals
            $status = if ($triageSignals.Count) { 'Concluído' } else { 'Vazio' }
            Add-CaseStep $metadata $log 'Eventos' 'Sinais de triagem' $status "$($triageSignals.Count) sinal(is) para revisão." -Files '02_events/triage-signals.json'
            Save-CaseHarvestSteps $history $metadata $stepStart -Method 'Regras de triagem' -TimeCriterion Query -Count $triageSignals.Count -Timer $signalTimer
        }
        else { $ordered = @($rows | Sort-Object TimeCreatedUtc,LogName,EventId) }
        $metadata.EventCount = $ordered.Count
        $stepStart = $metadata.Steps.Count
        Write-CaseJson -Path (Join-Path $eventsDir 'events.json') -Value $ordered
        Add-CaseStep $metadata $log 'Eventos' 'Exportação consolidada' 'Concluído' "$($ordered.Count) evento(s)" -Files '02_events/events.json'
        $csvPath = Join-Path $eventsDir 'events.csv'
        Write-CaseCsv -Path $csvPath -Rows $ordered
        Add-CaseStep $metadata $log 'Eventos' 'Exportação consolidada' 'Concluído' -Files '02_events/events.csv'
        $timeline = Join-Path $report 'timeline.csv'
        $timelineTemp = "$timeline.tmp"
        try {
            [IO.File]::Copy($csvPath,$timelineTemp)
            [IO.File]::Move($timelineTemp,$timeline)
        }
        finally { if ([IO.File]::Exists($timelineTemp)) { [IO.File]::Delete($timelineTemp) } }
        Add-CaseStep $metadata $log 'Relatório' 'Linha do tempo' 'Concluído' -Files '04_report/timeline.csv'
        if (-not $ordered.Count) {
            foreach ($step in $metadata.Steps.GetRange($stepStart, $metadata.Steps.Count - $stepStart)) { $step.Status = 'Vazio' }
        }
        Save-CaseHarvestSteps $history $metadata $stepStart -Method 'Consolidação de eventos' -TimeCriterion Query -Count $ordered.Count

        $failures = @{}
        $indicators = @(foreach ($event in $ordered) {
            $signals = @(Get-CaseIndicator -Event $event)
            $windowsLogon = $event.Platform -eq 'Windows' -and $event.LogName -eq 'Security'
            $isSuccess = ($windowsLogon -and $event.EventId -eq 4624) -or
                ($event.Platform -eq 'Ubuntu' -and $event.Message -match '(?i)\baccepted \S+ for ')
            $isFailure = ($windowsLogon -and $event.EventId -eq 4625) -or
                ($event.Platform -eq 'Ubuntu' -and $event.Message -match '(?i)\bfailed password for ')
            if ($isSuccess) {
                $localHour = [datetimeoffset]::Parse($event.TimeLocal,[cultureinfo]::InvariantCulture).Hour
                if ($localHour -ge 22 -or $localHour -lt 6) { $signals += 'Logon entre 22h e 06h locais' }
            }
            $parsedAddress = $null
            if (($isSuccess -or $isFailure) -and $event.Account -and
                [Net.IPAddress]::TryParse($event.RemoteAddress,[ref]$parsedAddress)) {
                $key = '{0}|{1}|{2}' -f $event.MachineName,$event.Account,$parsedAddress
                $instant = [datetimeoffset]::Parse($event.TimeCreatedUtc,[cultureinfo]::InvariantCulture)
                if ($isFailure) {
                    if (-not $failures.ContainsKey($key)) { $failures[$key] = [Collections.Generic.Queue[datetimeoffset]]::new() }
                    $failures[$key].Enqueue($instant)
                    if ($failures[$key].Count -gt 5) { [void]$failures[$key].Dequeue() }
                }
                elseif ($failures.ContainsKey($key)) {
                    $attempts = $failures[$key]
                    if ($attempts.Count -eq 5 -and ($instant - $attempts.Peek()).TotalMinutes -le 10) {
                        $signals += 'Cinco falhas seguidas de sucesso em até dez minutos, na mesma conta e IP'
                    }
                    $failures.Remove($key)
                }
            }
            foreach ($signal in $signals) {
                [pscustomobject]@{
                    TimeCreatedUtc = $event.TimeCreatedUtc; LogName = $event.LogName
                    Signal = $signal; Message = $event.Message
                }
            }
        })
        $metadata.Status = 'Concluído'
        if (@($metadata.Steps | Where-Object Status -in 'Falhou','Atenção').Count -gt 0) { $metadata.Status = 'Parcial' }
    }
    catch [OperationCanceledException] {
        $metadata.Status = 'Cancelado'
        Add-CaseStep $metadata $log 'Pacote' 'Coleta' 'Cancelado' 'Retorno solicitado durante a coleta. Os arquivos já gravados foram preservados.'
        Add-HarvestRecord -History $history -Phase 'Pacote' -SourceKey 'Coleta' -Status Cancelado -Reason 'Coleta interrompida.' -Code 'LH-RES-002'
    }
    catch [System.Management.Automation.PipelineStoppedException] { $metadata.Status = 'Cancelado'; throw }
    catch {
        $metadata.Status = 'Falhou'
        $failure = $_
        try {
            Add-CaseStep $metadata $log 'Pacote' 'Coleta' 'Falhou' $_.Exception.Message
            Add-HarvestRecord -History $history -Phase 'Pacote' -SourceKey 'Coleta' -Status Falhou -Reason 'Falha na coleta. Consulte collection.log.'
        }
        catch { Write-Verbose "Não foi possível gravar o log da coleta. $($_.Exception.Message)" }
    }
    finally {
        if ($terminal) { Close-LogHarvestProgress -Session $terminal }
        elseif (-not $Silent) { Write-Progress @progressArgs -Completed }
        $metadata.EndedUtc = [datetime]::UtcNow.ToString('o')
        $hashTempPath = Join-Path $manifest '.SHA256SUMS.tmp'
        try {
            $harvestRecords = (Read-HarvestHistory -Path $history.Path).Records
            $metadata.HarvestWriteMs = [math]::Round($history.WriteMs, 3)
            $metadata.HarvestTotals = [ordered]@{}
            foreach ($state in 'Completa','Parcial','Vazio','Ignorado','Falhou','Cancelado') {
                $metadata.HarvestTotals[$state] = @($harvestRecords | Where-Object status -eq $state).Count
            }
            $metadata.HarvestDurationMsByPhase = [ordered]@{}
            foreach ($group in ($harvestRecords | Group-Object phase)) {
                $metadata.HarvestDurationMsByPhase[$group.Name] = ($group.Group | Measure-Object durationMs -Sum).Sum
            }
            try {
                Write-CaseJson -Path (Join-Path $report 'indicators.json') -Value $indicators
                Add-CaseStep $metadata $log 'Relatório' 'Indicadores' 'Concluído' -Files '04_report/indicators.json'
            }
            catch [System.Management.Automation.PipelineStoppedException] { throw }
            catch {
                if (-not $failure) { $failure = $_ }
                $metadata.Status = 'Falhou'
                Add-CaseStep $metadata $log 'Relatório' 'Indicadores' 'Falhou' $_.Exception.Message
            }
            $finalStatus = if ($metadata.Status -eq 'Parcial') { 'Atenção' } else { $metadata.Status }
            Add-CaseStep $metadata $log 'Pacote' 'Resultado' $finalStatus $metadata.Status
            Write-CaseJson -Path $casePath -Value $metadata
            $rootPath = [IO.Path]::GetFullPath($root)
            $hashes = foreach ($file in (Get-ChildItem -LiteralPath $root -Recurse -File -Force | Sort-Object FullName)) {
                $relative = $file.FullName.Substring($rootPath.Length + 1).Replace('\','/')
                $hash = (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
                "$hash  $relative"
            }
            # O arquivo de somas fica sem BOM para compatibilidade com sha256sum -c.
            [IO.File]::WriteAllLines($hashTempPath,[string[]]$hashes,[Text.UTF8Encoding]::new($false))
            [IO.File]::Move($hashTempPath,$hashPath)
            # Não altere o manifesto ou o log depois de calcular seus hashes.
            $metadata.Steps.Add([pscustomobject]@{ Phase = 'Pacote'; Source = 'Verificação de integridade'; Status = 'Concluído'; Detail = ''; Files = @('00_manifest/SHA256SUMS.txt') })
        }
        catch [System.Management.Automation.PipelineStoppedException] { throw }
        catch {
            if (-not $failure) { $failure = $_ }
            $metadata.Status = 'Falhou'
            try {
                Add-CaseStep $metadata $log 'Pacote' 'Verificação de integridade' 'Falhou' $_.Exception.Message
                Write-CaseJson -Path $casePath -Value $metadata
            }
            catch { Write-Verbose "Não foi possível atualizar o manifesto da coleta. $($_.Exception.Message)" }
        }
        finally {
            if ([IO.File]::Exists($hashTempPath)) {
                try { [IO.File]::Delete($hashTempPath) }
                catch { Write-Verbose "Não foi possível remover o arquivo temporário de hashes. $($_.Exception.Message)" }
            }
        }
    }

    if ($failure -and -not $ReturnFailedResult) { throw $failure }
    $legacyDetails = @{}
    foreach ($entry in (Get-CaseExportHistory -Steps $metadata.Steps.ToArray())) { $legacyDetails[$entry.Source] = $entry.Details }
    $exportHistory = @(foreach ($entry in $harvestRecords) {
        $name = "$($entry.phase) / $($entry.sourceKey)"
        $state = switch ($entry.status) {
            'Vazio' { 'Sem resultados' }
            'Ignorado' { 'Ignorada' }
            'Cancelado' { 'Cancelada' }
            default { $entry.status }
        }
        [pscustomobject]@{
            Source = $name; Status = $state; Details = @($legacyDetails[$name] | Where-Object { $_ })
            Files = @($entry.outputFiles | ForEach-Object path)
        }
    })
    [pscustomobject]@{
        Path = $root; EventCount = $metadata.EventCount; BrowserVisitCount = $metadata['BrowserVisitCount']
        BrowserDownloadCount = $metadata['BrowserDownloadCount']
        Status = $metadata.Status; HashFile = $hashPath
        ExportHistory = $exportHistory
    }
}

Export-ModuleMember -Function Invoke-ForensicCollection
