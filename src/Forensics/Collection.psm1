Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$script:Utf8Bom = [Text.UTF8Encoding]::new($true)
Import-Module (Join-Path $PSScriptRoot '../Terminal/Terminal.Progress.psm1')
Import-Module (Join-Path $PSScriptRoot 'CaseArtifacts.psm1')

function Invoke-ForensicCollection {
    <#
    .SYNOPSIS
    Coleta evidências locais e fecha o manifesto com SHA-256.
    .PARAMETER Platform
    Plataforma local Windows ou Ubuntu.
    .PARAMETER Profile
    Perfil do caso.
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
        [Parameter(Mandatory)][psobject]$Range,
        [Parameter(Mandatory)][ValidateNotNullOrEmpty()][string]$Directory,
        [ValidateRange(0,2147483647)][int]$MaxEvents,
        [string]$Privilege,
        [switch]$Silent,
        [switch]$TerminalProgress,
        [switch]$Ascii,
        [switch]$ReturnFailedResult
    )

    $isWindowsHost = [Environment]::OSVersion.Platform -eq [PlatformID]::Win32NT
    if (($Platform -eq 'Windows') -ne $isWindowsHost -or ($Platform -eq 'Ubuntu' -and ($PSVersionTable.PSVersion.Major -lt 7 -or -not $IsLinux))) {
        throw 'A plataforma indicada deve corresponder ao sistema local.'
    }
    $providerPath = Join-Path (Join-Path $PSScriptRoot 'Providers') "Provider.$Platform.psm1"
    Import-Module -Name $providerPath
    $planPath = Join-Path $PSScriptRoot "../../config/Forensic.$Platform.psd1"
    $plan = Import-PowerShellDataFile -LiteralPath $planPath
    $sources = @($plan.Sources | Where-Object { $Profile -eq 'Full' -or $Profile -in $_.Profiles })
    $collectors = @(& "Get-${Platform}ForensicCollector" | Where-Object { $_.Profiles.Count -eq 0 -or $Profile -eq 'Full' -or $Profile -in $_.Profiles })
    $includeBrowsers = $Profile -in 'Access','Full'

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
    if ([string]::IsNullOrWhiteSpace($CaseName)) { $CaseName = $CaseId }
    $metadata = [ordered]@{
        CaseId = $CaseId; CaseName = $CaseName; Examiner = $Examiner; Notes = $Notes; Platform = $Platform; Profile = $Profile
        Host = $hostName; OS = [Environment]::OSVersion.VersionString; TimeZone = [TimeZoneInfo]::Local.Id
        Privilege = $Privilege; StartedUtc = [datetime]::UtcNow.ToString('o'); EndedUtc = $null
        RequestedStartUtc = $Range.Start.ToUniversalTime().ToString('o')
        RequestedEndUtc = $Range.End.ToUniversalTime().ToString('o')
        MaxEventsPerSource = $MaxEvents; EventCount = 0; Status = 'Em andamento'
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
        $selectedBySource = @{}
        $skippedSources = @{}
        $channelStatus = @{}
        $total = $collectors.Count + $sources.Count * 2 + 1
        if ($includeBrowsers) { $total += 2 }
        $completed = 0
        if (-not $Silent -and $TerminalProgress) {
            $phaseNames = @(
                foreach ($collector in $collectors) { 'Voláteis / ' + $collector.Key }
                foreach ($source in $sources) { 'Eventos / ' + $source.Key }
                foreach ($source in $sources) { 'Brutos / ' + $source.Key }
                'Arquivos forenses'
                if ($includeBrowsers) {
                    'Visitas e downloads dos navegadores'
                    'Armazenamento de credenciais'
                }
            )
            $terminal = New-LogHarvestProgress -Names $phaseNames -Ascii:$Ascii -Unit etapas
        }
        foreach ($collector in $collectors) {
            if ($TerminalProgress) { Assert-LogHarvestContinue }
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
                    $snapshot = Get-WindowsForensicInventory -Collector $collector -WarningAction SilentlyContinue -WarningVariable warnings
                }
                else {
                    $read = $collector.Read
                    $snapshot = @{ Data = @(& {
                        [CmdletBinding()]
                        param($ReadCollector, $CollectorRange, $CollectorLimit)
                        & $ReadCollector $CollectorRange $CollectorLimit
                    } $read $Range $MaxEvents -WarningAction SilentlyContinue -WarningVariable warnings) }
                }
                $snapshot.CapturedUtc = [datetime]::UtcNow.ToString('o')
                $stageCount = $snapshot.Data.Count
                Write-CaseJson -Path (Join-Path $volatile "$($collector.Key).json") -Value $snapshot
                $detail = "$stageCount item(ns)"
                if ($snapshot.ContainsKey('Method')) { $detail += " via $($snapshot.Method)" }
                $status = if ($stageCount) { 'Concluído' } else { 'Vazio' }
                Add-CaseStep $metadata $log 'Voláteis' $collector.Key $status $detail -Files "01_volatile/$($collector.Key).json"
            }
            catch [System.Management.Automation.PipelineStoppedException] { $stageState = $null; throw }
            catch { $stageState = 'Failed'; Add-CaseStep $metadata $log 'Voláteis' $collector.Key 'Falhou' $_.Exception.Message }
            finally {
                if ($terminal -and $stageState) {
                    Update-LogHarvestProgress -Session $terminal -Index ($completed - 1) -Phase $stageState -Count $stageCount
                }
            }
            foreach ($warning in $warnings) { Add-CaseStep $metadata $log 'Voláteis' $collector.Key 'Atenção' ([string]$warning) }
        }

        foreach ($source in $sources) {
            if ($TerminalProgress) { Assert-LogHarvestContinue }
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
                    if (-not $channelStatus.ContainsKey($source.Channel)) {
                        $channelStatus[$source.Channel] = Get-WindowsForensicSourceStatus -Channel $source.Channel
                    }
                    $query.ChannelStatus = $channelStatus[$source.Channel]
                    if ($source.ContainsKey('Optional') -and $source.Optional -and $query.ChannelStatus.Missing) {
                        $skippedSources[$source.Key] = 'Canal opcional inexistente neste host.'
                        Add-CaseStep $metadata $log 'Eventos' $source.Key 'Ignorado' $skippedSources[$source.Key]
                        continue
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
                    $rows.Add([pscustomobject][ordered]@{
                        TimeCreatedUtc = $utc.ToString('o')
                        TimeLocal = $utc.ToLocalTime().ToString('o')
                        Platform = $Platform; LogName = $event.LogName; EventId = $event.Id
                        Level = $event.Level; ProviderName = $event.ProviderName
                        MachineName = $event.MachineName; UserId = $event.UserId
                        Account = $account; RemoteAddress = $address; Message = $event.Message
                    })
                }
                if ($Platform -eq 'Windows') { $selectedBySource[$source.Key] = $entries }
                $status = 'Concluído'
                if ($entries.Count -eq 0) { $status = 'Vazio' }
                Add-CaseStep $metadata $log 'Eventos' $source.Key $status "$($entries.Count) evento(s)"
            }
            catch [System.Management.Automation.PipelineStoppedException] { $stageState = $null; throw }
            catch { $stageState = 'Failed'; Add-CaseStep $metadata $log 'Eventos' $source.Key 'Falhou' $_.Exception.Message }
            finally {
                if ($terminal -and $stageState) {
                    Update-LogHarvestProgress -Session $terminal -Index ($completed - 1) -Phase $stageState -Count $stageCount
                }
            }
            foreach ($warning in $warnings) { Add-CaseStep $metadata $log 'Eventos' $source.Key 'Atenção' ([string]$warning) }
        }

        foreach ($source in $sources) {
            if ($TerminalProgress) { Assert-LogHarvestContinue }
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
                if ($Platform -eq 'Windows') {
                    if (-not $selectedBySource.ContainsKey($source.Key)) {
                        $reason = 'Exportação EVTX não executada porque a consulta da fonte falhou.'
                        if ($skippedSources.ContainsKey($source.Key)) { $reason = $skippedSources[$source.Key] }
                        Add-CaseStep $metadata $log 'Brutos' $source.Key 'Ignorado' $reason
                        continue
                    }
                    if ($selectedBySource[$source.Key].Count -eq 0) {
                        Add-CaseStep $metadata $log 'Brutos' $source.Key 'Vazio' 'Sem registros selecionados para EVTX.'
                        continue
                    }
                    $export.Events = $selectedBySource[$source.Key]
                }
                $files = @(& "Export-${Platform}ForensicRaw" @export -WarningAction SilentlyContinue -WarningVariable warnings)
                $status = 'Concluído'
                $stageCount = $files.Count
                if ($files.Count -eq 0) { $status = 'Vazio' }
                $prefixLength = [IO.Path]::GetFullPath($root).Length + 1
                $relativeFiles = @($files | ForEach-Object { [IO.Path]::GetFullPath($_).Substring($prefixLength).Replace('\','/') })
                Add-CaseStep $metadata $log 'Brutos' $source.Key $status "$($files.Count) arquivo(s)" -Files $relativeFiles
            }
            catch [System.Management.Automation.PipelineStoppedException] { $stageState = $null; throw }
            catch { $stageState = 'Failed'; Add-CaseStep $metadata $log 'Brutos' $source.Key 'Falhou' $_.Exception.Message }
            finally {
                if ($terminal -and $stageState) {
                    Update-LogHarvestProgress -Session $terminal -Index ($completed - 1) -Phase $stageState -Count $stageCount
                }
            }
            foreach ($warning in $warnings) { Add-CaseStep $metadata $log 'Brutos' $source.Key 'Atenção' ([string]$warning) }
        }

        if ($TerminalProgress) { Assert-LogHarvestContinue }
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
        }
        catch [System.Management.Automation.PipelineStoppedException] { throw }
        catch {
            $artifactState = 'Failed'
            Add-CaseStep $metadata $log 'Artefatos' 'Arquivos' 'Falhou' "$($_.Exception.Message) [$($_.FullyQualifiedErrorId)]"
        }
        if ($terminal) { Update-LogHarvestProgress -Session $terminal -Index $completed -Phase $artifactState -Count $artifactCount }
        $completed++

        if ($includeBrowsers) {
            if ($TerminalProgress) { Assert-LogHarvestContinue }
            if ($terminal) { Update-LogHarvestProgress -Session $terminal -Index $completed -Phase Starting }
            elseif (-not $Silent) { Write-Progress @progressArgs -Status 'Visitas e downloads dos navegadores' -PercentComplete ([int](100 * $completed / $total)) }
            $visits = @()
            $downloads = @()
            $browserContext = @()
            $stageState = 'Done'
            try {
                Import-Module (Join-Path $PSScriptRoot 'BrowserHistory.psm1')
                $browserResult = Get-ForensicBrowserHistory -Platform $Platform -Range $Range -MaxEvents $MaxEvents
                $visits = $browserResult.Visits
                $downloads = $browserResult.Downloads
                $browserContext = $browserResult.Context
                foreach ($step in $browserResult.Steps) {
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
            $metadata.BrowserVisitCount = $visits.Count
            $metadata.BrowserDownloadCount = $downloads.Count
            Write-CaseJson -Path (Join-Path $eventsDir 'browser-history.json') -Value $visits
            Add-CaseStep $metadata $log 'Navegação' 'Exportação de visitas' 'Concluído' "$($visits.Count) visita(s)" -Files '02_events/browser-history.json'
            Write-CaseCsv -Path (Join-Path $eventsDir 'browser-history.csv') -Rows $visits `
                -Columns TimeCreatedUtc,Browser,UserProfile,Profile,Database,VisitId,Url,Title
            Add-CaseStep $metadata $log 'Navegação' 'Exportação de visitas' 'Concluído' -Files '02_events/browser-history.csv'
            Write-CaseJson -Path (Join-Path $eventsDir 'browser-downloads.json') -Value $downloads
            Add-CaseStep $metadata $log 'Navegação' 'Exportação de downloads' 'Concluído' "$($downloads.Count) download(s)" -Files '02_events/browser-downloads.json'
            Write-CaseJson -Path (Join-Path $eventsDir 'browser-context.json') -Value $browserContext
            Add-CaseStep $metadata $log 'Navegação' 'Exportação de contexto' 'Concluído' "$($browserContext.Count) item(ns)" -Files '02_events/browser-context.json'
            Write-CaseCsv -Path (Join-Path $eventsDir 'browser-downloads.csv') -Rows $downloads `
                -Columns TimeCreatedUtc,EndTimeUtc,Browser,Engine,UserProfile,Profile,Database,DownloadId,Url,FinalUrl,Target,State,ReceivedBytes,TotalBytes
            Add-CaseStep $metadata $log 'Navegação' 'Exportação de downloads' 'Concluído' -Files '02_events/browser-downloads.csv'
            if ($terminal) {
                Update-LogHarvestProgress -Session $terminal -Index $completed -Phase $stageState -Count ($visits.Count + $downloads.Count + $browserContext.Count)
            }
            $completed++

            if ($TerminalProgress) { Assert-LogHarvestContinue }
            if ($terminal) { Update-LogHarvestProgress -Session $terminal -Index $completed -Phase Starting }
            elseif (-not $Silent) { Write-Progress @progressArgs -Status 'Armazenamento de credenciais' -PercentComplete ([int](100 * $completed / $total)) }
            $stageState = 'Done'
            $present = 0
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
        }

        if ($TerminalProgress) { Assert-LogHarvestContinue }
        if ($isWindowsHost) {
            $retention = @(Get-WindowsLogCoverage -Channels @($sources.Channel) -RequestedStart $Range.Start)
            Write-CaseJson -Path (Join-Path $manifest 'log-coverage.json') -Value $retention
            Add-CaseStep $metadata $log 'Manifesto' 'Cobertura de logs' 'Concluído' "$($retention.Count) canal(is) consultado(s)" -Files '00_manifest/log-coverage.json'
            $queriedChannels = @($sources | Where-Object { -not $skippedSources.ContainsKey($_.Key) } | ForEach-Object Channel)
            foreach ($channel in $retention) {
                if ($channel.Channel -in $queriedChannels -and $channel.Error) {
                    Add-CaseStep $metadata $log 'Manifesto' 'Cobertura de logs' 'Atenção' "$($channel.Channel). $($channel.Error)"
                }
            }
            if ($selectedBySource.ContainsKey('SecurityAccess')) {
                Import-Module (Join-Path $PSScriptRoot 'PasswordChangeAudit.psm1')
                $audit = Get-PasswordChangeAudit -Events $selectedBySource['SecurityAccess']
                Write-CaseJson -Path (Join-Path $eventsDir 'password-change-auth-failures.json') -Value $audit
                Add-CaseStep $metadata $log 'Eventos' 'Auditoria de troca de senha' 'Concluído' "$($audit.RelevantFailures) falha(s) relevante(s)" -Files '02_events/password-change-auth-failures.json'
                $metadata.PasswordChangeAudit = [ordered]@{
                    SuccessfulChanges = $audit.SuccessfulChanges
                    RelevantFailures = $audit.RelevantFailures
                    FailuresAfterObservedChange = $audit.FailuresAfterObservedChange
                }
            }
        }
        $ordered = @($rows | Sort-Object TimeCreatedUtc,LogName,EventId)
        $metadata.EventCount = $ordered.Count
        Write-CaseJson -Path (Join-Path $eventsDir 'events.json') -Value $ordered
        Add-CaseStep $metadata $log 'Eventos' 'Exportação consolidada' 'Concluído' "$($ordered.Count) evento(s)" -Files '02_events/events.json'
        $csvPath = Join-Path $eventsDir 'events.csv'
        Write-CaseCsv -Path $csvPath -Rows $ordered
        Add-CaseStep $metadata $log 'Eventos' 'Exportação consolidada' 'Concluído' -Files '02_events/events.csv'
        [IO.File]::Copy($csvPath,(Join-Path $report 'timeline.csv'))
        Add-CaseStep $metadata $log 'Relatório' 'Linha do tempo' 'Concluído' -Files '04_report/timeline.csv'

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
        Write-CaseReport -Path (Join-Path $report 'report.html') -Metadata $metadata -Indicators $indicators
        Add-CaseStep $metadata $log 'Relatório' 'Relatório HTML' 'Concluído' -Files '04_report/report.html'
    }
    catch [OperationCanceledException] {
        $metadata.Status = 'Cancelado'
        Add-CaseStep $metadata $log 'Pacote' 'Coleta' 'Cancelado' 'Retorno solicitado durante a coleta. Os arquivos já gravados foram preservados.'
    }
    catch [System.Management.Automation.PipelineStoppedException] { $metadata.Status = 'Cancelado'; throw }
    catch {
        $metadata.Status = 'Falhou'
        $failure = $_
        try { Add-CaseStep $metadata $log 'Pacote' 'Coleta' 'Falhou' $_.Exception.Message }
        catch { Write-Verbose "Não foi possível gravar o log da coleta. $($_.Exception.Message)" }
    }
    finally {
        if ($terminal) { Close-LogHarvestProgress -Session $terminal }
        elseif (-not $Silent) { Write-Progress @progressArgs -Completed }
        $metadata.EndedUtc = [datetime]::UtcNow.ToString('o')
        $hashTempPath = Join-Path $manifest '.SHA256SUMS.tmp'
        try {
            $finalStatus = if ($metadata.Status -eq 'Parcial') { 'Atenção' } else { $metadata.Status }
            Add-CaseStep $metadata $log 'Pacote' 'Resultado' $finalStatus $metadata.Status
            Write-CaseJson -Path $casePath -Value $metadata
            $rootPath = [IO.Path]::GetFullPath($root)
            $hashes = foreach ($file in (Get-ChildItem -LiteralPath $root -Recurse -File | Sort-Object FullName)) {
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
    [pscustomobject]@{
        Path = $root; EventCount = $metadata.EventCount; BrowserVisitCount = $metadata['BrowserVisitCount']
        BrowserDownloadCount = $metadata['BrowserDownloadCount']
        Status = $metadata.Status; HashFile = $hashPath
        ExportHistory = @(Get-CaseExportHistory -Steps $metadata.Steps.ToArray())
    }
}

Export-ModuleMember -Function Invoke-ForensicCollection
