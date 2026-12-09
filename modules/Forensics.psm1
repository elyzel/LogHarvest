Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$script:Utf8Bom = [Text.UTF8Encoding]::new($true)
Import-Module (Join-Path $PSScriptRoot 'UI/Terminal.Progress.psm1')

function Write-CaseJson {
    <#
    .SYNOPSIS
    Grava dados estruturados do caso em UTF-8.
    .PARAMETER Path
    Destino do JSON.
    .PARAMETER Value
    Dados serializáveis.
    .EXAMPLE
    Write-CaseJson -Path $manifest -Value $metadata
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][ValidateNotNullOrEmpty()][string]$Path,
        [Parameter(Mandatory)][AllowEmptyCollection()][object]$Value
    )

    $json = ConvertTo-Json -InputObject $Value -Depth 8
    [IO.File]::WriteAllText($Path,$json + [Environment]::NewLine,$script:Utf8Bom)
}

function Write-CaseCsv {
    <#
    .SYNOPSIS
    Escreve a representação tabular da evidência.
    .PARAMETER Path
    Destino do CSV.
    .PARAMETER Rows
    Eventos em ordem de tempo.
    .EXAMPLE
    Write-CaseCsv -Path $timeline -Rows $events
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][ValidateNotNullOrEmpty()][string]$Path,
        [Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Rows
    )

    $encoding = 'UTF8'
    if ($PSVersionTable.PSVersion.Major -ge 6) { $encoding = 'utf8BOM' }
    if ($Rows.Count -eq 0) {
        $header = '"TimeCreatedUtc";"TimeLocal";"Platform";"LogName";"EventId";"Level";"ProviderName";"MachineName";"UserId";"Account";"RemoteAddress";"Message"'
        [IO.File]::WriteAllText($Path,$header + [Environment]::NewLine,$script:Utf8Bom)
        return
    }

    & {
        foreach ($row in $Rows) {
            $columns = [ordered]@{}
            foreach ($property in $row.PSObject.Properties) {
                $value = $property.Value
                if ($value -is [string]) {
                    $value = $value -replace '[\r\n]+',' '
                    # A versão JSON preserva o conteúdo integral do registro.
                    if ($value -match '^\s*[=+@-]') { $value = "'" + $value }
                }
                $columns[$property.Name] = $value
            }
            [pscustomobject]$columns
        }
    } | Export-Csv -LiteralPath $Path -NoTypeInformation -Encoding $encoding -WarningAction SilentlyContinue -Delimiter ';'
}

function Get-CaseIndicator {
    <#
    .SYNOPSIS
    Sinaliza eventos para revisão com base em regras de triagem.
    .PARAMETER Event
    Evento normalizado.
    .EXAMPLE
    Get-CaseIndicator -Event $event
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][psobject]$Event)

    if ($Event.Platform -eq 'Windows') {
        if (($Event.LogName -eq 'Security' -and $Event.EventId -eq 1102) -or
            ($Event.ProviderName -eq 'Microsoft-Windows-Eventlog' -and $Event.EventId -eq 104)) {
            'Limpeza de log registrada'
        }
        elseif ($Event.LogName -eq 'Security' -and $Event.EventId -eq 4720) { 'Criação de conta' }
        elseif ($Event.LogName -eq 'Security' -and $Event.EventId -eq 4698) { 'Criação de tarefa agendada' }
        elseif ($Event.LogName -eq 'System' -and $Event.EventId -eq 7045) { 'Instalação de serviço' }
        elseif ($Event.LogName -eq 'Security' -and $Event.EventId -eq 4625) { 'Falha de autenticação' }
        elseif ($Event.LogName -eq 'Microsoft-Windows-TaskScheduler/Operational' -and $Event.EventId -eq 106) { 'Registro de tarefa agendada' }
    }
    else {
        if ($Event.Message -match '(?i)\b(failed password|authentication failure)\b') { 'Falha de autenticação' }
        if ($Event.Message -match '(?i)\buseradd\b.*\bnew user\b') { 'Criação de conta' }
        if ($Event.Message -match '(?i)\b(?:install|upgrade)\s+[a-z0-9][a-z0-9+.-]+:[a-z0-9]+\s') { 'Alteração de pacote' }
        if ($Event.Message -match '(?i)\bsudo\b.*(not in sudoers|authentication failure|COMMAND=/(?:usr/)?bin/(?:bash|sh)\b)') { 'Uso de sudo para revisão' }
    }
}

function Write-CaseReport {
    <#
    .SYNOPSIS
    Gera o relatório HTML com estado das fontes e sinais de triagem.
    .PARAMETER Path
    Arquivo HTML.
    .PARAMETER Metadata
    Dados e estado do caso.
    .PARAMETER Indicators
    Sinais extraídos dos registros.
    .EXAMPLE
    Write-CaseReport -Path $report -Metadata $case -Indicators $signals
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][ValidateNotNullOrEmpty()][string]$Path,
        [Parameter(Mandatory)][System.Collections.IDictionary]$Metadata,
        [Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Indicators
    )

    $writer = [IO.StreamWriter]::new($Path,$false,$script:Utf8Bom)
    try {
        $writer.WriteLine('<!doctype html><html lang="pt-BR"><meta charset="utf-8"><title>Relatório forense</title><style>body{color:#162434;background:#f6f8fa;font:16px system-ui;margin:2rem}table{width:100%;border-collapse:collapse;background:white;margin-bottom:1.5rem}td,th{padding:.6rem;text-align:left;border:1px solid #ccd7e2;vertical-align:top;overflow-wrap:anywhere}th{background:#1d3d57;color:white}td{white-space:pre-wrap}</style>')
        $caseName = [Net.WebUtility]::HtmlEncode([string]$Metadata.CaseName)
        $hostName = [Net.WebUtility]::HtmlEncode([string]$Metadata.Host)
        $writer.WriteLine("<h1>$caseName</h1><p>$hostName · $($Metadata.Platform) · $($Metadata.Status) · $($Metadata.EventCount) evento(s)</p>")
        $writer.WriteLine('<h2>Etapas da coleta</h2><table><tr><th>Etapa</th><th>Fonte</th><th>Estado</th><th>Detalhe</th></tr>')
        foreach ($step in $Metadata.Steps) {
            $writer.Write('<tr>')
            foreach ($field in 'Phase','Source','Status','Detail') {
                $writer.Write('<td>' + [Net.WebUtility]::HtmlEncode([string]$step.$field) + '</td>')
            }
            $writer.WriteLine('</tr>')
        }
        $writer.WriteLine('</table><h2>Sinais para revisão humana</h2>')
        $displayCount = [math]::Min(200,$Indicators.Count)
        $writer.WriteLine("<p>Exibindo $displayCount de $($Indicators.Count) sinais. Consulte a linha do tempo para examinar os registros.</p>")
        $writer.WriteLine('<table><tr><th>Hora UTC</th><th>Canal</th><th>Sinal</th><th>Mensagem</th></tr>')
        foreach ($indicator in ($Indicators | Select-Object -First 200)) {
            $writer.Write('<tr>')
            foreach ($field in 'TimeCreatedUtc','LogName','Signal','Message') {
                $writer.Write('<td>' + [Net.WebUtility]::HtmlEncode([string]$indicator.$field) + '</td>')
            }
            $writer.WriteLine('</tr>')
        }
        $writer.WriteLine('</table></html>')
    }
    finally { $writer.Dispose() }
}

function Add-CaseStep {
    <#
    .SYNOPSIS
    Registra o resultado de uma etapa no manifesto e no log.
    .PARAMETER Metadata
    Manifesto em construção.
    .PARAMETER Log
    Log da coleta.
    .PARAMETER Phase
    Fase do pacote.
    .PARAMETER Source
    Identificador da fonte.
    .PARAMETER Status
    Estado da operação.
    .PARAMETER Detail
    Diagnóstico ou resultado.
    .EXAMPLE
    Add-CaseStep $case $log 'Eventos' 'System' 'Concluído' '3 eventos'
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][System.Collections.IDictionary]$Metadata,
        [Parameter(Mandatory)][ValidateNotNullOrEmpty()][string]$Log,
        [Parameter(Mandatory)][ValidateNotNullOrEmpty()][string]$Phase,
        [Parameter(Mandatory)][ValidateNotNullOrEmpty()][string]$Source,
        [Parameter(Mandatory)][ValidateSet('Concluído','Vazio','Atenção','Falhou')][string]$Status,
        [string]$Detail
    )

    $utc = [datetime]::UtcNow.ToString('o')
    $entry = [pscustomobject]@{ Utc = $utc; Phase = $Phase; Source = $Source; Status = $Status; Detail = $Detail }
    $Metadata.Steps.Add($entry)
    $line = ('{0} [{1}] {2}/{3} {4}' -f $utc,$Status,$Phase,$Source,($Detail -replace '[\r\n]+',' '))
    [IO.File]::AppendAllText($Log,$line + [Environment]::NewLine,$script:Utf8Bom)
}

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
        [switch]$Ascii
    )

    $isWindowsHost = [Environment]::OSVersion.Platform -eq [PlatformID]::Win32NT
    if (($Platform -eq 'Windows') -ne $isWindowsHost -or ($Platform -eq 'Ubuntu' -and ($PSVersionTable.PSVersion.Major -lt 7 -or -not $IsLinux))) {
        throw 'A plataforma indicada deve corresponder ao sistema local.'
    }
    $providerPath = Join-Path (Join-Path $PSScriptRoot 'Providers') "Provider.$Platform.psm1"
    Import-Module -Name $providerPath
    $planPath = Join-Path (Join-Path (Split-Path -Parent $PSScriptRoot) 'config') "Forensic.$Platform.psd1"
    $plan = Import-PowerShellDataFile -LiteralPath $planPath
    $sources = @($plan.Sources | Where-Object { $Profile -eq 'Full' -or $Profile -in $_.Profiles })
    $collectors = @(& "Get-${Platform}ForensicCollector" | Where-Object { $_.Profiles.Count -eq 0 -or $Profile -eq 'Full' -or $Profile -in $_.Profiles })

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
    Write-CaseJson -Path $casePath -Value $metadata
    Write-CaseJson -Path (Join-Path $manifest 'tool-info.json') -Value @{
        Tool = 'LogHarvest'; ForensicSchema = 1; PowerShell = $PSVersionTable.PSVersion.ToString()
    }

    $rows = [Collections.Generic.List[object]]::new()
    $selectedBySource = @{}
    $total = $collectors.Count + $sources.Count * 2
    $completed = 0
    $progressArgs = @{ Activity = 'Análise Forense' }
    $terminal = $null
    if (-not $Silent -and $TerminalProgress) {
        $phaseNames = @(
            foreach ($collector in $collectors) { 'Voláteis / ' + $collector.Key }
            foreach ($source in $sources) { 'Eventos / ' + $source.Key }
            foreach ($source in $sources) { 'Brutos / ' + $source.Key }
        )
        $terminal = New-LogHarvestProgress -Names $phaseNames -Ascii:$Ascii -Unit etapas
    }
    try {
        foreach ($collector in $collectors) {
            if ($terminal) {
                Update-LogHarvestProgress -Session $terminal -Index $completed -Phase Starting
            }
            elseif (-not $Silent) {
                Write-Progress @progressArgs -Status "Voláteis / $($collector.Key)" -PercentComplete ([int](100 * $completed / $total))
            }
            $completed++
            $stageCount = 0
            $stageState = 'Done'
            try {
                $read = $collector.Read
                $snapshot = @(& $read)
                $stageCount = $snapshot.Count
                Write-CaseJson -Path (Join-Path $volatile "$($collector.Key).json") -Value @{
                    CapturedUtc = [datetime]::UtcNow.ToString('o'); Data = $snapshot
                }
                Add-CaseStep $metadata $log 'Voláteis' $collector.Key 'Concluído' "$($snapshot.Count) item(ns)"
            }
            catch [System.Management.Automation.PipelineStoppedException] { $stageState = $null; throw }
            catch { $stageState = 'Failed'; Add-CaseStep $metadata $log 'Voláteis' $collector.Key 'Falhou' $_.Exception.Message }
            finally {
                if ($terminal -and $stageState) {
                    Update-LogHarvestProgress -Session $terminal -Index ($completed - 1) -Phase $stageState -Count $stageCount
                }
            }
        }

        foreach ($source in $sources) {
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
                $entries = @(& "Get-${Platform}ForensicEvent" @query -WarningAction SilentlyContinue -WarningVariable warnings)
                if ($MaxEvents -gt 0 -and $entries.Count -gt $MaxEvents) {
                    $entries = @($entries | Sort-Object TimeCreated -Descending | Select-Object -First $MaxEvents)
                }
                $stageCount = $entries.Count
                if ($Platform -eq 'Windows') { $selectedBySource[$source.Key] = $entries }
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
                    if (-not $selectedBySource.ContainsKey($source.Key) -or $selectedBySource[$source.Key].Count -eq 0) {
                        Add-CaseStep $metadata $log 'Brutos' $source.Key 'Vazio' 'Sem registros selecionados para EVTX.'
                        continue
                    }
                    $export.Events = $selectedBySource[$source.Key]
                }
                $files = @(& "Export-${Platform}ForensicRaw" @export -WarningAction SilentlyContinue -WarningVariable warnings)
                $status = 'Concluído'
                $stageCount = $files.Count
                if ($files.Count -eq 0) { $status = 'Vazio' }
                Add-CaseStep $metadata $log 'Brutos' $source.Key $status "$($files.Count) arquivo(s)"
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

        $ordered = @($rows | Sort-Object TimeCreatedUtc,LogName,EventId)
        $metadata.EventCount = $ordered.Count
        Write-CaseJson -Path (Join-Path $eventsDir 'events.json') -Value $ordered
        $csvPath = Join-Path $eventsDir 'events.csv'
        Write-CaseCsv -Path $csvPath -Rows $ordered
        [IO.File]::Copy($csvPath,(Join-Path $report 'timeline.csv'))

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
    }
    catch [System.Management.Automation.PipelineStoppedException] { $metadata.Status = 'Cancelado'; throw }
    catch {
        $metadata.Status = 'Falhou'
        Add-CaseStep $metadata $log 'Pacote' 'Resultado' 'Falhou' $_.Exception.Message
        throw
    }
    finally {
        if ($terminal) { Close-LogHarvestProgress -Session $terminal }
        elseif (-not $Silent) { Write-Progress @progressArgs -Completed }
        $metadata.EndedUtc = [datetime]::UtcNow.ToString('o')
        $finalStatus = 'Concluído'
        if ($metadata.Status -eq 'Falhou') { $finalStatus = 'Falhou' }
        elseif ($metadata.Status -ne 'Concluído') { $finalStatus = 'Atenção' }
        Add-CaseStep $metadata $log 'Pacote' 'Resultado' $finalStatus $metadata.Status
        Write-CaseJson -Path $casePath -Value $metadata
        $hashes = foreach ($file in (Get-ChildItem -LiteralPath $root -Recurse -File | Sort-Object FullName)) {
            $relative = $file.FullName.Substring($root.Length + 1).Replace('\','/')
            $hash = (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
            "$hash  $relative"
        }
        # O arquivo de somas fica sem BOM para compatibilidade com sha256sum -c.
        [IO.File]::WriteAllLines($hashPath,[string[]]$hashes,[Text.UTF8Encoding]::new($false))
    }

    [pscustomobject]@{ Path = $root; EventCount = $metadata.EventCount; Status = $metadata.Status; HashFile = $hashPath }
}

Export-ModuleMember -Function Invoke-ForensicCollection
