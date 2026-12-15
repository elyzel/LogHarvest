#Requires -Version 5.1
<#
.SYNOPSIS
Consulta e exporta eventos dos logs locais do Windows.
.PARAMETER LogType
Uma ou mais chaves do catálogo, como System,Application. Use All sozinho.
.PARAMETER Period
Preset de período. Use Custom com -Start e -End.
.PARAMETER Start
Início do intervalo personalizado, em horário local.
.PARAMETER End
Fim do intervalo personalizado, em horário local.
.PARAMETER Level
Níveis Critical, Error, Warning, Information e Verbose.
.PARAMETER Format
Formato csv, json, txt, html ou evtx.
.PARAMETER OutputPath
Pasta local de saída. O padrão é output ao lado do script.
.PARAMETER MaxEvents
Limite de eventos. Zero, o padrão, exporta todos os correspondentes.
.PARAMETER Quick
Exporta metadados sem renderizar descrições ou consultar contas locais. O período padrão é LastHour.
.PARAMETER ListLogs
Lista as chaves do catálogo para uso com -LogType.
.PARAMETER NoMenu
Executa sem interação. Exige log e período, com período padrão quando -Quick é usado. O formato padrão é CSV.
.PARAMETER Ascii
Usa o tema ASCII para as telas do terminal.
.PARAMETER Silent
Suprime mensagens de andamento e conclusão. Perguntas interativas e erros continuam visíveis.
.EXAMPLE
.\WinLogExtractor.ps1
.EXAMPLE
.\WinLogExtractor.ps1 -LogType System -Period Last24Hours -Format csv -NoMenu
#>
[CmdletBinding()]
param(
    [ValidateNotNullOrEmpty()][string[]]$LogType,
    [ValidateSet('LastHour', 'Last6Hours', 'Last24Hours', 'Today', 'Yesterday', 'Last7Days', 'Last30Days', 'Last90Days', 'Custom')]
    [string]$Period,
    [datetime]$Start,
    [datetime]$End,
    [ValidateSet('Critical', 'Error', 'Warning', 'Information', 'Verbose')][string[]]$Level,
    [ValidateSet('csv', 'json', 'txt', 'html', 'evtx')][string]$Format,
    [ValidateNotNullOrEmpty()][string]$OutputPath,
    [ValidateRange(0, 2147483647)][int]$MaxEvents,
    [switch]$Quick,
    [switch]$ListLogs,
    [switch]$NoMenu,
    [switch]$Silent,
    [switch]$Ascii,
    [Parameter(DontShow)][switch]$ElevatedRun
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$timer = [Diagnostics.Stopwatch]::new()
$defaultFolder = Join-Path $PSScriptRoot 'output'
$logPath = Join-Path $defaultFolder 'WinLogExtractor.log'
$scriptPath = $PSCommandPath
$sourceRoot = Join-Path $PSScriptRoot 'src'
$exitCode = 0
try {
    Import-Module (Join-Path $sourceRoot 'Windows/Catalog.psm1')
    $catalog = Get-WindowsLogCatalog -Path (Join-Path $PSScriptRoot 'config/LogCatalog.psd1')
    if ($ListLogs) {
        foreach ($entry in $catalog.Entries) {
            [pscustomobject]@{
                Key = $entry.Key
                Nome = $entry.Nome
                LogName = $entry.LogName
                RequerAdmin = $entry.RequerAdmin
            }
        }
        exit 0
    }

    foreach ($module in 'Common/Runtime', 'Common/TimeRange', 'Terminal/Navigation',
        'Terminal/Terminal.Input', 'Windows/EventQuery', 'Windows/Extraction') {
        Import-Module (Join-Path $sourceRoot "$module.psm1")
    }
    $isAdmin = Test-IsAdmin
    if ($Silent) { $WarningPreference = 'SilentlyContinue' }
    Write-ToolLog -Path $logPath -Level INFO -Message "Sessão iniciada. PowerShell $($PSVersionTable.PSVersion); administrador=$isAdmin."
    $chosenLogTypes = @()
    if ($LogType) {
        $uniqueKeys = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
        $chosenLogTypes = @(foreach ($key in $LogType) { if ($uniqueKeys.Add($key)) { $key } })
    }
    $chosenPeriod = $Period
    $chosenFormat = $Format
    $givenDates = @{}
    foreach ($name in 'Start', 'End') {
        if ($PSBoundParameters.ContainsKey($name)) { $givenDates[$name] = $PSBoundParameters[$name] }
    }
    if ($givenDates.Count -gt 0) {
        if ($chosenPeriod -and $chosenPeriod -ne 'Custom') { throw 'Use -Start e -End com -Period Custom ou sem -Period.' }
        $chosenPeriod = 'Custom'
    }
    if ($Quick -and -not $chosenPeriod) { $chosenPeriod = 'LastHour' }
    if ($NoMenu -and ($chosenLogTypes.Count -eq 0 -or -not $chosenPeriod -or ($chosenPeriod -eq 'Custom' -and $givenDates.Count -ne 2))) {
        throw 'Use -LogType e -Period, ou -LogType com -Start e -End, para executar com -NoMenu.'
    }
    foreach ($key in $chosenLogTypes) {
        if (-not $catalog.ByKey.ContainsKey($key)) {
            throw "Tipo de log '$key' desconhecido. Consulte as opções com -ListLogs."
        }
    }

    $culture = [cultureinfo]::GetCultureInfo('pt-BR')
    $privilege = if ($isAdmin) { 'Administrador' } else { 'Usuário padrão' }
    if (-not $NoMenu -and -not $Silent -and
        -not (Open-LogHarvestWelcome -Platform Windows -Privilege $privilege -Ascii:$Ascii)) { exit 0 }

    $previousSelection = @()
    $modes = @(
        @{ Label = 'Extração Específica'; Value = 'Specific'; Available = $true; Detail = 'Marcar um ou mais logs' }
        @{ Label = 'Extração Rápida'; Value = 'Quick'; Available = $true; Detail = 'Metadados em CSV da última hora' }
        @{ Label = 'Extração Completa'; Value = 'Complete'; Available = $true; Detail = 'Todos os logs ativos' }
        @{ Label = 'Análise Forense'; Value = 'Forensic'; Available = $true; Detail = 'Evidências, manifesto e SHA-256' }
        @{ Label = 'Triagem Forense'; Value = 'ForensicTriage'; Available = $true; Detail = 'Inventários voláteis e eventos prioritários' }
    )
    $firstRun = $true
    :menu while ($true) {
        if (-not $firstRun) {
            $chosenLogTypes = @()
            $chosenPeriod = $null
            $chosenFormat = $null
            $givenDates = @{}
        }
        $firstRun = $false
        $exitCode = 0
        $mode = $null
        $availability = @{}
        $chooseSources = $chosenLogTypes.Count -eq 0
        if ($chooseSources) {
            $mode = Read-LogHarvestChoice -Title 'Modo de extração' -Options $modes -Ascii:$Ascii
            if (-not $mode) { break }
            if ($mode -eq 'Back') {
                if ($Silent -or -not (Open-LogHarvestWelcome -Platform Windows -Privilege $privilege -Ascii:$Ascii)) { break }
                continue
            }
            if ($mode -in 'Forensic','ForensicTriage') {
                $menuAction = 'Exit'
                $forensicArgs = @{ MaxEvents = $MaxEvents; Silent = $Silent; Ascii = $Ascii; SkipWelcome = $true; MenuAction = [ref]$menuAction }
                if ($mode -eq 'ForensicTriage') { $forensicArgs.Depth = 'Triage' }
                if ($chosenPeriod) { $forensicArgs.Period = $chosenPeriod }
                if ($OutputPath) { $forensicArgs.OutputPath = $OutputPath }
                & (Join-Path $PSScriptRoot 'LogHarvest.ps1') @forensicArgs @givenDates
                $exitCode = $LASTEXITCODE
                if ($menuAction -eq 'Menu') { continue }
                break
            }
            if ($mode -eq 'Complete') { $chosenLogTypes = @('All'); $chooseSources = $false }
        }

        try {
            $quickExport = $Quick -or $mode -eq 'Quick'
            if ($quickExport -and -not $chosenPeriod) { $chosenPeriod = 'LastHour' }
            if (($quickExport -or $NoMenu) -and -not $chosenFormat) { $chosenFormat = 'csv' }
            $fixedPeriod = [bool]$chosenPeriod
            $range = $null
            $destination = $null
            $elevate = $false
            $steps = @(
                if ($chooseSources) { 'Sources' }
                if (-not $fixedPeriod -or ($chosenPeriod -eq 'Custom' -and $givenDates.Count -lt 2)) { 'Period' }
                if (-not $chosenFormat) { 'Format' }
                if (-not $OutputPath) { 'Destination' }
                'Confirm'
            )

            $index = 0
            :operation while ($true) {
                :setup while (-not $NoMenu -and $index -lt $steps.Count) {
                    if ($index -lt 0) { continue menu }
                    switch ($steps[$index]) {
                        'Sources' {
                            $options = @(foreach ($entry in $catalog.Entries) {
                                if ($entry.LogName -eq '*') { continue }
                                if (-not $availability.ContainsKey($entry.LogName)) {
                                    $availability[$entry.LogName] = Get-LogAvailability -LogName $entry.LogName
                                }
                                $status = $availability[$entry.LogName]
                                $needsAdmin = $entry.RequerAdmin -and -not $isAdmin
                                $badge = ''
                                if ($needsAdmin) { $badge = '[admin]' }
                                elseif (-not $status.Available) { $badge = "[$($status.Detail)]" }
                                $channel = $entry.LogName
                                if ($entry.ContainsKey('Ids') -and $entry.Ids) { $channel += ' ' + ($entry.Ids -join '/') }
                                @{ Label = $entry.Nome; Value = $entry.Key; Channel = $channel
                                    Available = $status.Available -and -not $needsAdmin; Badge = $badge }
                            })
                            if ($options.Count -eq 0) {
                                Write-Host 'O catálogo não tem canais individuais.' -ForegroundColor Yellow
                                continue menu
                            }
                            $selection = Read-LogHarvestSelection -Options $options -Selected $previousSelection -Ascii:$Ascii
                            $previousSelection = $selection.Selected
                            if ($selection.Action -eq 'Quit') { break menu }
                            if ($selection.Action -eq 'Back') { $index--; continue setup }
                            $chosenLogTypes = $selection.Selected
                        }
                        'Period' {
                            $periodResult = Read-LogHarvestPeriod -Title 'Período' -Current $chosenPeriod -Dates $givenDates `
                                -Fixed:$fixedPeriod -PreviousRange $range -Ascii:$Ascii
                            if ($periodResult.Action -eq 'Quit') { break menu }
                            if ($periodResult.Action -eq 'Back') { $range = $null; $index--; continue setup }
                            $chosenPeriod = $periodResult.Period
                            $range = $periodResult.Range
                        }
                        'Format' {
                            $allChannels = @(foreach ($key in $chosenLogTypes) { $catalog.ByKey[$key].LogName }) -contains '*'
                            $options = @(foreach ($name in 'csv', 'json', 'txt', 'html', 'evtx') {
                                $available = $name -ne 'evtx' -or -not $allChannels
                                $detail = if (-not $available) { 'disponível para fontes individuais' } else { '' }
                                @{ Label = $name.ToUpperInvariant(); Value = $name; Available = $available; Detail = $detail }
                            })
                            $choice = Read-LogHarvestChoice -Title 'Formato' -Options $options -Selected $chosenFormat -Ascii:$Ascii
                            if (-not $choice) { break menu }
                            if ($choice -eq 'Back') { $index--; continue setup }
                            $chosenFormat = $choice
                        }
                        'Destination' {
                            $navigation = 'Quit'
                            $initialPath = if ($destination) { $destination } else { $defaultFolder }
                            $newPath = Get-LogHarvestOutputDirectory -DefaultPath $initialPath -Interactive -Navigation ([ref]$navigation)
                            if ($navigation -eq 'Back') { $index--; continue setup }
                            if (-not $newPath) { break menu }
                            $destination = $newPath
                        }
                        'Confirm' {
                            if (-not $range) { $range = Get-TimeRange -Period $chosenPeriod @givenDates }
                            if (-not $destination) { $destination = Get-LogHarvestOutputDirectory -DefaultPath $defaultFolder -Path $OutputPath }
                            Write-Host "`nConfirme a extração" -ForegroundColor Cyan
                            $names = foreach ($key in $chosenLogTypes) { $catalog.ByKey[$key].Nome }
                            Write-Host "Logs      $($names -join ', ')"
                            Write-Host "Período   $($range.Start.ToString('dd/MM/yyyy HH:mm', $culture)) até $($range.End.ToString('dd/MM/yyyy HH:mm', $culture))"
                            $labels = @{ Critical = 'Crítico'; Error = 'Erro'; Warning = 'Aviso'; Information = 'Informação'; Verbose = 'Detalhado' }
                            $levelLabel = if ($Level) { ($Level | ForEach-Object { $labels[$_] }) -join ', ' } else { 'Todos' }
                            Write-Host "Níveis    $levelLabel"
                            Write-Host "Formato   $($chosenFormat.ToUpperInvariant())"
                            if ($quickExport) { Write-Host 'Conteúdo  Metadados dos eventos' }
                            Write-Host "Destino   $destination"
                            if ($MaxEvents -gt 0) {
                                $limitScope = if ('All' -in $chosenLogTypes) { 'no total' } else { 'por fonte' }
                                Write-Host "Limite    $MaxEvents $limitScope"
                            }
                            $answer = Read-LogHarvestDecision -Prompt 'Executar a extração?'
                            if ($answer -eq 'Quit') { break menu }
                            if ($answer -eq 'No') { continue menu }
                            if ($answer -eq 'Back') { $index--; continue setup }
                            $elevate = -not $isAdmin -and @($chosenLogTypes | Where-Object { $catalog.ByKey[$_].RequerAdmin }).Count -gt 0
                            if ($elevate) {
                                $answer = Read-LogHarvestDecision -Prompt 'Relançar o PowerShell como administrador?'
                                if ($answer -eq 'Quit') { break menu }
                                if ($answer -eq 'No') { continue menu }
                                if ($answer -eq 'Back') { continue setup }
                            }
                        }
                    }
                    $index++
                }

                $selectedLogs = @(foreach ($key in $chosenLogTypes) { $catalog.ByKey[$key] })
                $includesAll = $selectedLogs.LogName -contains '*'
                if ($selectedLogs.Count -gt 1 -and $includesAll) { throw 'Use All sem combinar com outros tipos de log.' }
                if ($chosenFormat -eq 'evtx' -and $includesAll) { throw 'EVTX exige fontes individuais; All gera uma extração agregada.' }
                if ($chosenFormat -eq 'evtx' -and $quickExport) { throw 'Use um formato de texto para a extração rápida. EVTX preserva o evento integral.' }
                if ($NoMenu -and -not $isAdmin -and @($selectedLogs | Where-Object { $_.RequerAdmin }).Count -gt 0) {
                    throw 'Uma fonte selecionada requer privilégios de administrador. Abra um PowerShell elevado e repita o comando.'
                }
                if (-not $range) { $range = Get-TimeRange -Period $chosenPeriod @givenDates }
                if (-not $destination) { $destination = Get-LogHarvestOutputDirectory -DefaultPath $defaultFolder -Path $OutputPath }
                $folderToOpen = $null
                $exitCode = 0

                if ($elevate) {
                    $settings = @{
                        LogType = $chosenLogTypes; Start = $range.Start; End = $range.End
                        Format = $chosenFormat; OutputPath = $destination; MaxEvents = $MaxEvents
                        NoMenu = $true; Silent = [bool]$Silent; Ascii = [bool]$Ascii; Quick = $quickExport; ElevatedRun = $true
                    }
                    if ($Level) { $settings.Level = $Level }
                    Write-ToolLog -Path $logPath -Level INFO -Message "Relançando com elevação para $($chosenLogTypes -join ', ')."
                    $exitCode = Start-ElevatedExtraction -ScriptPath $scriptPath -Settings $settings
                    if ($exitCode -eq 130) {
                        Write-Host 'Extração elevada interrompida.'
                        $exitCode = 0
                        $index = $steps.Count - 1
                        continue operation
                    }
                    $summary = @("A extração elevada retornou o código $exitCode. Destino: $destination")
                    if ($exitCode -eq 0 -and -not $Silent) { $folderToOpen = $destination }
                }
                else {
                    foreach ($selectedLog in $selectedLogs) {
                        if (-not $availability.ContainsKey($selectedLog.LogName)) {
                            $availability[$selectedLog.LogName] = Get-LogAvailability -LogName $selectedLog.LogName
                        }
                    }
                    $timer.Restart()
                    $result = Invoke-WindowsLogExport -Sources $selectedLogs -Range $range -Directory $destination `
                        -Format $chosenFormat -Level $Level -MaxEvents $MaxEvents -LogPath $logPath -Quick:$quickExport -Availability $availability `
                        -TerminalProgress:(-not $NoMenu -or $ElevatedRun) -Ascii:$Ascii -Silent:$Silent
                    $timer.Stop()

                    if ($result.Errors.Count -gt 0) {
                        $exitCode = 1
                        if ($Silent) { foreach ($failure in $result.Errors) { Write-Host "Falha na extração. $failure" -ForegroundColor Red } }
                    }
                    $states = @($result.ExportHistory | ForEach-Object Status)
                    $exportStatus = if ($result.Cancelled) { 'Cancelada' }
                    elseif ('Falhou' -in $states -and 'Completa' -notin $states -and 'Parcial' -notin $states -and 'Sem resultados' -notin $states) { 'Falhou' }
                    elseif ('Falhou' -in $states -or 'Parcial' -in $states) { 'Parcial' }
                    else { 'Completa' }
                    if ($exportStatus -eq 'Falhou') { $exitCode = 1 }
                    $summary = @(
                        if ($result.Cancelled) { 'Extração interrompida. Os arquivos já concluídos foram preservados.' }
                        elseif ($result.Files.Count -eq 0 -and $exportStatus -eq 'Completa') { 'Nenhum evento encontrado para os filtros informados.' }
                        if ($result.Files.Count -gt 0) {
                            $elapsed = $timer.Elapsed.TotalSeconds.ToString('N2', $culture)
                            "$($result.Events) evento(s) exportado(s) em $elapsed s."
                        }
                        if (-not $Silent) { Format-LogHarvestExportHistory -Status $exportStatus -History $result.ExportHistory }
                    )
                    if ($result.Files.Count -gt 0 -and -not $Silent) { $folderToOpen = $destination }
                    if ($result.Cancelled) {
                        foreach ($line in $summary) { Write-Host $line }
                        if ($ElevatedRun -and -not $Silent) { $null = Read-Host 'Pressione Enter para voltar à janela anterior' }
                        if ($NoMenu) { $exitCode = 130; break menu }
                        $index = $steps.Count - 1
                        continue operation
                    }
                }
                if (-not $Silent) { foreach ($line in $summary) { Write-Host $line } }
                if ($ElevatedRun -and -not $Silent) { $null = Read-Host 'Pressione Enter para voltar à janela anterior' }
                if (-not $NoMenu -and (Read-LogHarvestCompletion -Summary $summary -Directory $folderToOpen)) { continue menu }
                break menu
            }
        }
        catch [System.Management.Automation.PipelineStoppedException] { throw }
        catch {
            $exitCode = 1
            Write-ToolLog -Path $logPath -Level ERROR -Message "$($_.Exception.ToString()) | $($_.ScriptStackTrace)"
            $message = "Falha na extração. $($_.Exception.Message)"
            Write-Host $message -ForegroundColor Red
            if ($NoMenu -or -not (Read-LogHarvestCompletion -Summary @($message))) { break }
        }
        finally { $timer.Stop() }
    }

}
catch [System.Management.Automation.PipelineStoppedException] {
    $exitCode = 130
}
catch {
    $exitCode = 1
    if (Get-Command Write-ToolLog -ErrorAction SilentlyContinue) {
        Write-ToolLog -Path $logPath -Level ERROR -Message "$($_.Exception.ToString()) | $($_.ScriptStackTrace)"
    }
    Write-Host "Falha no WinLogExtractor. $($_.Exception.Message)" -ForegroundColor Red
}
finally {
    if (Get-Command Write-ToolLog -ErrorAction SilentlyContinue) {
        Write-ToolLog -Path $logPath -Level INFO -Message 'Sessão encerrada.'
    }
}
exit $exitCode
