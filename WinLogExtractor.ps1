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
.PARAMETER NoMenu
Executa sem interação. Exige log e período. O formato padrão é CSV.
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
    [switch]$NoMenu,
    [switch]$Silent,
    [switch]$Ascii
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$timer = [Diagnostics.Stopwatch]::new()
$defaultFolder = Join-Path $PSScriptRoot 'output'
$logPath = Join-Path $defaultFolder 'WinLogExtractor.log'
$scriptPath = $PSCommandPath
$exitCode = 0
try {
    foreach ($module in 'Common', 'UI', 'TimeRange', 'LogQuery', 'Extraction', 'UI/Terminal.Input') {
        Import-Module (Join-Path (Join-Path $PSScriptRoot 'modules') "$module.psm1")
    }

    $isAdmin = Test-IsAdmin
    if ($Silent) { $WarningPreference = 'SilentlyContinue' }
    Write-ToolLog -Path $logPath -Level INFO -Message "Sessão iniciada. PowerShell $($PSVersionTable.PSVersion); administrador=$isAdmin."
    $catalog = (Import-PowerShellDataFile -LiteralPath (Join-Path $PSScriptRoot 'config\LogCatalog.psd1')).Logs
    $catalogByKey = @{}
    foreach ($entry in $catalog) {
        if ([string]::IsNullOrWhiteSpace($entry.Key) -or $catalogByKey.ContainsKey($entry.Key)) {
            throw "Chave de catálogo ausente ou duplicada: '$($entry.Key)'."
        }
        $catalogByKey[$entry.Key] = $entry
    }
    if ($catalogByKey.Count -eq 0) { throw 'O catálogo de logs está vazio.' }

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
    if ($NoMenu -and ($chosenLogTypes.Count -eq 0 -or -not $chosenPeriod -or ($chosenPeriod -eq 'Custom' -and $givenDates.Count -ne 2))) {
        throw 'Use -LogType e -Period, ou -LogType com -Start e -End, para executar com -NoMenu.'
    }
    foreach ($key in $chosenLogTypes) {
        if (-not $catalogByKey.ContainsKey($key)) {
            throw "Tipo de log '$key' desconhecido. Opções: $($catalog.Key -join ', ')."
        }
    }

    $culture = [cultureinfo]::GetCultureInfo('pt-BR')
    if (-not $NoMenu -and -not $Silent) {
        $privilege = 'Usuário padrão'
        if ($isAdmin) { $privilege = 'Administrador' }
        if (-not (Open-LogHarvestWelcome -Platform Windows -Privilege $privilege -Ascii:$Ascii)) { exit 0 }
    }
    $previousSelection = @()
    $modes = @(
        @{ Label = 'Extração Específica'; Value = 'Specific'; Available = $true; Detail = 'Marcar um ou mais logs' }
        @{ Label = 'Extração Completa'; Value = 'Complete'; Available = $true; Detail = 'Todos os logs ativos' }
        @{ Label = 'Análise Forense'; Value = 'Forensic'; Available = $true; Detail = 'Evidências, manifesto e SHA-256' }
    )
    do {
        $exitCode = 0
        $timer.Reset()
        try {
            $mode = $null
            while ($chosenLogTypes.Count -eq 0) {
                $mode = Read-LogHarvestChoice -Title 'Modo de extração | Passo 2/7' -Options $modes -Ascii:$Ascii
                if (-not $mode -or $mode -eq 'Forensic') { break }
                if ($mode -eq 'Complete') { $chosenLogTypes = @('All'); break }

                $availability = @{}
                $options = @(foreach ($entry in $catalog) {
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
                    @{ Label = $entry.Nome; Value = $entry.Key; Channel = $channel;
                        Available = $status.Available -and -not $needsAdmin; Badge = $badge }
                })
                if ($options.Count -eq 0) {
                    Write-Host 'O catálogo não tem canais individuais.' -ForegroundColor Yellow
                    continue
                }
                $selection = Read-LogHarvestSelection -Options $options -Selected $previousSelection -Ascii:$Ascii
                $previousSelection = $selection.Selected
                if ($selection.Action -eq 'Quit') { break }
                if ($selection.Action -eq 'Confirm') { $chosenLogTypes = $selection.Selected }
            }
            if ($mode -eq 'Forensic') {
                $forensicArgs = @{ MaxEvents = $MaxEvents; Silent = $Silent; Ascii = $Ascii; SkipWelcome = $true }
                if ($chosenPeriod) { $forensicArgs.Period = $chosenPeriod }
                if ($PSBoundParameters.ContainsKey('OutputPath')) { $forensicArgs.OutputPath = $OutputPath }
                & (Join-Path $PSScriptRoot 'LogHarvest.ps1') @forensicArgs @givenDates
                $exitCode = $LASTEXITCODE
                continue
            }
            if ($chosenLogTypes.Count -eq 0) { break }

            $selectedLogs = @(foreach ($key in $chosenLogTypes) { $catalogByKey[$key] })
            $includesAll = @($selectedLogs | Where-Object { $_.LogName -eq '*' }).Count -gt 0
            if ($selectedLogs.Count -gt 1 -and $includesAll) { throw 'Use All sem combinar com outros tipos de log.' }
            $requiresElevation = -not $isAdmin -and @($selectedLogs | Where-Object { $_.RequerAdmin }).Count -gt 0
            if ($requiresElevation -and $NoMenu) {
                throw 'Uma fonte selecionada requer privilégios de administrador. Abra um PowerShell elevado e repita o comando.'
            }
            if (-not $requiresElevation) {
                foreach ($selectedLog in $selectedLogs) {
                    $status = Get-LogAvailability -LogName $selectedLog.LogName
                    if (-not $status.Available) { throw "Canal '$($selectedLog.LogName)' indisponível ($($status.Detail))." }
                }
            }

            if (-not $chosenPeriod) {
                $chosenPeriod = Read-LogHarvestChoice -Title 'Período' -Options @(Get-PeriodOption) -Ascii:$Ascii
                if (-not $chosenPeriod) { break }
            }
            $range = Get-TimeRange -Period $chosenPeriod @givenDates -Interactive:(-not $NoMenu)
            if ($null -eq $range) { break }

            if (-not $chosenFormat) {
                if ($NoMenu) { $chosenFormat = 'csv' }
                else {
                    $options = foreach ($name in 'csv', 'json', 'txt', 'html', 'evtx') {
                        $available = $name -ne 'evtx' -or -not $includesAll
                        $detail = ''
                        if (-not $available) { $detail = 'disponível para fontes individuais' }
                        @{ Label = $name.ToUpperInvariant(); Value = $name; Available = $available; Detail = $detail }
                    }
                    $chosenFormat = Read-LogHarvestChoice -Title 'Formato' -Options $options -Ascii:$Ascii
                    if (-not $chosenFormat) { break }
                }
            }
            if ($chosenFormat -eq 'evtx' -and $includesAll) {
                throw 'EVTX exige fontes individuais; All gera uma extração agregada.'
            }
            $destination = Get-LogHarvestOutputDirectory -DefaultPath $defaultFolder -Path $OutputPath -Interactive:(-not $NoMenu)
            if ($null -eq $destination) { break }

            if (-not $NoMenu) {
                $levelLabel = 'Todos'
                if ($Level) {
                    $labels = @{ Critical = 'Crítico'; Error = 'Erro'; Warning = 'Aviso'; Information = 'Informação'; Verbose = 'Detalhado' }
                    $levelLabel = ($Level | ForEach-Object { $labels[$_] }) -join ', '
                }
                Write-Host "`nConfirme a extração" -ForegroundColor Cyan
                Write-Host "Logs      $($selectedLogs.Nome -join ', ')"
                Write-Host "Período   $($range.Start.ToString('dd/MM/yyyy HH:mm', $culture)) até $($range.End.ToString('dd/MM/yyyy HH:mm', $culture))"
                Write-Host "Níveis    $levelLabel"
                Write-Host "Formato   $($chosenFormat.ToUpperInvariant())"
                Write-Host "Destino   $destination"
                if ($MaxEvents -gt 0) { Write-Host "Limite    $MaxEvents por fonte" }
                if (-not (Read-Confirmation -Prompt 'Executar a extração?')) { continue }
                if ($requiresElevation) {
                    Write-Host 'Este log requer privilégios de administrador.' -ForegroundColor Yellow
                    if (Read-Confirmation -Prompt 'Relançar o PowerShell como administrador?') {
                        $settings = @{
                            LogType = $chosenLogTypes; Start = $range.Start; End = $range.End
                            Format = $chosenFormat; OutputPath = $destination
                            MaxEvents = $MaxEvents; NoMenu = $true; Silent = [bool]$Silent; Ascii = [bool]$Ascii
                        }
                        if ($Level) { $settings.Level = $Level }
                        Write-ToolLog -Path $logPath -Level INFO -Message "Relançando com elevação para $($chosenLogTypes -join ', ')."
                        Start-ElevatedExtraction -ScriptPath $scriptPath -Settings $settings
                    }
                    continue
                }
            }

            $timer.Start()
            $result = Invoke-WindowsLogExport -Sources $selectedLogs -Range $range -Directory $destination `
                -Format $chosenFormat -Level $Level -MaxEvents $MaxEvents -LogPath $logPath `
                -TerminalProgress:(-not $NoMenu) -Ascii:$Ascii -Silent:$Silent
            $timer.Stop()
            if ($result.Errors.Count -gt 0) {
                $exitCode = 1
                foreach ($failure in $result.Errors) { Write-Host "Falha na extração. $failure" -ForegroundColor Red }
            }
            if (-not $Silent) {
                if (-not $NoMenu) { foreach ($notice in $result.Warnings) { Write-Warning $notice } }
                if ($result.Files.Count -eq 0 -and $result.Errors.Count -eq 0) {
                    Write-Host 'Nenhum evento encontrado para os filtros informados.' -ForegroundColor Yellow
                }
                elseif ($result.Files.Count -gt 0) {
                    $elapsed = $timer.Elapsed.TotalSeconds.ToString('N2', $culture)
                    Write-Host "$($result.Events) evento(s) exportado(s) em $elapsed s." -ForegroundColor Green
                    foreach ($file in $result.Files) { Write-Host "Arquivo   $file" }
                }
            }
            if ($result.Files.Count -eq 0) { continue }
            if (-not $NoMenu -and -not $Silent -and (Read-Confirmation -Prompt 'Abrir a pasta de destino?')) {
                Invoke-Item -LiteralPath $destination
            }
        }
        catch [System.Management.Automation.PipelineStoppedException] { throw }
        catch {
            $exitCode = 1
            Write-ToolLog -Path $logPath -Level ERROR -Message "$($_.Exception.ToString()) | $($_.ScriptStackTrace)"
            Write-Host "Falha na extração. $($_.Exception.Message)" -ForegroundColor Red
        }
        finally {
            $timer.Stop()
            if (-not $NoMenu) {
                $chosenLogTypes = @()
                $chosenPeriod = $null
                $chosenFormat = $null
                $givenDates = @{}
            }
        }
    } while (-not $NoMenu -and (Read-Confirmation -Prompt 'Voltar ao menu inicial?'))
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
