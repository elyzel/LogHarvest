#Requires -Version 5.1
<#
.SYNOPSIS
Consulta e exporta eventos dos logs locais do Windows.
.PARAMETER LogType
Chave do catálogo, como System, Application ou All.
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
.PARAMETER Silent
Suprime mensagens de andamento e conclusão. Perguntas interativas e erros continuam visíveis.
.EXAMPLE
.\WinLogExtractor.ps1
.EXAMPLE
.\WinLogExtractor.ps1 -LogType System -Period Last24Hours -Format csv -NoMenu
#>
[CmdletBinding()]
param(
    [ValidateNotNullOrEmpty()][string]$LogType,
    [ValidateSet('LastHour', 'Last6Hours', 'Last24Hours', 'Today', 'Yesterday', 'Last7Days', 'Last30Days', 'Last90Days', 'Custom')]
    [string]$Period,
    [datetime]$Start,
    [datetime]$End,
    [ValidateSet('Critical', 'Error', 'Warning', 'Information', 'Verbose')][string[]]$Level,
    [ValidateSet('csv', 'json', 'txt', 'html', 'evtx')][string]$Format,
    [ValidateNotNullOrEmpty()][string]$OutputPath,
    [ValidateRange(0, 2147483647)][int]$MaxEvents,
    [switch]$NoMenu,
    [switch]$Silent
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Start-ElevatedExtraction {
    <#
    .SYNOPSIS
    Relança a extração já confirmada com privilégios administrativos.
    .PARAMETER ScriptPath
    Caminho do ponto de entrada.
    .PARAMETER Settings
    Parâmetros da extração confirmada.
    .EXAMPLE
    Start-ElevatedExtraction -ScriptPath $scriptFile -Settings $selected
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][ValidateNotNullOrEmpty()][string]$ScriptPath,
        [Parameter(Mandatory)][ValidateNotNullOrEmpty()][hashtable]$Settings
    )

    # Serializa os valores para preservar espaços, datas, aspas e listas. A
    # linha de comando recebe apenas Base64, sem interpolar esses valores como código.
    $serialized = [System.Management.Automation.PSSerializer]::Serialize(@{ Path = $ScriptPath; Args = $Settings })
    $payload = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($serialized))
    $command = @"
`$request = [System.Management.Automation.PSSerializer]::Deserialize([Text.Encoding]::Unicode.GetString([Convert]::FromBase64String('$payload')))
`$arguments = `$request.Args
& `$request.Path @arguments
exit `$LASTEXITCODE
"@
    # As variáveis do comando acima pertencem ao processo filho.
    $encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($command))
    $powershell = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    try {
        Start-Process -FilePath $powershell -Verb RunAs -ArgumentList '-NoProfile', '-ExecutionPolicy', 'RemoteSigned', '-EncodedCommand', $encoded
    }
    catch [System.ComponentModel.Win32Exception] {
        if ($_.Exception.NativeErrorCode -eq 1223) {
            throw [InvalidOperationException]::new('A elevação foi cancelada.', $_.Exception)
        }
        throw
    }
}

$timer = [Diagnostics.Stopwatch]::new()
$logPath = Join-Path $PSScriptRoot 'output\WinLogExtractor.log'
$scriptPath = $PSCommandPath
$exitCode = 0
try {
    foreach ($module in 'Common', 'UI', 'TimeRange', 'LogQuery', 'Exporter') {
        Import-Module (Join-Path $PSScriptRoot "modules\$module.psm1")
    }

    if (-not $OutputPath) { $OutputPath = Join-Path $PSScriptRoot 'output' }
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

    $chosenLogType = $LogType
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
    if ($NoMenu -and (-not $chosenLogType -or -not $chosenPeriod -or ($chosenPeriod -eq 'Custom' -and $givenDates.Count -ne 2))) {
        throw 'Use -LogType e -Period, ou -LogType com -Start e -End, para executar com -NoMenu.'
    }
    if ($chosenLogType -and -not $catalogByKey.ContainsKey($chosenLogType)) {
        throw "Tipo de log '$chosenLogType' desconhecido. Opções: $($catalog.Key -join ', ')."
    }

    $culture = [cultureinfo]::GetCultureInfo('pt-BR')
    if (-not $NoMenu -and -not $Silent) { Show-Banner }
    do {
        $exitCode = 0
        $timer.Reset()
        try {
            if (-not $chosenLogType) {
                $availability = @{}
                $options = foreach ($entry in $catalog) {
                    if (-not $availability.ContainsKey($entry.LogName)) {
                        $availability[$entry.LogName] = Get-LogAvailability -LogName $entry.LogName
                    }
                    $status = $availability[$entry.LogName]
                    $needsAdmin = $entry.RequerAdmin -and -not $isAdmin
                    $available = $status.Available -or ($status.AccessDenied -and $needsAdmin)
                    $detail = $entry.Descricao
                    if (-not $available) { $detail += " (indisponível: $($status.Detail))" }
                    elseif ($needsAdmin) { $detail += ' (requer administrador)' }
                    @{ Label = $entry.Nome; Value = $entry.Key; Available = $available; Detail = $detail }
                }
                $chosenLogType = Show-Menu -Title 'Tipo de log' -Options $options
                if (-not $chosenLogType) { break }
            }
            $selectedLog = $catalogByKey[$chosenLogType]
            $requiresElevation = $selectedLog.RequerAdmin -and -not $isAdmin
            if ($requiresElevation -and $NoMenu) {
                throw "Acesso negado a '$($selectedLog.Nome)'. Abra o PowerShell como administrador e repita o comando."
            }
            if (-not $requiresElevation) {
                $status = Get-LogAvailability -LogName $selectedLog.LogName
                if (-not $status.Available) { throw "Canal '$($selectedLog.LogName)' indisponível ($($status.Detail))." }
            }

            if (-not $chosenPeriod) {
                $chosenPeriod = Show-Menu -Title 'Período' -Options @(Get-PeriodOption)
                if (-not $chosenPeriod) { break }
            }
            $range = Get-TimeRange -Period $chosenPeriod @givenDates -Interactive:(-not $NoMenu)
            if ($null -eq $range) { break }

            if (-not $chosenFormat) {
                if ($NoMenu) { $chosenFormat = 'csv' }
                else {
                    $options = foreach ($name in 'csv', 'json', 'txt', 'html', 'evtx') {
                        $available = $name -ne 'evtx' -or $selectedLog.LogName -ne '*'
                        $detail = ''
                        if (-not $available) { $detail = 'disponível apenas para um único canal' }
                        @{ Label = $name.ToUpperInvariant(); Value = $name; Available = $available; Detail = $detail }
                    }
                    $chosenFormat = Show-Menu -Title 'Formato' -Options $options
                    if (-not $chosenFormat) { break }
                }
            }
            if ($chosenFormat -eq 'evtx' -and $selectedLog.LogName -eq '*') {
                throw 'EVTX está disponível apenas para um canal por vez.'
            }
            $destination = Initialize-OutputDirectory -Path $OutputPath

            if (-not $NoMenu) {
                $levelLabel = 'Todos'
                if ($Level) {
                    $labels = @{ Critical = 'Crítico'; Error = 'Erro'; Warning = 'Aviso'; Information = 'Informação'; Verbose = 'Detalhado' }
                    $levelLabel = ($Level | ForEach-Object { $labels[$_] }) -join ', '
                }
                Write-Host "`nConfirme a extração" -ForegroundColor Cyan
                Write-Host "Log       $($selectedLog.Nome)"
                Write-Host "Período   $($range.Start.ToString('dd/MM/yyyy HH:mm', $culture)) até $($range.End.ToString('dd/MM/yyyy HH:mm', $culture))"
                Write-Host "Níveis    $levelLabel"
                Write-Host "Formato   $($chosenFormat.ToUpperInvariant())"
                Write-Host "Destino   $destination"
                if ($MaxEvents -gt 0) { Write-Host "Limite    $MaxEvents" }
                if (-not (Read-Confirmation -Prompt 'Executar a extração?')) { continue }
                if ($requiresElevation) {
                    Write-Host 'Este log requer privilégios de administrador.' -ForegroundColor Yellow
                    if (Read-Confirmation -Prompt 'Relançar o PowerShell como administrador?') {
                        $settings = @{
                            LogType = $selectedLog.Key; Start = $range.Start; End = $range.End
                            Format = $chosenFormat; OutputPath = $destination
                            MaxEvents = $MaxEvents; NoMenu = $true; Silent = [bool]$Silent
                        }
                        if ($Level) { $settings.Level = $Level }
                        Write-ToolLog -Path $logPath -Level INFO -Message "Relançando com elevação para '$($selectedLog.Key)'."
                        Start-ElevatedExtraction -ScriptPath $scriptPath -Settings $settings
                    }
                    continue
                }
            }

            $timer.Start()
            $filters = @{}
            if ($selectedLog.ContainsKey('Ids') -and @($selectedLog.Ids).Count -gt 0) { $filters.Id = [int[]]$selectedLog.Ids }
            if ($Level) { $filters.Level = @(Get-EventLevelNumber -Level $Level) }
            $query = @{ LogName = $selectedLog.LogName; Start = $range.Start; End = $range.End }
            Write-ToolLog -Path $logPath -Level INFO -Message "Consultando '$($selectedLog.Key)' em $chosenFormat."
            $queryWarnings = @()
            try {
                $events = @(Invoke-LogQuery @query @filters -MaxEvents $MaxEvents -Silent:$Silent -SkipDetails:($chosenFormat -eq 'evtx') -WarningVariable queryWarnings)
            }
            finally {
                foreach ($warning in $queryWarnings) {
                    Write-ToolLog -Path $logPath -Level WARN -Message ([string]$warning)
                }
            }
            if ($events.Count -eq 0) {
                if (-not $Silent) { Write-Host 'Nenhum evento encontrado para os filtros informados.' -ForegroundColor Yellow }
                Write-ToolLog -Path $logPath -Level INFO -Message 'Nenhum evento encontrado.'
                continue
            }

            $file = Export-LogEvent @query @filters -Events $events -LogType $selectedLog.Key -Format $chosenFormat -Directory $destination
            $timer.Stop()
            $elapsed = $timer.Elapsed.TotalSeconds.ToString('N2', $culture)
            if (-not $Silent) {
                Write-Host "$($events.Count) evento(s) exportado(s) em $elapsed s." -ForegroundColor Green
                Write-Host "Arquivo   $file"
            }
            Write-ToolLog -Path $logPath -Level INFO -Message "$($events.Count) evento(s) em $elapsed s. Arquivo: $file"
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
                $chosenLogType = $null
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
