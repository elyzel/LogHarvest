Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

foreach ($module in '../Common/Runtime','EventQuery','EventExport','../Terminal/Terminal.Progress') {
    Import-Module -Name (Join-Path $PSScriptRoot "$module.psm1")
}

function Invoke-WindowsLogExport {
    <#
    .SYNOPSIS
    Consulta e exporta cada fonte selecionada, registrando progresso e falhas.
    .PARAMETER Sources
    Entradas selecionadas do catálogo.
    .PARAMETER Range
    Intervalo já validado.
    .PARAMETER Directory
    Diretório de saída com gravação validada.
    .PARAMETER Format
    Formato dos arquivos.
    .PARAMETER Level
    Níveis a consultar.
    .PARAMETER MaxEvents
    Limite por fonte.
    .PARAMETER LogPath
    Caminho do log de diagnóstico.
    .PARAMETER Quick
    Consulta e exporta metadados.
    .PARAMETER Availability
    Estado dos canais individuais já verificados pelo ponto de entrada.
    .PARAMETER TerminalProgress
    Exibe o painel de extração.
    .PARAMETER Ascii
    Usa o tema ASCII.
    .PARAMETER Silent
    Oculta progresso e avisos.
    .EXAMPLE
    Invoke-WindowsLogExport -Sources $sources -Range $range -Directory $folder -Format csv -LogPath $log
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][ValidateNotNullOrEmpty()][hashtable[]]$Sources,
        [Parameter(Mandatory)][psobject]$Range,
        [Parameter(Mandatory)][ValidateNotNullOrEmpty()][string]$Directory,
        [Parameter(Mandatory)][ValidateSet('csv','json','txt','evtx')][string]$Format,
        [string[]]$Level,
        [ValidateRange(0,2147483647)][int]$MaxEvents,
        [Parameter(Mandatory)][ValidateNotNullOrEmpty()][string]$LogPath,
        [switch]$Quick,
        [hashtable]$Availability = @{},
        [switch]$TerminalProgress,
        [switch]$Ascii,
        [switch]$Silent
    )

    $files = [Collections.Generic.List[string]]::new()
    $errorsFound = [Collections.Generic.List[string]]::new()
    $allWarnings = [Collections.Generic.List[string]]::new()
    $history = [Collections.Generic.List[object]]::new()
    $eventCount = 0L
    $cancelled = $false
    $progress = $null
    $levels = @()
    if ($Level) { $levels = @(Get-EventLevelNumber -Level $Level) }

    try {
        if ($TerminalProgress -and -not $Silent) {
            $progress = New-LogHarvestProgress -Names @($Sources | ForEach-Object { $_.Nome }) -Ascii:$Ascii
        }
        for ($index = 0; $index -lt $Sources.Count; $index++) {
            if ($TerminalProgress) { Assert-LogHarvestContinue }
            $source = $Sources[$index]
            $filters = @{}
            if ($source.ContainsKey('Ids') -and @($source.Ids).Count -gt 0) { $filters.Id = [int[]]$source.Ids }
            if ($levels.Count -gt 0) { $filters.Level = $levels }
            $query = @{ LogName = $source.LogName; Start = $Range.Start; End = $Range.End }
            $warnings = @()
            $channelResults = @()
            $file = $null
            $details = [Collections.Generic.List[string]]::new()
            $state = 'Sem resultados'
            $progressState = 'Empty'
            $onProgressArgs = @{}
            $channelArgs = @{}
            if ($Availability.ContainsKey($source.LogName)) {
                $channelArgs.ChannelStatus = $Availability[$source.LogName]
            }
            if ($TerminalProgress) {
                if ($progress) { Update-LogHarvestProgress -Session $progress -Index $index -Phase Starting }
                $checkBack = Get-Command Assert-LogHarvestContinue -CommandType Function
                $updateProgress = Get-Command Update-LogHarvestProgress -CommandType Function
                $onProgressArgs.OnProgress = {
                    param($state)
                    & $checkBack
                    if (-not $progress) { return }
                    $sub = -1
                    if ($state.ChannelCount -gt 1) {
                        $sub = [int][math]::Floor(100 * ($state.ChannelIndex - 1) / $state.ChannelCount)
                    }
                    & $updateProgress -Session $progress -Index $index -Phase Reading -Count $state.Processed -Detail $state.Channel -SubPercent $sub
                }.GetNewClosure()
            }
            Write-ToolLog -Path $LogPath -Level INFO -Message "Consultando '$($source.Key)' em $Format."
            try {
                $events = @(Invoke-LogQuery @query @filters @onProgressArgs @channelArgs -MaxEvents $MaxEvents -Silent:($Silent -or $TerminalProgress) -SkipDetails:($Format -eq 'evtx') -Quick:$Quick -WarningVariable warnings -ChannelResults ([ref]$channelResults))
                if ($TerminalProgress) { Assert-LogHarvestContinue }
                if ($events.Count -gt 0) {
                    if ($progress) { Update-LogHarvestProgress -Session $progress -Index $index -Phase Exporting -Count $events.Count }
                    $file = Export-LogEvent @query @filters -Events $events -LogType $source.Key -Format $Format -Directory $Directory -Quick:$Quick
                    $files.Add($file)
                    $eventCount += $events.Count
                    $details.Add("$($events.Count) evento(s) exportado(s)")
                    $state = 'Completa'
                    $progressState = 'Done'
                    Write-ToolLog -Path $LogPath -Level INFO -Message "$($events.Count) evento(s). Arquivo: $file"
                }
                else {
                    $detail = if ($warnings.Count) { 'Nenhum evento publicado. A consulta teve limitações.' }
                    else { 'Nenhum evento encontrado para os filtros informados.' }
                    $details.Add($detail)
                    Write-ToolLog -Path $LogPath -Level INFO -Message "$($source.Key). $detail"
                }
                if ($TerminalProgress) { Assert-LogHarvestContinue }
            }
            catch [System.Management.Automation.PipelineStoppedException] { throw }
            catch [OperationCanceledException] {
                if (-not $file) { $state = 'Cancelada'; $progressState = $null; $details.Add('Exportação interrompida.') }
                throw
            }
            catch {
                $state = if ($file) { 'Parcial' } else { 'Falhou' }
                $progressState = if ($file) { 'Partial' } else { 'Failed' }
                $details.Add($_.Exception.Message)
                $errorsFound.Add("$($source.Nome): $($_.Exception.Message)")
                Write-ToolLog -Path $LogPath -Level ERROR -Message "$($_.Exception) | $($_.ScriptStackTrace)"
            }
            finally {
                if ($warnings.Count -and $state -in 'Completa','Sem resultados') {
                    $readable = $file -or @($channelResults | Where-Object Status -in 'Completa','Sem resultados','Parcial').Count -gt 0
                    $state = if ($readable) { 'Parcial' } else { 'Falhou' }
                    $progressState = if ($readable) { 'Partial' } else { 'Failed' }
                }
                foreach ($warning in $warnings) {
                    $allWarnings.Add([string]$warning)
                    $details.Add([string]$warning)
                    Write-ToolLog -Path $LogPath -Level WARN -Message ([string]$warning)
                }
                $history.Add([pscustomobject]@{
                    Source = "$($source.Nome) / $($Format.ToUpperInvariant())"
                    Status = $state; Details = $details.ToArray(); Files = @($file | Where-Object { $_ }); Channels = $channelResults
                })
                if ($progress -and $progressState) {
                    $count = if ($file) { $events.Count } else { 0 }
                    Update-LogHarvestProgress -Session $progress -Index $index -Phase $progressState -Count $count
                }
            }
        }
    }
    catch [OperationCanceledException] {
        $cancelled = $true
        for ($remaining = $history.Count; $remaining -lt $Sources.Count; $remaining++) {
            $history.Add([pscustomobject]@{
                Source = "$($Sources[$remaining].Nome) / $($Format.ToUpperInvariant())"
                Status = 'Não executada'; Details = @(); Files = @(); Channels = @()
            })
        }
    }
    finally { if ($progress) { Close-LogHarvestProgress -Session $progress } }

    [pscustomobject]@{
        Events = $eventCount
        Files = $files.ToArray()
        Errors = $errorsFound.ToArray()
        Warnings = $allWarnings.ToArray()
        Cancelled = $cancelled
        ExportHistory = $history.ToArray()
    }
}

Export-ModuleMember -Function Invoke-WindowsLogExport
