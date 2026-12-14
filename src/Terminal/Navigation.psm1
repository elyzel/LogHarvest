Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

Import-Module (Join-Path $PSScriptRoot 'Terminal.Input.psm1')
Import-Module (Join-Path $PSScriptRoot '../Common/TimeRange.psm1')

function Read-LogHarvestDecision {
    param([Parameter(Mandatory)][string]$Prompt)

    while ($true) {
        $answer = Read-Host "$Prompt [S] Sim  [N] Não  [B] Voltar"
        if ($null -eq $answer) { return 'Quit' }
        switch ($answer.Trim()) {
            'S' { return 'Yes' }
            'N' { return 'No' }
            'B' { return 'Back' }
            default { Write-Host 'Responda S, N ou B.' -ForegroundColor Yellow }
        }
    }
}

function Read-LogHarvestField {
    param(
        [Parameter(Mandatory)][string]$Prompt,
        [string]$Current,
        [string]$Pattern = '^.+$',
        [string]$InvalidMessage = 'Preencha o campo para continuar.',
        [switch]$Optional
    )

    while ($true) {
        $label = "$Prompt ([B] Voltar)"
        if ($Current -and $Optional) { $label += " Valor atual: $Current. [Enter] Limpar" }
        elseif ($Current) { $label += " [Enter] Manter: $Current" }
        $answer = Read-Host $label
        if ($null -eq $answer) { return @{ Action = 'Quit' } }
        $value = $answer.Trim()
        if ($value -eq 'B') { return @{ Action = 'Back' } }
        if (-not $value -and -not $Optional) { $value = $Current }
        if (($Optional -and -not $value) -or ($value -match $Pattern)) {
            return @{ Action = 'Next'; Value = $value }
        }
        Write-Host $InvalidMessage -ForegroundColor Yellow
    }
}

function Read-LogHarvestPeriod {
    param(
        [Parameter(Mandatory)][string]$Title,
        [string]$Current,
        [hashtable]$Dates = @{},
        [psobject]$PreviousRange,
        [switch]$Fixed,
        [switch]$Ascii
    )

    $period = $Current
    $resumeDates = $period -eq 'Custom' -and $null -ne $PreviousRange
    do {
        if (-not $Fixed -and -not $resumeDates) {
            $period = Read-LogHarvestChoice -Title $Title -Options @(Get-PeriodOption) -Selected $period -Ascii:$Ascii
            if (-not $period) { return @{ Action = 'Quit' } }
            if ($period -eq 'Back') { return @{ Action = 'Back' } }
        }
        $action = 'Quit'
        $dateState = if ($resumeDates) { $PreviousRange }
        $resumeDates = $false
        $range = Get-TimeRange -Period $period @Dates -Interactive -Navigation ([ref]$action) -PreviousRange $dateState
        if ($range) { return @{ Action = 'Next'; Period = $period; Range = $range } }
    } while ($action -eq 'Back' -and -not $Fixed)

    return @{ Action = $action }
}

function Format-LogHarvestExportHistory {
    param([string]$Status, [object[]]$History)

    if (-not $History.Count) { return }
    $labels = [ordered]@{
        'Falhou' = 'falha','falhas'
        'Parcial' = 'parcial','parciais'
        'Completa' = 'completa','completas'
        'Sem resultados' = 'sem resultados','sem resultados'
        'Ignorada' = 'ignorada','ignoradas'
        'Cancelada' = 'cancelada','canceladas'
        'Não executada' = 'não executada','não executadas'
    }
    ''
    "EXPORTAÇÃO $($Status.ToUpperInvariant())"
    $counts = foreach ($state in $labels.Keys) {
        $count = @($History | Where-Object Status -eq $state).Count
        if ($count -or $state -in 'Falhou','Parcial','Completa','Sem resultados') {
            $singular, $plural = $labels[$state]
            $label = if ($count -eq 1) { $singular } else { $plural }
            "$count $label"
        }
    }
    $counts -join ' | '

    foreach ($state in $labels.Keys) {
        $entries = @($History | Where-Object Status -eq $state)
        if (-not $entries.Count) { continue }
        ''
        $state.ToUpperInvariant()
        foreach ($entry in $entries) {
            "  $($entry.Source)"
            foreach ($detail in $entry.Details) {
                if ($detail) { "    $($detail -replace '[\r\n]+', ' ')" }
            }
            foreach ($file in $entry.Files) { "    Arquivo  $file" }
        }
    }
}

function Read-LogHarvestCompletion {
    param(
        [string[]]$Summary,
        [string]$Directory,
        [string]$FolderPrompt = 'Abrir a pasta de destino?'
    )

    $openFolder = [bool]$Directory
    while ($true) {
        if ($openFolder) {
            $answer = Read-LogHarvestDecision -Prompt $FolderPrompt
            if ($answer -eq 'Quit') { return $false }
            if ($answer -eq 'Back') {
                foreach ($line in $Summary) { Write-Host $line }
                continue
            }
            if ($answer -eq 'Yes') {
                try {
                    if ([Environment]::OSVersion.Platform -eq [PlatformID]::Win32NT) {
                        Invoke-Item -LiteralPath $Directory -ErrorAction Stop | Out-Host
                    }
                    else {
                        $opener = Get-Command xdg-open -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
                        if ($opener) { & $opener.Source $Directory | Out-Host }
                    }
                }
                catch [System.Management.Automation.PipelineStoppedException] { throw }
                catch { Write-Warning "Não foi possível abrir a pasta. $($_.Exception.Message)" }
            }
        }
        $answer = Read-LogHarvestDecision -Prompt 'Voltar ao menu inicial?'
        if ($answer -ne 'Back') { return $answer -eq 'Yes' }
        if (-not $openFolder) {
            foreach ($line in $Summary) { Write-Host $line }
        }
    }
}

Export-ModuleMember -Function Read-LogHarvestDecision, Read-LogHarvestField, Read-LogHarvestPeriod, Read-LogHarvestCompletion, Format-LogHarvestExportHistory
