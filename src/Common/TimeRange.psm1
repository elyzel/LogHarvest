Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$script:BrazilianCulture = [cultureinfo]::GetCultureInfo('pt-BR')

function Get-PeriodOption {
    <#
    .SYNOPSIS
    Retorna as opções de período usadas pelo menu.
    .EXAMPLE
    Get-PeriodOption
    #>
    [CmdletBinding()]
    param()

    $labels = [ordered]@{
        LastHour = 'Última hora'
        Last6Hours = 'Últimas 6 horas'
        Last24Hours = 'Últimas 24 horas'
        Today = 'Hoje'
        Yesterday = 'Ontem'
        Last7Days = 'Últimos 7 dias'
        Last30Days = 'Últimos 30 dias'
        Last90Days = 'Últimos 90 dias'
        Custom = 'Personalizado'
    }
    foreach ($key in $labels.Keys) {
        @{ Label = $labels[$key]; Value = $key; Available = $true; Detail = '' }
    }
}

function Get-TimeRange {
    <#
    .SYNOPSIS
    Calcula e valida um intervalo de datas locais.
    .PARAMETER Period
    Preset de período ou Custom para fornecer datas.
    .PARAMETER Start
    Data e hora do início do intervalo personalizado.
    .PARAMETER End
    Data e hora do fim do intervalo personalizado.
    .PARAMETER Interactive
    Solicita as datas ausentes e permite corrigir entradas inválidas.
    .EXAMPLE
    Get-TimeRange -Period Yesterday
    .EXAMPLE
    Get-TimeRange -Period Custom -Interactive
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [ValidateSet('LastHour', 'Last6Hours', 'Last24Hours', 'Today', 'Yesterday', 'Last7Days', 'Last30Days', 'Last90Days', 'Custom')]
        [string]$Period,
        [datetime]$Start,
        [datetime]$End,
        [switch]$Interactive,
        [ref]$Navigation,
        [psobject]$PreviousRange
    )

    $now = Get-Date
    if ($Period -ne 'Custom') {
        $End = $now
        switch ($Period) {
            'LastHour'    { $Start = $now.AddHours(-1) }
            'Last6Hours'  { $Start = $now.AddHours(-6) }
            'Last24Hours' { $Start = $now.AddHours(-24) }
            'Today'       { $Start = $now.Date }
            'Yesterday'   { $Start = $now.Date.AddDays(-1); $End = $now.Date.AddTicks(-1) }
            'Last7Days'   { $Start = $now.AddDays(-7) }
            'Last30Days'  { $Start = $now.AddDays(-30) }
            'Last90Days'  { $Start = $now.AddDays(-90) }
        }
        return [pscustomobject]@{ Start = $Start; End = $End }
    }

    $hasStart = $PSBoundParameters.ContainsKey('Start')
    $hasEnd = $PSBoundParameters.ContainsKey('End')
    $fixedStart = $hasStart
    if ((-not $hasStart -or -not $hasEnd) -and -not $Interactive) {
        throw [ArgumentException]::new('O período personalizado exige -Start e -End.')
    }

    $previousStart = $null
    $previousEnd = $null
    if ($PreviousRange) {
        $previousStart = $PreviousRange.Start
        $previousEnd = $PreviousRange.End
        if (-not $hasStart -and -not $hasEnd) { $Start = $previousStart; $hasStart = $true }
    }
    while ($true) {
        if (-not $hasStart) {
            $prompt = 'Início (dd/MM/yyyy HH:mm, [B] Voltar, [S] Sair)'
            if ($previousStart) { $prompt += " [Enter] Manter: $($previousStart.ToString('dd/MM/yyyy HH:mm'))" }
            $startText = Read-Host $prompt
            if (($null -eq $startText) -or ($startText.Trim() -eq 'S')) { return }
            if ($startText.Trim() -eq 'B') {
                if ($Navigation) { $Navigation.Value = 'Back' }
                return
            }
            try {
                if (-not $startText.Trim() -and $previousStart) { $Start = $previousStart }
                else { $Start = [datetime]::ParseExact($startText.Trim(), 'dd/MM/yyyy HH:mm', $script:BrazilianCulture) }
                $previousStart = $Start
                $hasStart = $true
            }
            catch [FormatException] {
                Write-Host 'Data inicial inválida. Use dd/MM/yyyy HH:mm.' -ForegroundColor Yellow
                continue
            }
        }
        if (-not $hasEnd) {
            $prompt = 'Fim (dd/MM/yyyy HH:mm, [B] Voltar, [S] Sair)'
            if ($previousEnd) { $prompt += " [Enter] Manter: $($previousEnd.ToString('dd/MM/yyyy HH:mm'))" }
            $endText = Read-Host $prompt
            if (($null -eq $endText) -or ($endText.Trim() -eq 'S')) { return }
            if ($endText.Trim() -eq 'B') {
                if ($fixedStart) {
                    if ($Navigation) { $Navigation.Value = 'Back' }
                    return
                }
                $hasStart = $false
                continue
            }
            try {
                if (-not $endText.Trim() -and $previousEnd) { $End = $previousEnd }
                else { $End = [datetime]::ParseExact($endText.Trim(), 'dd/MM/yyyy HH:mm', $script:BrazilianCulture) }
                $previousEnd = $End
                $hasEnd = $true
            }
            catch [FormatException] {
                Write-Host 'Data final inválida. Use dd/MM/yyyy HH:mm.' -ForegroundColor Yellow
                continue
            }
        }

        if ($Start.Kind -eq [DateTimeKind]::Utc) { $Start = $Start.ToLocalTime() }
        if ($End.Kind -eq [DateTimeKind]::Utc) { $End = $End.ToLocalTime() }
        $validation = $null
        if ($Start -ge $End) { $validation = 'A data inicial deve ser anterior à data final.' }
        elseif ($Start.Year -lt 1601) { $validation = 'A data inicial deve ser de 1601 em diante.' }
        elseif ($End -gt (Get-Date)) { $validation = 'A data final não pode estar no futuro.' }
        if (-not $validation) { return [pscustomobject]@{ Start = $Start; End = $End } }
        if (-not $Interactive) { throw [ArgumentException]::new($validation) }
        Write-Host $validation -ForegroundColor Yellow
        $hasStart = $false
        $hasEnd = $false
        $fixedStart = $false
    }
}

Export-ModuleMember -Function Get-PeriodOption, Get-TimeRange
