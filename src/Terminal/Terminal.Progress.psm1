Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'Terminal.Render.psm1')

function Assert-LogHarvestContinue {
    $goBack = $false
    try {
        if ([Console]::IsInputRedirected) { return }
        while ([Console]::KeyAvailable) {
            if ([Console]::ReadKey($true).KeyChar -in 'b','B') { $goBack = $true; break }
        }
    }
    catch [InvalidOperationException] { return }
    catch [IO.IOException] { return }
    if ($goBack) { throw [OperationCanceledException]::new('Retorno solicitado pelo teclado.') }
}

function New-LogHarvestProgress {
    <#
    .SYNOPSIS
    Inicializa o painel de progresso de uma extração.
    .PARAMETER Names
    Fontes que serão processadas, na ordem de extração.
    .PARAMETER Ascii
    Usa tema ASCII.
    .PARAMETER Unit
    Unidade da etapa e da contagem, logs ou etapas.
    .EXAMPLE
    New-LogHarvestProgress -Names Sistema,Aplicação
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][ValidateNotNullOrEmpty()][string[]]$Names,
        [switch]$Ascii,
        [ValidateSet('logs','etapas')][string]$Unit = 'logs'
    )

    $items = foreach ($name in $Names) { @{ Name = $name; Phase = 'Waiting'; Count = 0; DurationMs = $null; Total = $null } }
    $session = @{
        View = New-TerminalView -Ascii:$Ascii
        Timer = [Diagnostics.Stopwatch]::StartNew()
        Items = @($items)
        LastDraw = -500
        Unit = $Unit
        PreviousNativeProgress = $global:ProgressPreference
    }
    $global:ProgressPreference = 'SilentlyContinue'
    $session
}

function Format-LogHarvestBar {
    <#
    .SYNOPSIS
    Desenha uma barra numérica ou exibe total indeterminado.
    .PARAMETER Percent
    Progresso de zero a cem, ou -1 quando o total é desconhecido.
    .PARAMETER Unicode
    Usa blocos Unicode.
    .PARAMETER Width
    Colunas reservadas ao preenchimento da barra.
    .EXAMPLE
    Format-LogHarvestBar -Percent 63 -Unicode
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][ValidateRange(-1,100)][int]$Percent,
        [switch]$Unicode,
        [ValidateRange(28,55)][int]$Width = 28
    )

    $fill = '#'
    $track = '.'
    if ($Unicode) { $fill = '█'; $track = '░' }
    if ($Percent -lt 0) { return '[' + ($track * $Width) + ']   --' }
    $filled = [int][math]::Floor($Width * $Percent / 100)
    '[' + ($fill * $filled) + ($track * ($Width - $filled)) + ('] {0,3}%' -f $Percent)
}

function Update-LogHarvestProgress {
    <#
    .SYNOPSIS
    Atualiza a fase e as contagens do painel.
    .PARAMETER Session
    Estado do painel.
    .PARAMETER Index
    Índice base zero da fonte em andamento.
    .PARAMETER Phase
    Fase atual da fonte.
    .PARAMETER Count
    Eventos lidos até agora ou exportados ao concluir.
    .PARAMETER Detail
    Identificação do canal nativo em andamento.
    .PARAMETER SubPercent
    Percentual por subcanais quando a consulta retorna esse total.
    .EXAMPLE
    Update-LogHarvestProgress -Session $progress -Index 0 -Phase Reading -Count 240
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][hashtable]$Session,
        [Parameter(Mandatory)][ValidateRange(0,2147483647)][int]$Index,
        [Parameter(Mandatory)][ValidateSet('Starting','Reading','Exporting','Validating','Done','Partial','Empty','Failed')][string]$Phase,
        [ValidateRange(0,2147483647)][int]$Count,
        [string]$Detail,
        [ValidateRange(-1,100)][int]$SubPercent = -1,
        [Nullable[long]]$DurationMs,
        [Nullable[int]]$Total
    )

    $item = $Session.Items[$Index]
    $phaseChanged = $item.Phase -ne $Phase
    $validationFinished = $Phase -eq 'Validating' -and $Count -eq $Total -and $item.Count -ne $Count
    $item.Phase = $Phase
    $item.Count = $Count
    $item.DurationMs = $DurationMs
    $item.Total = $Total
    $view = $Session.View
    if (-not $phaseChanged -and -not $validationFinished -and $view.Interactive -and
        $Phase -in 'Reading','Validating' -and $Session.Timer.ElapsedMilliseconds - $Session.LastDraw -lt 450) { return }
    if (-not $view.Interactive -and $Phase -in 'Reading','Exporting','Validating') { return }
    Update-TerminalViewSize -View $view
    $width = $view.ContentWidth
    $barWidth = 28 + [int][math]::Floor(($width - 62) / 2)
    $nameWidth = [math]::Min(43,30 + [int][math]::Floor(($width - 62) / 4))
    $elapsed = $Session.Timer.Elapsed

    $Session.LastDraw = $Session.Timer.ElapsedMilliseconds
    $total = $Session.Items.Count
    $terminalPhases = 'Done','Partial','Empty','Failed'
    $completed = @($Session.Items | Where-Object { $_.Phase -in $terminalPhases }).Count
    $unitFraction = 0
    if ($Phase -in $terminalPhases) { $SubPercent = 100 }
    elseif ($SubPercent -gt 0) { $unitFraction = $SubPercent / 100 }
    $general = [int][math]::Floor(100 * ($completed + $unitFraction) / $total)
    $remaining = '—'
    if (-not $view.Unicode) { $remaining = '--' }
    if ($completed -gt 0) {
        $seconds = $elapsed.TotalSeconds * ($total - $completed) / $completed
        $remaining = '~' + ([timespan]::FromSeconds($seconds)).ToString('mm\:ss')
    }
    $lead = '>'
    if ($view.Unicode) { $lead = '▶' }
    $countLabel = 'eventos'
    $activity = 'Extraindo'
    if ($Session.Unit -eq 'etapas') { $countLabel = 'itens'; $activity = 'Coletando' }
    $header = "$lead $activity $($Index + 1) de $total $($Session.Unit) · $($item.Name)"
    if ($Detail -and $Detail -ne $item.Name) { $header += " / $Detail" }

    $culture = [cultureinfo]::GetCultureInfo('pt-BR')
    $displayCount = $Count.ToString('N0',$culture)
    $lines = @(
        @{ Text = (Format-TerminalText $header -Width ($width + 4)); Color = 'Cyan' }
        ''
        'Geral  ' + (Format-LogHarvestBar -Percent $general -Unicode:$view.Unicode -Width $barWidth)
        'Atual  ' + (Format-LogHarvestBar -Percent $SubPercent -Unicode:$view.Unicode -Width $barWidth) + "   $displayCount $countLabel"
        ''
        $first = [math]::Max(0,$Index - 3)
        $last = [math]::Min($total,$first + 7)
        for ($row = $first; $row -lt $last; $row++) {
            $entry = $Session.Items[$row]
            $color = 'DarkGray'
            $mark = '.'
            $status = 'aguardando'
            switch ($entry.Phase) {
                'Done' {
                    $mark = '+'
                    if ($view.Unicode) { $mark = '✔' }
                    $status = $entry.Count.ToString('N0',$culture) + (' ' + $countLabel)
                    $color = 'Green'
                }
                'Partial' { $mark = '!'; $status = "parcial ($($entry.Count.ToString('N0',$culture)) $countLabel)"; $color = 'Yellow' }
                'Empty' { $mark = '-'; $status = 'sem resultados'; $color = 'Gray' }
                'Failed' { $mark = '!'; $status = 'falhou'; $color = 'Yellow' }
                'Exporting' { $mark = $lead; $status = 'exportando'; $color = 'Cyan' }
                'Reading' { $mark = $lead; $status = "$($entry.Count.ToString('N0',$culture)) eventos lidos"; $color = 'Cyan' }
                'Validating' { $mark = $lead; $status = "$($entry.Count.ToString('N0',$culture))/$($entry.Total.ToString('N0',$culture)) IDs conferidos"; $color = 'Cyan' }
                'Starting' { $mark = $lead; $status = 'em andamento'; $color = 'Cyan' }
            }
            if ($null -ne $entry.DurationMs) { $status += " / $($entry.DurationMs) ms" }
            $label = Format-TerminalText $entry.Name -Width $nameWidth
            @{ Text = "$mark $label ... $status"; Color = $color }
        }
        ''
        $hint = "Decorrido $($elapsed.ToString('mm\:ss')) · Restante $remaining"
        if ($view.Interactive) { $hint += ' · [B] Voltar' }
        $hint
    )
    Write-TerminalScreen -View $view -Lines $lines
}

function Close-LogHarvestProgress {
    <#
    .SYNOPSIS
    Encerra o relógio do painel e restaura o cursor.
    .PARAMETER Session
    Estado do painel.
    .EXAMPLE
    Close-LogHarvestProgress -Session $progress
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][hashtable]$Session)

    try {
        $Session.Timer.Stop()
        Close-TerminalView -View $Session.View
    }
    finally { $global:ProgressPreference = $Session.PreviousNativeProgress }
}

Export-ModuleMember -Function New-LogHarvestProgress,Update-LogHarvestProgress,Close-LogHarvestProgress,Assert-LogHarvestContinue
