Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function New-TerminalView {
    <#
    .SYNOPSIS
    Detecta se o terminal permite interação e redesenho.
    .PARAMETER Ascii
    Usa caracteres ASCII mesmo em um terminal interativo.
    .EXAMPLE
    New-TerminalView -Ascii
    #>
    [CmdletBinding()]
    param([switch]$Ascii)

    $interactive = $false
    $height = 0
    try {
        if ($Host.Name -eq 'ConsoleHost' -and -not [Console]::IsInputRedirected -and -not [Console]::IsOutputRedirected) {
            $height = [Console]::WindowHeight
            $interactive = [Console]::WindowWidth -ge 68 -and $height -ge 22
        }
    }
    catch { Write-Verbose 'O host não disponibiliza a geometria do console.' }

    @{
        Interactive = $interactive
        Unicode = $interactive -and -not $Ascii
        Height = $height
        Lines = 0
        Cursor = $null
    }
}

function Close-TerminalView {
    <#
    .SYNOPSIS
    Restaura a visibilidade do cursor após desenhar uma tela.
    .PARAMETER View
    Estado do terminal criado por New-TerminalView.
    .EXAMPLE
    Close-TerminalView -View $view
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][hashtable]$View)

    if ($null -ne $View.Cursor) {
        try { [Console]::CursorVisible = $View.Cursor }
        catch { Write-Verbose 'Não foi possível restaurar o cursor do host.' }
        $View.Cursor = $null
    }
}

function Write-TerminalScreen {
    <#
    .SYNOPSIS
    Exibe linhas coloridas e redesenha a tela no console interativo.
    .PARAMETER View
    Estado do console.
    .PARAMETER Lines
    Linhas de texto ou mapas com Text, Color e Background.
    .EXAMPLE
    Write-TerminalScreen -View $view -Lines @('LogHarvest')
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][hashtable]$View,
        [Parameter(Mandatory)][object[]]$Lines
    )

    if ($View.Interactive) {
        try {
            if ([Console]::WindowWidth -lt 68 -or [Console]::WindowHeight -lt 22) {
                Close-TerminalView -View $View
                $View.Interactive = $false
                $View.Unicode = $false
            }
            else {
                if ($View.Lines -eq 0) {
                    [Console]::Clear()
                    try {
                        $View.Cursor = [Console]::CursorVisible
                        [Console]::CursorVisible = $false
                    }
                    catch { Write-Verbose 'O host não permite ocultar o cursor.' }
                }
                [Console]::SetCursorPosition(0,0)
            }
        }
        catch {
            Close-TerminalView -View $View
            $View.Interactive = $false
            $View.Unicode = $false
        }
    }

    for ($index = 0; $index -lt $Lines.Count; $index++) {
        $line = $Lines[$index]
        $settings = @{}
        if ($line -is [string]) { $value = $line }
        else {
            $value = $line.Text
            if ($line.ContainsKey('Color')) { $settings.ForegroundColor = $line.Color }
            if ($line.ContainsKey('Background')) { $settings.BackgroundColor = $line.Background }
        }
        if ($View.Interactive -and -not $settings.ContainsKey('BackgroundColor')) {
            $value = $value.PadRight(66)
        }
        if ($line -is [hashtable] -and $line.ContainsKey('Prefix')) {
            Write-Host $line.Prefix -ForegroundColor Cyan -NoNewline
            Write-Host $value @settings -NoNewline
            Write-Host $line.Suffix -ForegroundColor Cyan
        }
        else { Write-Host $value @settings }
    }
    if ($View.Interactive) {
        for ($index = $Lines.Count; $index -lt $View.Lines; $index++) { Write-Host (' ' * 66) }
        try { [Console]::SetCursorPosition(0,$Lines.Count) }
        catch { Write-Verbose 'O terminal foi redimensionado durante o desenho.' }
    }
    $View.Lines = $Lines.Count
}

function Format-TerminalText {
    <#
    .SYNOPSIS
    Ajusta um texto à largura útil da moldura.
    .PARAMETER Text
    Texto a apresentar.
    .PARAMETER Width
    Largura em caracteres.
    .PARAMETER Center
    Centraliza o texto.
    .EXAMPLE
    Format-TerminalText -Text 'Iniciar' -Width 60 -Center
    #>
    [CmdletBinding()]
    param(
        [AllowEmptyString()][string]$Text,
        [ValidateRange(4,120)][int]$Width = 62,
        [switch]$Center
    )

    $clean = $Text -replace '[\x00-\x1f\x7f]', ' '
    if ($clean.Length -gt $Width) { $clean = $clean.Substring(0,$Width - 3) + '...' }
    if ($Center) { $clean = $clean.PadLeft($clean.Length + [int][math]::Floor(($Width - $clean.Length) / 2)) }
    $clean.PadRight($Width)
}

function Show-LogHarvestWelcomeFrame {
    <#
    .SYNOPSIS
    Renderiza a abertura do LogHarvest.
    .PARAMETER View
    Estado do console.
    .PARAMETER SystemName
    Nome do sistema operacional.
    .PARAMETER Privilege
    Privilégio atual.
    .PARAMETER Help
    Mostra as teclas da tela inicial.
    .EXAMPLE
    Show-LogHarvestWelcomeFrame -View $view -SystemName Ubuntu -Privilege root
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][hashtable]$View,
        [Parameter(Mandatory)][string]$SystemName,
        [Parameter(Mandatory)][string]$Privilege,
        [switch]$Help
    )

    $width = 62
    $side = '|'
    $top = '+' + ('=' * $width) + '+'
    $bottom = $top
    $logo = @('LOGHARVEST')
    $play = '>'
    $check = ''
    $innerSide = '|'
    $innerHead = '+- AMBIENTE ' + ('-' * 47) + '+'
    $innerFoot = '+' + ('-' * 58) + '+'
    if ($View.Unicode) {
        $side = '║'
        $top = '╔' + ('═' * $width) + '╗'
        $bottom = '╚' + ('═' * $width) + '╝'
        $innerSide = '│'
        $innerHead = '┌─ AMBIENTE ' + ('─' * 47) + '┐'
        $innerFoot = '└' + ('─' * 58) + '┘'
        $logo = @(
            '╦  ╔═╗╔═╗╦ ╦╔═╗╦═╗╦  ╦╔═╗╔═╗╔╦╗'
            '║  ║ ║║ ╦╠═╣╠═╣╠╦╝╚╗╔╝║╣ ╚═╗ ║'
            '╩═╝╚═╝╚═╝╩ ╩╩ ╩╩╚═ ╚╝ ╚═╝╚═╝ ╩'
        )
        $play = '▶'
        if ($Privilege -in 'Administrador','root') { $check = ' ✔' }
    }

    $logoWidth = ($logo | Measure-Object -Property Length -Maximum).Maximum
    $blank = $side + (' ' * $width) + $side
    $lines = @(
        @{ Text = $top; Color = 'Cyan' }
        $blank
        foreach ($row in $logo) { @{ Text = $side + (Format-TerminalText ($row.PadRight($logoWidth)) -Center) + $side; Color = 'Cyan' } }
        $blank
        $side + (Format-TerminalText 'Extração e Análise de Logs · Windows & Ubuntu' -Center) + $side
        $side + (Format-TerminalText 'v1.0 · modo somente leitura' -Center) + $side
        $blank
        $side + ' ' + $innerHead + ' ' + $side
        foreach ($row in @(
            "Host      : $([Environment]::MachineName)"
            "Sistema   : $SystemName"
            "PowerShell: $($PSVersionTable.PSVersion)"
            "Privilégio: $Privilege$check"
        )) {
            $side + ' ' + $innerSide + (Format-TerminalText (" " + $row) -Width 58) + $innerSide + ' ' + $side
        }
        $side + ' ' + $innerFoot + ' ' + $side
        $blank
        $label = "   $play  INICIAR EXTRAÇÃO   "
        $left = [int][math]::Floor(($width - $label.Length) / 2)
        # A inversão é aplicada somente ao botão e seu contorno.
        @{
            Text = $label
            Prefix = $side + (' ' * $left)
            Suffix = (' ' * ($width - $left - $label.Length)) + $side
            Color = 'Black'; Background = 'Cyan'
        }
        $blank
        if ($Help) {
            $side + (Format-TerminalText '[Enter] Avançar para o modo · [Esc] Fechar a ajuda' -Center) + $side
        }
        else {
            $keys = '[Enter] Iniciar    [?] Ajuda    [Esc] Sair'
            if (-not $View.Interactive) { $keys = '[Enter] Iniciar    [?] Ajuda    [S] Sair' }
            $side + (Format-TerminalText $keys -Center) + $side
        }
        @{ Text = $bottom; Color = 'Cyan' }
    )
    Write-TerminalScreen -View $View -Lines $lines
}

function Show-LogHarvestSelectionFrame {
    <#
    .SYNOPSIS
    Desenha a seleção de canais e o estado das marcas.
    .PARAMETER View
    Estado do console.
    .PARAMETER Options
    Fontes com Label, Channel, Available e Badge.
    .PARAMETER Marked
    Mapa dos índices marcados.
    .PARAMETER Focus
    Índice da linha com foco.
    .PARAMETER Offset
    Índice da primeira linha visível.
    .PARAMETER PageSize
    Número de itens visíveis.
    .PARAMETER Message
    Retorno de validação.
    .EXAMPLE
    Show-LogHarvestSelectionFrame -View $view -Options $sources -Marked @{} -Focus 0 -Offset 0 -PageSize 6
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][hashtable]$View,
        [Parameter(Mandatory)][object[]]$Options,
        [Parameter(Mandatory)][hashtable]$Marked,
        [int]$Focus,
        [int]$Offset,
        [ValidateRange(1,2147483647)][int]$PageSize = 6,
        [string]$Message
    )

    $side = '|'
    $top = '+' + ('=' * 62) + '+'
    $divider = $top
    $bottom = $top
    $step = '[x] SO [x] Modo [>] Logs [ ] Período [ ] Formato [ ] Saída'
    $hint = '[↑↓] Mover [Espaço] Marcar [A] Todos [N] Nenhum [B] Voltar'
    if ($View.Unicode) {
        $side = '║'
        $top = '╔' + ('═' * 62) + '╗'
        $divider = '╠' + ('═' * 62) + '╣'
        $bottom = '╚' + ('═' * 62) + '╝'
        $step = '[✔] SO [✔] Modo [▶] Logs [ ] Período [ ] Formato [ ] Saída'
    }
    elseif ($View.Interactive) {
        $hint = '[Setas] Mover [Espaço] Marcar [A] Todos [N] Nenhum [B] Voltar'
    }
    else {
        $hint = '[Nº] Marcar [A] Todos [N] Nenhum [Enter] Confirmar [B] Voltar'
    }

    $last = [math]::Min($Options.Count,$Offset + $PageSize)
    $lines = @(
        @{ Text = $top; Color = 'Cyan' }
        $title = ' LogHarvest > Extração Específica                 Passo 3/7'
        if ($View.Unicode) { $title = $title.Replace(' > ',' › ') }
        $side + (Format-TerminalText $title) + $side
        $divider
        $side + (Format-TerminalText (" " + $step)) + $side
        $side + (Format-TerminalText ' Selecione os logs a extrair') + $side
        for ($index = $Offset; $index -lt $last; $index++) {
            $option = $Options[$index]
            $marker = ' '
            if ($Marked.ContainsKey($index)) { $marker = 'x' }
            $pointer = ' '
            $color = 'Gray'
            if ($View.Interactive -and $index -eq $Focus) {
                $pointer = '>'
                if ($View.Unicode) { $pointer = '›' }
                $color = 'Cyan'
            }
            if (-not $option.Available) { $color = 'DarkGray' }
            $details = $option.Channel
            if ($option.Badge) { $details = $option.Badge }
            if ($View.Unicode -and $option.Badge -eq '[admin]') { $details = '🔒 requer admin' }
            $prefix = (' {0,2}. [{1}] ' -f ($index + 1),$marker)
            if ($View.Interactive) { $prefix = " $pointer [$marker] " }
            $label = Format-TerminalText $option.Label -Width 30
            @{ Text = $side + (Format-TerminalText ($prefix + $label + ' ' + $details)) + $side; Color = $color }
        }
        $position = ''
        if ($PageSize -lt $Options.Count) { $position = " · itens $($Offset + 1)–$last" }
        $side + (Format-TerminalText (" Marcados: $($Marked.Count) de $($Options.Count)$position")) + $side
        $buttonText = '[Enter] CONFIRMAR SELEÇÃO'
        if ($View.Unicode) { $buttonText = '✔  CONFIRMAR SELEÇÃO' }
        if ($Marked.Count -eq 0) {
            @{ Text = $side + (Format-TerminalText $buttonText -Center) + $side; Color = 'DarkGray' }
        }
        else {
            $button = '   ' + $buttonText + '   '
            $left = [int][math]::Floor((62 - $button.Length) / 2)
            @{ Text = $button; Prefix = $side + (' ' * $left); Suffix = (' ' * (62 - $left - $button.Length)) + $side;
                Color = 'Black'; Background = 'Cyan' }
        }
        if ($Message) { @{ Text = $side + (Format-TerminalText (" " + $Message)) + $side; Color = 'Yellow' } }
        $divider
        $side + (Format-TerminalText $hint -Center) + $side
        @{ Text = $bottom; Color = 'Cyan' }
    )
    Write-TerminalScreen -View $View -Lines $lines
}

Export-ModuleMember -Function New-TerminalView,Close-TerminalView,Write-TerminalScreen,Format-TerminalText,Show-LogHarvestWelcomeFrame,Show-LogHarvestSelectionFrame
