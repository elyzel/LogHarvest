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
    $columns = 0
    try {
        if ($Host.Name -eq 'ConsoleHost' -and -not [Console]::IsInputRedirected -and -not [Console]::IsOutputRedirected) {
            $height = [Console]::WindowHeight
            $columns = [Console]::WindowWidth
            $interactive = $columns -ge 68 -and $height -ge 22
        }
    }
    catch { Write-Verbose 'O host não disponibiliza a geometria do console.' }

    $width = 62
    if ($interactive) { $width = [math]::Min(116,$columns - 6) }
    @{
        ContentWidth = $width
        PreviousWidth = 0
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

function Update-TerminalViewSize {
    <#
    .SYNOPSIS
    Atualiza a largura útil da interface antes de redesenhar.
    .PARAMETER View
    Estado do console.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][hashtable]$View)

    if (-not $View.Interactive) { return }
    try {
        $columns = [Console]::WindowWidth
        $View.Height = [Console]::WindowHeight
        if ($columns -ge 68 -and $View.Height -ge 22) {
            $View.ContentWidth = [math]::Min(116,$columns - 6)
            return
        }
    }
    catch { Write-Verbose 'Não foi possível medir o terminal durante o redesenho.' }

    Close-TerminalView -View $View
    $View.Interactive = $false
    $View.Unicode = $false
    $View.ContentWidth = 62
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
                if ($View.PreviousWidth -ne $View.ContentWidth) {
                    [Console]::Clear()
                    $View.Lines = 0
                    $View.PreviousWidth = $View.ContentWidth
                }
                if ($null -eq $View.Cursor) {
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
            $value = $value.PadRight($View.ContentWidth + 4)
        }
        if ($line -is [hashtable] -and $line.ContainsKey('Prefix')) {
            Write-Host $line.Prefix -ForegroundColor Cyan -NoNewline
            Write-Host $value @settings -NoNewline
            Write-Host $line.Suffix -ForegroundColor Cyan
        }
        else { Write-Host $value @settings }
    }
    if ($View.Interactive) {
        for ($index = $Lines.Count; $index -lt $View.Lines; $index++) { Write-Host (' ' * ($View.ContentWidth + 4)) }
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

    Update-TerminalViewSize -View $View
    $width = $View.ContentWidth
    $innerWidth = $width - 4
    $side = '|'
    $top = '+' + ('=' * $width) + '+'
    $bottom = $top
    $logo = @('LOGHARVEST')
    $play = '>'
    $check = ''
    $innerSide = '|'
    $innerHead = '+- AMBIENTE ' + ('-' * ($innerWidth - 11)) + '+'
    $innerFoot = '+' + ('-' * $innerWidth) + '+'
    if ($View.Unicode) {
        $side = '║'
        $top = '╔' + ('═' * $width) + '╗'
        $bottom = '╚' + ('═' * $width) + '╝'
        $innerSide = '│'
        $innerHead = '┌─ AMBIENTE ' + ('─' * ($innerWidth - 11)) + '┐'
        $innerFoot = '└' + ('─' * $innerWidth) + '┘'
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
        foreach ($row in $logo) { @{ Text = $side + (Format-TerminalText ($row.PadRight($logoWidth)) -Width $width -Center) + $side; Color = 'Cyan' } }
        $blank
        $side + (Format-TerminalText 'Extração e Análise de Logs · Windows & Ubuntu' -Width $width -Center) + $side
        $side + (Format-TerminalText 'v1.0 · modo somente leitura' -Width $width -Center) + $side
        $blank
        $side + ' ' + $innerHead + ' ' + $side
        foreach ($row in @(
            "Host      : $([Environment]::MachineName)"
            "Sistema   : $SystemName"
            "PowerShell: $($PSVersionTable.PSVersion)"
            "Privilégio: $Privilege$check"
        )) {
            $side + ' ' + $innerSide + (Format-TerminalText (" " + $row) -Width $innerWidth) + $innerSide + ' ' + $side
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
            $side + (Format-TerminalText '[Enter] Avançar para o modo · [Esc] Fechar a ajuda' -Width $width -Center) + $side
        }
        else {
            $keys = '[Enter] Iniciar    [?] Ajuda    [Esc] Sair'
            if (-not $View.Interactive) { $keys = '[Enter] Iniciar    [?] Ajuda    [S] Sair' }
            $side + (Format-TerminalText $keys -Width $width -Center) + $side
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

    Update-TerminalViewSize -View $View
    $width = $View.ContentWidth
    $nameWidth = [math]::Min(43,30 + [int][math]::Floor([math]::Max(0,$width - 92) / 2))
    $side = '|'
    $top = '+' + ('=' * $width) + '+'
    $divider = $top
    $bottom = $top
    $step = '[x] SO [x] Modo [>] Logs [ ] Período [ ] Formato [ ] Saída'
    $hint = '[↑↓] Mover [Espaço] Marcar [A] Todos [N] Nenhum [B] Voltar'
    if ($View.Unicode) {
        $side = '║'
        $top = '╔' + ('═' * $width) + '╗'
        $divider = '╠' + ('═' * $width) + '╣'
        $bottom = '╚' + ('═' * $width) + '╝'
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
        $side + (Format-TerminalText $title -Width $width) + $side
        $divider
        $side + (Format-TerminalText (" " + $step) -Width $width) + $side
        $side + (Format-TerminalText ' Selecione os logs a extrair' -Width $width) + $side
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
            $label = Format-TerminalText $option.Label -Width $nameWidth
            @{ Text = $side + (Format-TerminalText ($prefix + $label + ' ' + $details) -Width $width) + $side; Color = $color }
        }
        $position = ''
        if ($PageSize -lt $Options.Count) { $position = " · itens $($Offset + 1)–$last" }
        $side + (Format-TerminalText (" Marcados: $($Marked.Count) de $($Options.Count)$position") -Width $width) + $side
        $buttonText = '[Enter] CONFIRMAR SELEÇÃO'
        if ($View.Unicode) { $buttonText = '✔  CONFIRMAR SELEÇÃO' }
        if ($Marked.Count -eq 0) {
            @{ Text = $side + (Format-TerminalText $buttonText -Width $width -Center) + $side; Color = 'DarkGray' }
        }
        else {
            $button = '   ' + $buttonText + '   '
            $left = [int][math]::Floor(($width - $button.Length) / 2)
            @{ Text = $button; Prefix = $side + (' ' * $left); Suffix = (' ' * ($width - $left - $button.Length)) + $side;
                Color = 'Black'; Background = 'Cyan' }
        }
        if ($Message) { @{ Text = $side + (Format-TerminalText (" " + $Message) -Width $width) + $side; Color = 'Yellow' } }
        $divider
        $side + (Format-TerminalText $hint -Width $width -Center) + $side
        @{ Text = $bottom; Color = 'Cyan' }
    )
    Write-TerminalScreen -View $View -Lines $lines
}

function Show-LogHarvestChoiceFrame {
    <#
    .SYNOPSIS
    Desenha um menu de escolha única no terminal.
    .PARAMETER View
    Estado do console.
    .PARAMETER Title
    Título da etapa.
    .PARAMETER Options
    Opções com Label, Detail e Available.
    .PARAMETER Focus
    Índice da opção com foco.
    .PARAMETER Message
    Retorno de validação.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][hashtable]$View,
        [Parameter(Mandatory)][string]$Title,
        [Parameter(Mandatory)][object[]]$Options,
        [int]$Focus,
        [string]$Message
    )

    Update-TerminalViewSize -View $View
    $width = $View.ContentWidth
    $edge = '|'
    $top = '+' + ('=' * $width) + '+'
    $divider = $top
    $bottom = $top
    $pointer = '>'
    if ($View.Unicode) {
        $edge = '║'
        $top = '╔' + ('═' * $width) + '╗'
        $divider = '╠' + ('═' * $width) + '╣'
        $bottom = '╚' + ('═' * $width) + '╝'
        $pointer = '›'
    }

    $offset = 0
    $limit = $Options.Count
    if ($View.Interactive) {
        $size = [math]::Min(9,$Options.Count)
        $offset = [math]::Max(0,[math]::Min($Focus - $size + 1,$Options.Count - $size))
        $limit = $offset + $size
    }

    $lines = @(
        @{ Text = $top; Color = 'Cyan' }
        @{ Text = $edge + (Format-TerminalText (" LogHarvest $pointer $Title") -Width $width) + $edge; Color = 'Cyan' }
        $divider
        $edge + (' ' * $width) + $edge
        for ($index = $offset; $index -lt $limit; $index++) {
            $option = $Options[$index]
            $color = 'Gray'
            $prefix = (' {0,2}. ' -f ($index + 1))
            if ($View.Interactive) { $prefix = '    ' }
            if (-not $option.Available) { $color = 'DarkGray' }
            if ($View.Interactive -and $index -eq $Focus) {
                $prefix = " $pointer  "
                $color = 'Cyan'
            }

            $text = $prefix + $option.Label
            if ($option.Detail) { $text += ' · ' + $option.Detail }
            if ($View.Interactive -and $index -eq $Focus) {
                @{ Text = (Format-TerminalText $text -Width $width); Prefix = $edge; Suffix = $edge; Color = 'Black'; Background = 'Cyan' }
            }
            else { @{ Text = $edge + (Format-TerminalText $text -Width $width) + $edge; Color = $color } }
        }
        if ($Message) { @{ Text = $edge + (Format-TerminalText (" " + $Message) -Width $width) + $edge; Color = 'Yellow' } }
        else { $edge + (' ' * $width) + $edge }
        $divider
        $hint = '[Número] Selecionar     [S] Sair'
        if ($View.Interactive) {
            $arrows = 'Setas'
            if ($View.Unicode) { $arrows = '↑↓' }
            $hint = "[$arrows] Mover     [Enter] Confirmar     [Esc] Sair"
        }
        $edge + (Format-TerminalText $hint -Width $width -Center) + $edge
        @{ Text = $bottom; Color = 'Cyan' }
    )
    Write-TerminalScreen -View $View -Lines $lines
}

Export-ModuleMember -Function New-TerminalView,Close-TerminalView,Update-TerminalViewSize,Write-TerminalScreen,Format-TerminalText,Show-LogHarvestWelcomeFrame,Show-LogHarvestSelectionFrame,Show-LogHarvestChoiceFrame
