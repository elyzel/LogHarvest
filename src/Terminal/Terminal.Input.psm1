Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'Terminal.Render.psm1')

function Get-LogHarvestSystemName {
    <#
    .SYNOPSIS
    Obtém uma descrição do sistema operacional local.
    .PARAMETER Platform
    Plataforma já detectada pelo ponto de entrada.
    .EXAMPLE
    Get-LogHarvestSystemName -Platform Windows
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][ValidateSet('Windows','Ubuntu')][string]$Platform)

    if ($Platform -eq 'Windows') {
        try {
            $system = Get-CimInstance Win32_OperatingSystem -Property Caption
            if ($system.Caption) { return [string]$system.Caption }
        }
        catch { Write-Verbose 'O nome do Windows via CIM não está disponível.' }
        return "Windows $([Environment]::OSVersion.Version)"
    }

    $release = Get-Content -LiteralPath '/etc/os-release' -ErrorAction SilentlyContinue
    foreach ($line in $release) {
        if ($line -match '^PRETTY_NAME=(?<name>.+)$') { return $Matches.name.Trim('"') }
    }
    return 'Ubuntu'
}

function Read-TerminalKeystroke {
    <#
    .SYNOPSIS
    Lê uma tecla sem exibi-la.
    .EXAMPLE
    Read-TerminalKeystroke
    #>
    [CmdletBinding()]
    param()

    [Console]::ReadKey($true)
}

function Open-LogHarvestWelcome {
    <#
    .SYNOPSIS
    Mostra a abertura e informa se o usuário iniciou a navegação.
    .PARAMETER Platform
    Plataforma detectada.
    .PARAMETER Privilege
    Estado real de elevação.
    .PARAMETER Ascii
    Usa tema ASCII.
    .EXAMPLE
    Open-LogHarvestWelcome -Platform Windows -Privilege Administrador
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][ValidateSet('Windows','Ubuntu')][string]$Platform,
        [Parameter(Mandatory)][string]$Privilege,
        [switch]$Ascii
    )

    $view = New-TerminalView -Ascii:$Ascii
    $systemName = Get-LogHarvestSystemName -Platform $Platform
    $showHelp = $false
    try {
        while ($true) {
            Show-LogHarvestWelcomeFrame -View $view -SystemName $systemName -Privilege $Privilege -Help:$showHelp
            if ($view.Interactive) {
                try { $key = Read-TerminalKeystroke }
                catch [InvalidOperationException] { $view.Interactive = $false; $view.Unicode = $false; continue }
                if ($key.Key -eq 'Enter') { return $true }
                if ($key.Key -eq 'Escape' -or ($showHelp -and $key.Key -eq 'B')) {
                    if (-not $showHelp) { return $false }
                    $showHelp = $false
                }
                elseif ($key.KeyChar -eq '?') { $showHelp = -not $showHelp }
            }
            else {
                Close-TerminalView -View $view
                $answer = Read-Host 'Enter para iniciar'
                if ($null -eq $answer -or $answer.Trim() -eq 'S') { return $false }
                if ($answer.Trim() -in '', '1') { return $true }
                if ($answer.Trim() -eq '?') { $showHelp = -not $showHelp }
                elseif ($answer.Trim() -eq 'B' -and $showHelp) { $showHelp = $false }
            }
        }
    }
    finally { Close-TerminalView -View $view }
}

function Read-LogHarvestSelection {
    <#
    .SYNOPSIS
    Permite marcar fontes do catálogo e confirmar uma seleção.
    .PARAMETER Options
    Fontes com Label, Value, Channel, Available e Badge.
    .PARAMETER Selected
    Seleção anterior retornada após Voltar.
    .PARAMETER Ascii
    Usa o tema ASCII.
    .EXAMPLE
    Read-LogHarvestSelection -Options $sources
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][ValidateNotNullOrEmpty()][object[]]$Options,
        [string[]]$Selected,
        [switch]$Ascii
    )

    $view = New-TerminalView -Ascii:$Ascii
    $marked = @{}
    $firstAvailable = -1
    for ($index = 0; $index -lt $Options.Count; $index++) {
        if ($Options[$index].Available) {
            if ($firstAvailable -lt 0) { $firstAvailable = $index }
            if ($Options[$index].Value -in $Selected) { $marked[$index] = $true }
        }
    }
    $focus = [math]::Max(0,$firstAvailable)
    $offset = 0
    $message = ''
    $action = 'Back'
    try {
        while ($true) {
            Update-TerminalViewSize -View $view
            $pageSize = $Options.Count
            if ($view.Interactive) {
                $pageSize = [math]::Max(4,[math]::Min(10,$view.Height - 13))
                if ($focus -lt $offset) { $offset = $focus }
                if ($focus -ge $offset + $pageSize) { $offset = $focus - $pageSize + 1 }
            }
            else { $offset = 0 }
            Show-LogHarvestSelectionFrame -View $view -Options $Options -Marked $marked -Focus $focus -Offset $offset -PageSize $pageSize -Message $message
            $message = ''
            $command = ''
            $target = $focus
            if ($view.Interactive) {
                try { $key = Read-TerminalKeystroke }
                catch [InvalidOperationException] {
                    Close-TerminalView -View $view
                    $view.Interactive = $false
                    $view.Unicode = $false
                    continue
                }
                switch ($key.Key) {
                    'UpArrow'   { $focus = [math]::Max(0,$focus - 1) }
                    'DownArrow' { $focus = [math]::Min($Options.Count - 1,$focus + 1) }
                    'Spacebar'  { $command = 'Toggle' }
                    'Enter'     { $command = 'Confirm' }
                    'Escape'    { $command = 'Quit' }
                    'A'         { $command = 'All' }
                    'N'         { $command = 'None' }
                    'B'         { $command = 'Back' }
                }
            }
            else {
                $answer = Read-Host 'Número para marcar ou desmarcar'
                if ($null -eq $answer) { $command = 'Quit' }
                else {
                    $value = $answer.Trim()
                    $number = 0
                    switch ($value) {
                        ''  { $command = 'Confirm' }
                        'A' { $command = 'All' }
                        'N' { $command = 'None' }
                        'B' { $command = 'Back' }
                        'S' { $command = 'Quit' }
                        default {
                            if ([int]::TryParse($value,[ref]$number) -and $number -ge 1 -and $number -le $Options.Count) {
                                $target = $number - 1
                                $command = 'Toggle'
                            }
                            else { $message = 'Informe um número da lista ou use os atalhos da tela.' }
                        }
                    }
                }
            }
            if ($command -in 'Back','Quit') { $action = $command; break }
            switch ($command) {
                'Toggle' {
                    if (-not $Options[$target].Available) { $message = 'Essa fonte está indisponível neste ambiente.' }
                    elseif ($marked.ContainsKey($target)) { $marked.Remove($target) }
                    else { $marked[$target] = $true }
                }
                'All' {
                    for ($index = 0; $index -lt $Options.Count; $index++) {
                        if ($Options[$index].Available) { $marked[$index] = $true }
                    }
                }
                'None' { $marked.Clear() }
                'Confirm' {
                    if ($marked.Count -gt 0) { $action = 'Confirm' }
                    else { $message = 'Marque pelo menos um log para avançar.' }
                }
            }
            if ($action -eq 'Confirm') { break }
        }
    }
    finally { Close-TerminalView -View $view }

    [pscustomobject]@{
        Action = $action
        Selected = @($marked.Keys | Sort-Object | ForEach-Object { $Options[$_].Value })
    }
}

function Read-LogHarvestChoice {
    <#
    .SYNOPSIS
    Lê uma escolha por setas e Enter ou pelo número da opção.
    .PARAMETER Title
    Título da etapa.
    .PARAMETER Options
    Opções com Label, Value, Detail e Available.
    .PARAMETER Ascii
    Usa molduras ASCII.
    .EXAMPLE
    Read-LogHarvestChoice -Title 'Período' -Options @(Get-PeriodOption)
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][ValidateNotNullOrEmpty()][string]$Title,
        [Parameter(Mandatory)][ValidateNotNullOrEmpty()][object[]]$Options,
        [string]$Selected,
        [switch]$Ascii
    )

    $available = @(for ($index = 0; $index -lt $Options.Count; $index++) {
        if ($Options[$index].Available) { $index }
    })
    if ($available.Count -eq 0) {
        Write-Host 'Nenhuma opção disponível.' -ForegroundColor Yellow
        return
    }

    $view = New-TerminalView -Ascii:$Ascii
    $position = 0
    if ($Selected) {
        for ($index = 0; $index -lt $available.Count; $index++) {
            if ($Options[$available[$index]].Value -eq $Selected) { $position = $index; break }
        }
    }
    $message = ''
    try {
        while ($true) {
            $focus = $available[$position]
            Show-LogHarvestChoiceFrame -View $view -Title $Title -Options $Options -Focus $focus -Message $message
            $message = ''
            if ($view.Interactive) {
                try { $key = Read-TerminalKeystroke }
                catch [InvalidOperationException] {
                    Close-TerminalView -View $view
                    $view.Interactive = $false
                    $view.Unicode = $false
                    continue
                }

                switch ($key.Key) {
                    'UpArrow'   { $position = ($position + $available.Count - 1) % $available.Count }
                    'DownArrow' { $position = ($position + 1) % $available.Count }
                    'Enter'     { return $Options[$focus].Value }
                    'B'         { return 'Back' }
                    'Escape'    { return }
                }
            }
            else {
                $answer = Read-Host 'Escolha uma opção'
                if ($null -eq $answer -or $answer.Trim() -eq 'S') { return }
                if ($answer.Trim() -eq 'B') { return 'Back' }
                $number = 0
                if ([int]::TryParse($answer,[ref]$number) -and $number -ge 1 -and $number -le $Options.Count) {
                    if ($Options[$number - 1].Available) { return $Options[$number - 1].Value }
                    $message = 'Essa opção está indisponível.'
                }
                else { $message = 'Informe um número da lista, B para voltar ou S para sair.' }
            }
        }
    }
    finally { Close-TerminalView -View $view }
}

Export-ModuleMember -Function Open-LogHarvestWelcome,Read-LogHarvestSelection,Read-LogHarvestChoice
