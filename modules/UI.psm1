Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Show-Banner {
    <#
    .SYNOPSIS
    Exibe o banner da ferramenta.
    .EXAMPLE
    Show-Banner
    #>
    [CmdletBinding()]
    param()

    Write-Host ''
    Write-Host '+=====================+' -ForegroundColor Cyan
    Write-Host '|   WinLogExtractor   |' -ForegroundColor Cyan
    Write-Host '+=====================+' -ForegroundColor Cyan
}

function Show-Menu {
    <#
    .SYNOPSIS
    Exibe opções numeradas e retorna o valor selecionado.
    .PARAMETER Title
    Título do menu.
    .PARAMETER Options
    Opções com Label, Value, Available e Detail.
    .EXAMPLE
    Show-Menu -Title 'Formato' -Options @(@{ Label = 'CSV'; Value = 'csv'; Available = $true; Detail = '' })
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][ValidateNotNullOrEmpty()][string]$Title,
        [Parameter(Mandatory)][ValidateNotNullOrEmpty()][object[]]$Options
    )

    Write-Host "`n$Title" -ForegroundColor Cyan
    for ($index = 0; $index -lt $Options.Count; $index++) {
        $option = $Options[$index]
        $line = '{0,2}. {1}' -f ($index + 1), $option.Label
        if ($option.Detail) { $line += ' - ' + $option.Detail }
        if ($option.Available) {
            Write-Host $line
        }
        else {
            Write-Host $line -ForegroundColor DarkGray
        }
    }
    Write-Host ' S. Sair'
    while ($true) {
        $answer = Read-Host 'Escolha uma opção'
        if (($null -eq $answer) -or ($answer.Trim() -eq 'S')) { return }
        $number = 0
        if ([int]::TryParse($answer, [ref]$number) -and $number -ge 1 -and $number -le $Options.Count) {
            $selected = $Options[$number - 1]
            if ($selected.Available) { return $selected.Value }
            Write-Host 'Essa opção está indisponível.' -ForegroundColor Yellow
        }
        else {
            Write-Host 'Informe um número do menu ou S para sair.' -ForegroundColor Yellow
        }
    }
}

function Read-Confirmation {
    <#
    .SYNOPSIS
    Aguarda uma resposta S ou N.
    .PARAMETER Prompt
    Pergunta apresentada no terminal.
    .EXAMPLE
    Read-Confirmation -Prompt 'Executar a extração?'
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][ValidateNotNullOrEmpty()][string]$Prompt)

    while ($true) {
        $answer = Read-Host "$Prompt (S/N)"
        if ($null -eq $answer) { return $false }
        switch ($answer.Trim()) {
            'S' { return $true }
            'N' { return $false }
            default { Write-Host 'Responda S ou N.' -ForegroundColor Yellow }
        }
    }
}

Export-ModuleMember -Function Show-Banner, Show-Menu, Read-Confirmation
