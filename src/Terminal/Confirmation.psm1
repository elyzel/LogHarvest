Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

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

Export-ModuleMember -Function Read-Confirmation
