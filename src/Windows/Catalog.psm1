Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Get-WindowsLogCatalog {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path)

    $entries = (Import-PowerShellDataFile -LiteralPath $Path).Logs
    $byKey = @{}
    foreach ($entry in $entries) {
        if ([string]::IsNullOrWhiteSpace($entry.Key) -or $byKey.ContainsKey($entry.Key)) {
            throw "Chave de catálogo ausente ou duplicada: '$($entry.Key)'."
        }
        $byKey[$entry.Key] = $entry
    }
    if ($byKey.Count -eq 0) { throw 'O catálogo de logs está vazio.' }

    [pscustomobject]@{ Entries = $entries; ByKey = $byKey }
}

Export-ModuleMember -Function Get-WindowsLogCatalog
