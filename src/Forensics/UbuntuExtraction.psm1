Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

Import-Module (Join-Path $PSScriptRoot 'Providers/Provider.Ubuntu.psm1')
Import-Module (Join-Path $PSScriptRoot 'CaseArtifacts.psm1')

function Invoke-UbuntuLogExtraction {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][hashtable[]]$Sources,
        [Parameter(Mandatory)][psobject]$Range,
        [Parameter(Mandatory)][string]$Directory,
        [Parameter(Mandatory)][ValidateSet('csv','json')][string]$Format
    )

    $name = 'Ubuntu-Logs-{0}-{1}' -f [datetime]::UtcNow.ToString('yyyyMMdd-HHmmss'), [guid]::NewGuid().ToString('N').Substring(0,8)
    $outputDirectory = Join-Path $Directory $name
    $columns = 'TimeCreatedUtc','Platform','LogName','RecordId','Level','ProviderName','MachineName','UserId','Message'
    $history = foreach ($source in $Sources) {
        $warnings = @()
        $files = @()
        $count = 0
        try {
            $events = @(Get-UbuntuForensicEvent -Source $source -Range $Range -WarningAction SilentlyContinue -WarningVariable warnings |
                Sort-Object TimeCreated)
            $count = $events.Count
            if ($count) {
                $rows = @(foreach ($event in $events) {
                    [pscustomobject][ordered]@{
                        TimeCreatedUtc = $event.TimeCreated.ToUniversalTime().ToString('o'); Platform = 'Ubuntu'
                        LogName = $event.LogName; RecordId = $event.RecordId; Level = $event.Level
                        ProviderName = $event.ProviderName; MachineName = $event.MachineName
                        UserId = $event.UserId; Message = $event.Message
                    }
                })
                [void][IO.Directory]::CreateDirectory($outputDirectory)
                $path = Join-Path $outputDirectory "$($source.Key).$Format"
                if ($Format -eq 'json') { Write-CaseJson -Path $path -Value $rows }
                else { Write-CaseCsv -Path $path -Rows $rows -Columns $columns }
                $files = @($path)
            }
            $state = if ($warnings.Count) { 'Parcial' } elseif ($count) { 'Completa' } else { 'Sem resultados' }
            $details = @("$count evento(s)") + @($warnings | ForEach-Object Message)
        }
        catch [System.Management.Automation.PipelineStoppedException] { throw }
        catch {
            $state = 'Falhou'
            $details = @($_.Exception.Message)
        }
        [pscustomobject]@{ Source = "$($source.Key) / $($Format.ToUpperInvariant())"; Status = $state; Details = $details; Files = $files }
    }
    $history
}

Export-ModuleMember -Function Invoke-UbuntuLogExtraction
