#Requires -Version 7
[CmdletBinding()]
param([switch]$Ascii)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not $IsLinux -or -not (Test-Path -LiteralPath '/etc/os-release') -or
    -not ((Get-Content -LiteralPath '/etc/os-release' -Raw) -match '(?m)^ID="?ubuntu"?\r?$')) {
    throw 'Este menu requer Ubuntu e PowerShell 7.'
}

foreach ($module in 'Common/Runtime','Terminal/Terminal.Input','Terminal/Navigation','Forensics/UbuntuExtraction') {
    Import-Module (Join-Path $PSScriptRoot "src/$module.psm1")
}
$defaultFolder = Join-Path $PSScriptRoot 'output'
$plan = Import-PowerShellDataFile -LiteralPath (Join-Path $PSScriptRoot 'config/Forensic.Ubuntu.psd1')
$sources = @($plan.Sources)
$sourceLabels = @{ Authentication = 'Acesso e autenticação'; Execution = 'Execução e sistema'; Applications = 'Aplicações'; Containers = 'Serviços de contêineres' }
$sourceOptions = foreach ($source in $sources) {
    @{ Label = $sourceLabels[$source.Key]; Value = $source.Key; Channel = $source.Reason; Available = $true; Badge = '' }
}
$all = @{ Key = 'All'; Matches = @(); Files = @($sources | ForEach-Object Files | Select-Object -Unique) }
$modes = @(
    @{ Label = 'Extração Específica'; Value = 'Specific'; Available = $true; Detail = 'Selecionar grupos de logs do Ubuntu' }
    @{ Label = 'Extração Completa'; Value = 'Complete'; Available = $true; Detail = 'Journal do sistema e fallback de logs de texto do catálogo' }
    @{ Label = 'Análise Forense'; Value = 'Full'; Available = $true; Detail = 'Evidências, inventários, manifesto e SHA-256' }
    @{ Label = 'Triagem Forense'; Value = 'Triage'; Available = $true; Detail = 'Inventários voláteis e eventos prioritários' }
)
$formats = foreach ($format in 'csv','json') {
    @{ Label = $format.ToUpperInvariant(); Value = $format; Available = $true; Detail = '' }
}
$privilege = if ((& id -u) -eq '0') { 'root' } else { 'Usuário padrão' }
if (-not (Open-LogHarvestWelcome -Platform Ubuntu -Privilege $privilege -Ascii:$Ascii)) { exit 0 }

$exitCode = 0
while ($true) {
    $mode = Read-LogHarvestChoice -Title 'Modos do LogHarvest no Ubuntu' -Options $modes -Ascii:$Ascii
    if (-not $mode -or $mode -eq 'Back') { break }
    if ($mode -in 'Full','Triage') {
        $action = 'Exit'
        & (Join-Path $PSScriptRoot 'LogHarvest.ps1') -Platform Ubuntu -Depth $mode -SkipWelcome -MenuAction ([ref]$action) -Ascii:$Ascii
        $exitCode = $LASTEXITCODE
        if ($action -ne 'Menu') { break }
        continue
    }

    $selected = @($all)
    if ($mode -eq 'Specific') {
        $selection = Read-LogHarvestSelection -Options $sourceOptions -Ascii:$Ascii
        if ($selection.Action -eq 'Quit') { break }
        if ($selection.Action -eq 'Back') { continue }
        $selected = @($sources | Where-Object Key -in $selection.Selected)
        if (-not $selected.Count) { continue }
    }
    $period = Read-LogHarvestPeriod -Title 'Período dos eventos do Ubuntu' -Ascii:$Ascii
    if ($period.Action -eq 'Quit') { break }
    if ($period.Action -ne 'Next') { continue }
    $format = Read-LogHarvestChoice -Title 'Formato da exportação' -Options $formats -Ascii:$Ascii
    if (-not $format) { break }
    if ($format -eq 'Back') { continue }
    $navigation = 'Quit'
    $directory = Get-LogHarvestOutputDirectory -DefaultPath $defaultFolder -Interactive -Navigation ([ref]$navigation)
    if (-not $directory) {
        if ($navigation -eq 'Back') { continue }
        break
    }
    Write-Host "Fontes: $($selected.Key -join ', ') | Formato: $($format.ToUpperInvariant()) | Destino: $directory"
    $confirm = Read-LogHarvestDecision -Prompt 'Confirma a exportação?'
    if ($confirm -eq 'Quit') { break }
    if ($confirm -ne 'Yes') { continue }

    $result = @(Invoke-UbuntuLogExtraction -Sources $selected -Range $period.Range -Directory $directory -Format $format)
    $states = @($result.Status)
    $state = if (@($states | Where-Object { $_ -ne 'Falhou' }).Count -eq 0) { 'Falhou' }
    elseif ($states -contains 'Parcial' -or $states -contains 'Falhou') { 'Parcial' }
    elseif ($states -contains 'Completa') { 'Completa' }
    else { 'Sem resultados' }
    $exitCode = [int]($state -eq 'Falhou')
    $summary = @(Format-LogHarvestExportHistory -Status $state -History $result)
    foreach ($line in $summary) { Write-Host $line }
    $firstFile = $result | ForEach-Object Files | Select-Object -First 1
    $folderToOpen = if ($firstFile) { Split-Path -Parent $firstFile }
    if (-not (Read-LogHarvestCompletion -Summary $summary -Directory $folderToOpen)) { break }
}
exit $exitCode
