[CmdletBinding(SupportsShouldProcess)]
param(
    [ValidatePattern('^[a-f0-9]{32}$')][string]$Id,
    [string]$PastaDownloads = (Join-Path $env:USERPROFILE 'Downloads')
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$base = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '../output/testes-seguranca'))
if (-not [IO.Directory]::Exists($base)) { Write-Host 'Nenhum teste encontrado.'; return }
foreach ($folder in $base, (Split-Path -Parent $base)) {
    if ([IO.File]::GetAttributes($folder) -band [IO.FileAttributes]::ReparsePoint) {
        throw "Pasta de teste redirecionada: $folder"
    }
}
if (-not $Id) {
    $latest = Get-ChildItem -LiteralPath $base -Directory |
        Where-Object Name -match '^[a-f0-9]{32}$' | Sort-Object LastWriteTimeUtc -Descending | Select-Object -First 1
    if (-not $latest) { Write-Host 'Nenhum teste encontrado.'; return }
    $Id = $latest.Name
}
$root = Join-Path $base $Id
if (-not [IO.Directory]::Exists($root)) { throw "Pasta do teste inexistente: $root" }
if ([IO.File]::GetAttributes($root) -band [IO.FileAttributes]::ReparsePoint) { throw "Pasta de teste redirecionada: $root" }

$marker = "LogHarvest teste de seguranca $Id"
$accountMarker = "LogHarvest-lab:$Id"
$accountName = 'lh-old-' + $Id.Substring(0,12)
if (Get-Command Get-LocalUser -ErrorAction SilentlyContinue) {
    $account = Get-LocalUser | Where-Object Name -eq $accountName
    if ($account -and $account.Description -cne $accountMarker) {
        throw "A conta $accountName nao pertence a este teste."
    }
    if ($account -and $PSCmdlet.ShouldProcess($accountName,'Remover conta local do teste')) {
        Remove-LocalUser -SID $account.SID -Confirm:$false
    }
}
$taskName = "LogHarvest-Evidencia-$Id"
$task = Get-ScheduledTask -TaskPath '\' -TaskName $taskName -ErrorAction SilentlyContinue
if ($task) {
    if ($task.Description -cne $marker) { throw "A tarefa $taskName nao pertence a este teste." }
    if ($PSCmdlet.ShouldProcess($taskName,'Remover tarefa do teste')) {
        Unregister-ScheduledTask -TaskPath '\' -TaskName $taskName -Confirm:$false
    }
}

$name = "LogHarvest-download-$Id.txt"
$download = Join-Path $PastaDownloads $name
if ([IO.File]::Exists($download)) {
    $file = Get-Item -LiteralPath $download -Force
    if (-not ($file.Attributes -band [IO.FileAttributes]::ReparsePoint) -and
        $file.Length -eq [Text.Encoding]::UTF8.GetByteCount($marker) -and
        [IO.File]::ReadAllText($file.FullName) -ceq $marker) {
        if ($PSCmdlet.ShouldProcess($file.FullName,'Remover download de teste')) { [IO.File]::Delete($file.FullName) }
    }
    else { Write-Warning "Download preservado: o conteudo ou o tipo do arquivo diverge do esperado ($download)." }
}

foreach ($leaf in 'teste.json','marcador.ps1',$name) {
    $path = Join-Path $root $leaf
    if ([IO.File]::Exists($path) -and $PSCmdlet.ShouldProcess($path,'Remover arquivo do teste')) { [IO.File]::Delete($path) }
}
if (@(Get-ChildItem -LiteralPath $root -Force).Count -eq 0 -and $PSCmdlet.ShouldProcess($root,'Remover pasta vazia do teste')) {
    [IO.Directory]::Delete($root)
}
