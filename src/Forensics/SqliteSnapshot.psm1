Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Get-SqliteSnapshotMembers {
    param([string]$Database, [string[]]$Suffixes)

    foreach ($suffix in $Suffixes) {
        try { $file = Get-Item -LiteralPath "$Database$suffix" -Force -ErrorAction Stop }
        catch [System.Management.Automation.ItemNotFoundException] {
            if (-not $suffix) { throw }
            continue
        }
        if ($file -isnot [IO.FileInfo] -or ($file.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            throw [IO.IOException]::new("Arquivo SQLite inválido para cópia: '$($file.FullName)'.")
        }
        $file
    }
}

function Get-SqliteSnapshotHash {
    param([string]$Path)

    $share = [IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete
    $stream = [IO.File]::Open($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, $share)
    try {
        $sha = [Security.Cryptography.SHA256]::Create()
        try { [Convert]::ToBase64String($sha.ComputeHash($stream)) }
        finally { $sha.Dispose() }
    }
    finally { $stream.Dispose() }
}

function Remove-ForensicSqliteSnapshot {
    param([Parameter(Mandatory)][string]$Database)

    foreach ($suffix in '', '-wal', '-journal', '-shm') {
        [IO.File]::Delete("$Database$suffix")
    }
    [IO.Directory]::Delete([IO.Path]::GetDirectoryName($Database))
}

function New-ForensicSqliteSnapshot {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Database,
        [Parameter(Mandatory)][string]$Parent,
        [switch]$IncludeSharedMemory
    )

    $suffixes = '', '-wal', '-journal'
    if ($IncludeSharedMemory) { $suffixes += '-shm' }
    $folder = Join-Path $Parent ('.sqlite-' + [guid]::NewGuid().ToString('N'))
    $copy = Join-Path $folder ([IO.Path]::GetFileName($Database))
    [void][IO.Directory]::CreateDirectory($folder)
    $keep = $false
    try {
        $files = @(Get-SqliteSnapshotMembers $Database $suffixes)
        $hashes = @{}
        foreach ($file in $files) { $hashes[$file.Name] = Get-SqliteSnapshotHash $file.FullName }
        foreach ($file in $files) {
            $share = [IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete
            $inputStream = [IO.File]::Open($file.FullName, [IO.FileMode]::Open, [IO.FileAccess]::Read, $share)
            try {
                $outputStream = [IO.File]::Open((Join-Path $folder $file.Name), [IO.FileMode]::CreateNew)
                try { $inputStream.CopyTo($outputStream) }
                finally { $outputStream.Dispose() }
            }
            finally { $inputStream.Dispose() }
        }
        $after = @(Get-SqliteSnapshotMembers $Database $suffixes)
        if ($after.Count -ne $files.Count) { throw [IO.InvalidDataException]::new('O conjunto SQLite mudou durante a leitura.') }
        foreach ($file in $after) {
            if (-not $hashes.ContainsKey($file.Name) -or (Get-SqliteSnapshotHash $file.FullName) -cne $hashes[$file.Name] -or
                (Get-SqliteSnapshotHash (Join-Path $folder $file.Name)) -cne $hashes[$file.Name]) {
                throw [IO.InvalidDataException]::new("O arquivo '$($file.Name)' mudou durante a leitura.")
            }
        }
        $keep = $true
        [pscustomobject]@{ Database = $copy; Directory = $folder; Files = $files }
    }
    finally {
        if (-not $keep) { Remove-ForensicSqliteSnapshot $copy }
    }
}

Export-ModuleMember -Function New-ForensicSqliteSnapshot, Remove-ForensicSqliteSnapshot
