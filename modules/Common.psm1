Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Test-IsAdmin {
    <#
    .SYNOPSIS
    Verifica se o token do processo tem privilégios de administrador.
    .EXAMPLE
    Test-IsAdmin
    #>
    [CmdletBinding()]
    param()

    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    try {
        $principal = [Security.Principal.WindowsPrincipal]::new($identity)
        return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    }
    finally {
        $identity.Dispose()
    }
}

function Write-ToolLog {
    <#
    .SYNOPSIS
    Registra o diagnóstico da ferramenta sem interromper a operação.
    .PARAMETER Path
    Caminho do log interno.
    .PARAMETER Level
    Gravidade do registro.
    .PARAMETER Message
    Mensagem de diagnóstico.
    .EXAMPLE
    Write-ToolLog -Path .\output\WinLogExtractor.log -Level INFO -Message 'Consulta iniciada.'
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][ValidateNotNullOrEmpty()][string]$Path,
        [Parameter(Mandatory)][ValidateSet('INFO', 'WARN', 'ERROR')][string]$Level,
        [Parameter(Mandatory)][ValidateNotNullOrEmpty()][string]$Message
    )

    try {
        $parent = Split-Path -Parent $Path
        if ($parent) { [void][IO.Directory]::CreateDirectory($parent) }
        $timestamp = [datetimeoffset]::Now.ToString('yyyy-MM-dd HH:mm:ss.fff zzz', [cultureinfo]::InvariantCulture)
        $line = '[{0}] [{1}] {2}' -f $timestamp, $Level, ($Message -replace '\r?\n', ' | ')
        # A abertura em modo append é exclusiva para gravação. Aguarda outro processo que esteja registrando.
        for ($attempt = 0; $attempt -lt 3; $attempt++) {
            try {
                [IO.File]::AppendAllText($Path, $line + [Environment]::NewLine, [Text.UTF8Encoding]::new($true))
                break
            }
            catch [IO.IOException] {
                if ($attempt -eq 2) { throw }
                Start-Sleep -Milliseconds 50
            }
        }
    }
    catch {
        Write-Verbose "Falha ao gravar o log interno em '$Path': $($_.Exception.Message)"
    }
}

function Initialize-OutputDirectory {
    <#
    .SYNOPSIS
    Cria a pasta de exportação e testa a gravação.
    .PARAMETER Path
    Caminho da pasta de exportação.
    .EXAMPLE
    Initialize-OutputDirectory -Path .\output
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][ValidateNotNullOrEmpty()][string]$Path)

    $probe = $null
    $stream = $null
    try {
        $fullPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path)
        if ($fullPath -notmatch '^[A-Za-z]:\\') {
            throw 'Informe uma pasta em uma unidade local.'
        }
        $drive = [IO.DriveInfo]::new([IO.Path]::GetPathRoot($fullPath))
        if ($drive.DriveType -eq [IO.DriveType]::Network) {
            throw 'Informe uma pasta em uma unidade local.'
        }
        [void][IO.Directory]::CreateDirectory($fullPath)
        $probe = Join-Path $fullPath ('.winlog-write-' + [guid]::NewGuid().ToString('N'))
        $stream = [IO.FileStream]::new($probe, [IO.FileMode]::CreateNew,
            [IO.FileAccess]::Write, [IO.FileShare]::None, 4096, [IO.FileOptions]::DeleteOnClose)
        $stream.WriteByte(0)
        $stream.Flush()
        return $fullPath
    }
    catch {
        throw [InvalidOperationException]::new("Não foi possível gravar na pasta '$Path'. $($_.Exception.Message)", $_.Exception)
    }
    finally {
        if ($null -ne $stream) { $stream.Dispose() }
    }
}

Export-ModuleMember -Function Test-IsAdmin, Write-ToolLog, Initialize-OutputDirectory
