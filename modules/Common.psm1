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

function Start-ElevatedExtraction {
    <#
    .SYNOPSIS
    Relança a extração já confirmada com privilégios administrativos.
    .PARAMETER ScriptPath
    Caminho do ponto de entrada.
    .PARAMETER Settings
    Parâmetros da extração confirmada.
    .EXAMPLE
    Start-ElevatedExtraction -ScriptPath $scriptFile -Settings $selected
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][ValidateNotNullOrEmpty()][string]$ScriptPath,
        [Parameter(Mandatory)][ValidateNotNullOrEmpty()][hashtable]$Settings
    )

    # Serializa os valores para preservar espaços, datas, aspas e listas. A
    # linha de comando recebe apenas Base64, sem interpolar esses valores como código.
    $serialized = [System.Management.Automation.PSSerializer]::Serialize(@{ Path = $ScriptPath; Args = $Settings })
    $payload = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($serialized))
    $command = @"
`$request = [System.Management.Automation.PSSerializer]::Deserialize([Text.Encoding]::Unicode.GetString([Convert]::FromBase64String('$payload')))
`$arguments = `$request.Args
& `$request.Path @arguments
exit `$LASTEXITCODE
"@
    # As variáveis do comando acima pertencem ao processo filho.
    $encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($command))
    $powershell = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    try {
        Start-Process -FilePath $powershell -Verb RunAs -ArgumentList '-NoProfile', '-ExecutionPolicy', 'RemoteSigned', '-EncodedCommand', $encoded
    }
    catch [System.ComponentModel.Win32Exception] {
        if ($_.Exception.NativeErrorCode -eq 1223) {
            throw [InvalidOperationException]::new('A elevação foi cancelada.', $_.Exception)
        }
        throw
    }
}

Export-ModuleMember -Function Test-IsAdmin, Write-ToolLog, Initialize-OutputDirectory, Start-ElevatedExtraction
