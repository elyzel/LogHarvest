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
        $process = Start-Process -FilePath $powershell -Verb RunAs -Wait -PassThru `
            -ArgumentList '-NoProfile', '-ExecutionPolicy', 'Bypass', '-EncodedCommand', $encoded
        try { return $process.ExitCode }
        finally { $process.Dispose() }
    }
    catch [System.ComponentModel.Win32Exception] {
        if ($_.Exception.NativeErrorCode -eq 1223) {
            throw [InvalidOperationException]::new('A elevação foi cancelada.', $_.Exception)
        }
        throw
    }
}

function Resolve-LogHarvestOutputPath {
    <#
    .SYNOPSIS
    Resolve e valida a pasta local antes de iniciar a coleta.
    .PARAMETER Path
    Caminho informado, absoluto ou relativo.
    .PARAMETER WindowsHost
    Indica que o processo está no Windows.
    .EXAMPLE
    Resolve-LogHarvestOutputPath -Path './output' -WindowsHost $false
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][ValidateNotNullOrEmpty()][string]$Path,
        [Parameter(Mandatory)][bool]$WindowsHost
    )

    $expanded = [Environment]::ExpandEnvironmentVariables($Path.Trim().Trim('"').Trim("'"))
    $expanded = [regex]::Replace($expanded,'\$\{(?<name>[A-Za-z_][A-Za-z0-9_]*)\}|\$(?<name>[A-Za-z_][A-Za-z0-9_]*)',{
        param($match)
        $value = [Environment]::GetEnvironmentVariable($match.Groups['name'].Value)
        if ($null -eq $value) { return $match.Value }
        return $value
    })
    if ($expanded -eq '~' -or $expanded -match '^~[/\\]') {
        $homeDirectory = [Environment]::GetFolderPath([Environment+SpecialFolder]::UserProfile)
        if ($expanded.Length -eq 1) { $expanded = $homeDirectory }
        else { $expanded = Join-Path $homeDirectory $expanded.Substring(2) }
    }
    if ($WindowsHost) { return Initialize-OutputDirectory -Path $expanded }

    if ($expanded -match '^[A-Za-z]:|^\\\\' -or [string]::IsNullOrWhiteSpace($expanded)) {
        throw 'Informe um caminho válido do Ubuntu.'
    }
    $absolute = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($expanded)
    [void][IO.Directory]::CreateDirectory($absolute)
    $testPath = Join-Path $absolute ('.logharvest-write-' + [guid]::NewGuid().ToString('N'))
    $probe = [IO.FileStream]::new($testPath,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None,4096,[IO.FileOptions]::DeleteOnClose)
    try { $probe.WriteByte(0); $probe.Flush() }
    finally { $probe.Dispose() }
    return $absolute
}

function Get-LogHarvestOutputDirectory {
    <#
    .SYNOPSIS
    Escolhe e valida o destino da operação.
    .PARAMETER DefaultPath
    Pasta usada quando a entrada estiver vazia.
    .PARAMETER Path
    Caminho já informado por parâmetro.
    .PARAMETER Interactive
    Permite pedir um caminho e corrigir um destino inválido.
    .EXAMPLE
    Get-LogHarvestOutputDirectory -DefaultPath $defaultFolder -Interactive
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][ValidateNotNullOrEmpty()][string]$DefaultPath,
        [string]$Path,
        [switch]$Interactive,
        [ref]$Navigation
    )

    $candidate = $Path
    $windowsHost = [Environment]::OSVersion.Platform -eq [PlatformID]::Win32NT
    while ($true) {
        if ($Interactive -and [string]::IsNullOrWhiteSpace($candidate)) {
            Write-Host "Enter usa $DefaultPath" -ForegroundColor DarkGray
            $candidate = Read-Host 'Pasta de destino ([B] Voltar)'
            if ($null -eq $candidate) { return }
            if ($candidate.Trim() -eq 'B') {
                if ($Navigation) { $Navigation.Value = 'Back' }
                return
            }
        }
        if ([string]::IsNullOrWhiteSpace($candidate)) { $candidate = $DefaultPath }
        try { return Resolve-LogHarvestOutputPath -Path $candidate -WindowsHost $windowsHost }
        catch [System.Management.Automation.PipelineStoppedException] { throw }
        catch {
            if (-not $Interactive) { throw }
            Write-Host $_.Exception.Message -ForegroundColor Yellow
            $candidate = $null
        }
    }
}

Export-ModuleMember -Function Test-IsAdmin, Write-ToolLog, Initialize-OutputDirectory, Get-LogHarvestOutputDirectory, Start-ElevatedExtraction
