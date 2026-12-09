#Requires -Version 5.1
<#
.SYNOPSIS
Abre a opção Análise Forense ou coleta evidências locais sem interação.
.PARAMETER Platform
Plataforma local. O padrão é Windows ou Ubuntu conforme o host.
.PARAMETER Mode
Modo Forensic.
.PARAMETER Profile
Full, Access ou Persistence. O padrão automático é Full.
.PARAMETER CaseId
Identificador do caso.
.PARAMETER Examiner
Nome do examinador.
.PARAMETER Notes
Observações registradas no manifesto.
.PARAMETER Period
Período dos eventos.
.PARAMETER Start
Data inicial local do intervalo personalizado.
.PARAMETER End
Data final local do intervalo personalizado.
.PARAMETER OutputPath
Pasta local onde o pacote será criado.
.PARAMETER MaxEvents
Limite de eventos por fonte. Zero mantém todos.
.PARAMETER NoMenu
Executa sem fazer perguntas.
.PARAMETER Ascii
Usa o tema ASCII para as telas do terminal.
.PARAMETER Silent
Oculta o progresso e o caminho final.
.EXAMPLE
.\LogHarvest.ps1 -Mode Forensic -Profile Access -CaseId INC-01 -Examiner Ana -Period Last24Hours -NoMenu
#>
[CmdletBinding()]
param(
    [ValidateSet('Windows','Ubuntu')][string]$Platform,
    [ValidateSet('Forensic')][string]$Mode = 'Forensic',
    [ValidateSet('Full','Access','Persistence')][string]$Profile,
    [ValidatePattern('^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$')][string]$CaseId,
    [ValidateNotNullOrEmpty()][string]$Examiner,
    [string]$Notes,
    [ValidateSet('LastHour','Last6Hours','Last24Hours','Today','Yesterday','Last7Days','Last30Days','Last90Days','Custom')]
    [string]$Period,
    [datetime]$Start,
    [datetime]$End,
    [ValidateNotNullOrEmpty()][string]$OutputPath,
    [ValidateRange(0,2147483647)][int]$MaxEvents,
    [switch]$NoMenu,
    [switch]$Silent,
    [switch]$Ascii,
    [Parameter(DontShow)][switch]$SkipWelcome
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Resolve-ForensicOutput {
    <#
    .SYNOPSIS
    Resolve e valida a pasta local antes de iniciar a coleta.
    .PARAMETER Path
    Caminho informado, absoluto ou relativo.
    .PARAMETER WindowsHost
    Indica que o processo está no Windows.
    .EXAMPLE
    Resolve-ForensicOutput -Path './output' -WindowsHost $false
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

$modules = Join-Path $PSScriptRoot 'modules'
$defaultFolder = Join-Path $PSScriptRoot 'output'
$diag = Join-Path $defaultFolder 'LogHarvest.log'
$exitCode = 0
try {
    foreach ($module in 'Common','UI','TimeRange','Forensics','UI/Terminal.Input') {
        Import-Module -Name (Join-Path $modules "$module.psm1")
    }

    $windowsHost = [Environment]::OSVersion.Platform -eq [PlatformID]::Win32NT
    $hostPlatform = 'Windows'
    $privilege = 'Usuário padrão'
    if ($windowsHost) {
        if (Test-IsAdmin) { $privilege = 'Administrador' }
    }
    else {
        $hostPlatform = 'Ubuntu'
        if ($PSVersionTable.PSVersion.Major -lt 7 -or -not $IsLinux -or
            -not (Test-Path -LiteralPath '/etc/os-release') -or
            -not ((Get-Content -LiteralPath '/etc/os-release' -Raw) -match '(?m)^ID="?ubuntu"?\r?$')) {
            throw 'A coleta fora do Windows requer Ubuntu e PowerShell 7 ou superior.'
        }
        $identity = & id -u
        if ($LASTEXITCODE -eq 0 -and $identity -eq '0') { $privilege = 'root' }
        else {
            $groups = & id -Gn
            if ($LASTEXITCODE -eq 0 -and @($groups -split '\s+' | Where-Object { $_ -in 'adm','systemd-journal' }).Count -gt 0) {
                $privilege = 'Acesso a logs por grupo local'
            }
        }
    }
    if ($Platform -and $Platform -ne $hostPlatform) { throw "A plataforma deve ser $hostPlatform para coletar neste host." }

    if (-not $NoMenu -and -not $Silent -and -not $SkipWelcome) {
        if (-not (Open-LogHarvestWelcome -Platform $hostPlatform -Privilege $privilege -Ascii:$Ascii)) { exit 0 }
    }

    $selectedProfile = $Profile
    $selectedCase = $CaseId
    $selectedExaminer = $Examiner
    $selectedNotes = $Notes
    $selectedPeriod = $Period
    $dateArgs = @{}
    foreach ($key in 'Start','End') {
        if ($PSBoundParameters.ContainsKey($key)) { $dateArgs[$key] = $PSBoundParameters[$key] }
    }
    if ($dateArgs.Count -gt 0) {
        if ($selectedPeriod -and $selectedPeriod -ne 'Custom') { throw 'Combine -Start e -End com o período Custom.' }
        $selectedPeriod = 'Custom'
    }

    $profiles = @(
        @{ Label = 'Completo'; Value = 'Full'; Available = $true; Detail = 'Todos os coletores do plano' }
        @{ Label = 'Acesso e autenticação'; Value = 'Access'; Available = $true; Detail = 'Contas, sessões e autenticação' }
        @{ Label = 'Persistência e execução'; Value = 'Persistence'; Available = $true; Detail = 'Processos, serviços, tarefas e execução' }
    )

    if ($NoMenu) {
        if (-not $selectedCase -or -not $selectedExaminer -or -not $selectedPeriod -or ($selectedPeriod -eq 'Custom' -and $dateArgs.Count -ne 2)) {
            throw 'Com -NoMenu, informe -CaseId, -Examiner e -Period ou o par -Start/-End.'
        }
        if (-not $selectedProfile) { $selectedProfile = 'Full' }
    }
    else {
        Write-Host "Análise Forense | $hostPlatform | $privilege" -ForegroundColor Cyan
        if (-not $selectedProfile) {
            $selectedProfile = Show-Menu -Title 'Perfil forense' -Options $profiles
            if (-not $selectedProfile) { exit 0 }
        }
        while (-not $selectedCase) {
            $answer = Read-Host 'ID do caso (letras, números, hífen ou sublinhado)'
            if ($null -eq $answer) { exit 0 }
            if ($answer.Trim() -match '^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$') { $selectedCase = $answer.Trim() }
            else { Write-Host 'Informe um identificador válido de até 64 caracteres.' -ForegroundColor Yellow }
        }
        while (-not $selectedExaminer) {
            $answer = Read-Host 'Nome do examinador'
            if ($null -eq $answer) { exit 0 }
            $selectedExaminer = $answer.Trim()
        }
        if (-not $PSBoundParameters.ContainsKey('Notes')) { $selectedNotes = Read-Host 'Observações (opcional)' }
        if (-not $selectedPeriod) {
            $selectedPeriod = Show-Menu -Title 'Período dos eventos' -Options @(Get-PeriodOption)
            if (-not $selectedPeriod) { exit 0 }
        }
    }

    $range = Get-TimeRange -Period $selectedPeriod @dateArgs -Interactive:(-not $NoMenu)
    if ($null -eq $range) { exit 0 }
    $selectedPath = $OutputPath
    $destination = $null
    while (-not $destination) {
        if (-not $selectedPath -and -not $NoMenu) {
            $selectedPath = Read-Host "Pasta de saída [$defaultFolder]"
            if ($null -eq $selectedPath) { exit 0 }
        }
        if (-not $selectedPath) { $selectedPath = $defaultFolder }
        try { $destination = Resolve-ForensicOutput -Path $selectedPath -WindowsHost $windowsHost }
        catch {
            if ($NoMenu) { throw }
            Write-Host $_.Exception.Message -ForegroundColor Yellow
            $selectedPath = $null
        }
    }

    if (-not $NoMenu) {
        $culture = [cultureinfo]::GetCultureInfo('pt-BR')
        $currentProfile = $profiles | Where-Object Value -eq $selectedProfile
        Write-Host "Caso $selectedCase | $($currentProfile.Label) | $selectedExaminer"
        Write-Host "$($range.Start.ToString('dd/MM/yyyy HH:mm',$culture)) até $($range.End.ToString('dd/MM/yyyy HH:mm',$culture))"
        Write-Host "Destino $destination"
        try {
            $comparison = [StringComparison]::Ordinal
            $systemDirectory = '/'
            if ($windowsHost) {
                $comparison = [StringComparison]::OrdinalIgnoreCase
                $systemDirectory = $env:SystemRoot
            }
            $drives = [IO.DriveInfo]::GetDrives() | Sort-Object { $_.Name.Length } -Descending
            $destinationDrive = $drives | Where-Object { $destination.StartsWith($_.Name,$comparison) } | Select-Object -First 1
            $systemDrive = $drives | Where-Object { $systemDirectory.StartsWith($_.Name,$comparison) } | Select-Object -First 1
            if ($destinationDrive -and $destinationDrive.IsReady) {
                if ($systemDrive -and $destinationDrive.Name -eq $systemDrive.Name) {
                    Write-Host 'O destino fica no mesmo volume do sistema examinado.' -ForegroundColor Yellow
                }
                if ($destinationDrive.AvailableFreeSpace -lt 100MB) {
                    Write-Host 'O destino tem menos de 100 MB livres.' -ForegroundColor Yellow
                }
            }
        }
        catch { Write-Verbose 'Não foi possível identificar o volume de saída.' }
        if ($privilege -eq 'Usuário padrão') {
            Write-Host 'A coleta registra as fontes que não puder acessar com as permissões atuais.' -ForegroundColor Yellow
        }
        if (-not (Read-Confirmation -Prompt 'Iniciar a coleta local?')) { exit 0 }
        if ($windowsHost -and $privilege -eq 'Usuário padrão' -and $selectedProfile -in 'Full','Access') {
            if (Read-Confirmation -Prompt 'Relançar como administrador para incluir o canal Segurança?') {
                $elevated = @{
                    Platform = $hostPlatform; Profile = $selectedProfile; CaseId = $selectedCase
                    Examiner = $selectedExaminer; Notes = [string]$selectedNotes; MaxEvents = $MaxEvents
                    Start = $range.Start; End = $range.End; OutputPath = $destination
                    NoMenu = $true; Silent = [bool]$Silent
                }
                Start-ElevatedExtraction -ScriptPath $PSCommandPath -Settings $elevated
                exit 0
            }
        }
    }

    $settings = @{
        Platform = $hostPlatform; Profile = $selectedProfile; CaseId = $selectedCase; Examiner = $selectedExaminer
        Notes = $selectedNotes; Range = $range; Directory = $destination; MaxEvents = $MaxEvents
        Privilege = $privilege; Silent = $Silent; TerminalProgress = (-not $NoMenu); Ascii = $Ascii
    }
    $result = Invoke-ForensicCollection @settings
    Write-ToolLog -Path $diag -Level INFO -Message "Caso $selectedCase. Estado $($result.Status). Pacote $($result.Path)."
    if (-not $Silent) {
        Write-Host "Coleta $($result.Status.ToLowerInvariant()). $($result.EventCount) evento(s)."
        Write-Host $result.Path
    }
    if (-not $NoMenu -and (Read-Confirmation -Prompt 'Abrir a pasta do caso?')) {
        if ($windowsHost) { Invoke-Item -LiteralPath $result.Path }
        else {
            $opener = Get-Command xdg-open -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
            if ($opener) { & $opener.Source $result.Path }
        }
    }
}
catch [System.Management.Automation.PipelineStoppedException] { $exitCode = 130 }
catch {
    $exitCode = 1
    if (Get-Command Write-ToolLog -ErrorAction SilentlyContinue) {
        Write-ToolLog -Path $diag -Level ERROR -Message "$($_.Exception) | $($_.ScriptStackTrace)"
    }
    Write-Host "Falha na coleta forense. $($_.Exception.Message)" -ForegroundColor Red
}
exit $exitCode
