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
Identificador técnico opcional para preservar a referência de um chamado.
.PARAMETER CaseName
Nome exibido no relatório e no manifesto, como Caso 123.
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
Limite de eventos por fonte e de visitas por perfil de navegador. Zero mantém todos.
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
    [ValidatePattern('^[^\p{Cc}\p{Cf}\p{Zl}\p{Zp}]{1,100}$')]
    [ValidateScript({ -not [string]::IsNullOrWhiteSpace($_) })][string]$CaseName,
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

function Get-ForensicCaseId {
    <#
    .SYNOPSIS
    Deriva um identificador seguro para a pasta do caso.
    .PARAMETER Name
    Nome informado pelo examinador.
    .EXAMPLE
    Get-ForensicCaseId -Name 'Caso 123'
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][ValidateNotNullOrEmpty()][string]$Name)

    $identifier = $Name.Normalize([Text.NormalizationForm]::FormD) -replace '\p{Mn}', ''
    $identifier = ($identifier -creplace '[^a-zA-Z0-9_]+', '-').Trim([char[]]'-_')
    if (-not $identifier) { return 'Caso' }
    if ($identifier.Length -gt 64) { $identifier = $identifier.Substring(0,64).TrimEnd([char[]]'-_') }
    return $identifier
}

$sourceRoot = Join-Path $PSScriptRoot 'src'
$defaultFolder = Join-Path $PSScriptRoot 'output'
$diag = Join-Path $defaultFolder 'LogHarvest.log'
$exitCode = 0
try {
    foreach ($module in 'Common/Runtime','Common/TimeRange','Terminal/Confirmation','Terminal/Terminal.Input','Forensics/Collection') {
        Import-Module -Name (Join-Path $sourceRoot "$module.psm1")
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
    $selectedCaseName = $CaseId
    if ($CaseName) { $selectedCaseName = $CaseName.Trim() }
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
        if (-not $selectedCaseName -or -not $selectedExaminer -or -not $selectedPeriod -or ($selectedPeriod -eq 'Custom' -and $dateArgs.Count -ne 2)) {
            throw 'Com -NoMenu, informe -CaseName (ou -CaseId), -Examiner e -Period ou o par -Start/-End.'
        }
        if (-not $selectedProfile) { $selectedProfile = 'Full' }
    }
    else {
        Write-Host "Análise Forense | $hostPlatform | $privilege" -ForegroundColor Cyan
        if (-not $selectedProfile) {
            $selectedProfile = Read-LogHarvestChoice -Title 'Perfil forense' -Options $profiles -Ascii:$Ascii
            if (-not $selectedProfile) { exit 0 }
        }
        while (-not $selectedCaseName) {
            $answer = Read-Host 'Insira o nome do caso (Exemplo: Caso 123)'
            if ($null -eq $answer) { exit 0 }
            $answer = $answer.Trim()
            if ($answer -match '^[^\p{Cc}\p{Cf}\p{Zl}\p{Zp}]{1,100}$') { $selectedCaseName = $answer }
            else { Write-Host 'Informe um nome com até 100 caracteres em uma linha.' -ForegroundColor Yellow }
        }
        while (-not $selectedExaminer) {
            $answer = Read-Host 'Nome do examinador'
            if ($null -eq $answer) { exit 0 }
            $selectedExaminer = $answer.Trim()
        }
        if (-not $PSBoundParameters.ContainsKey('Notes')) { $selectedNotes = Read-Host 'Observações (opcional)' }
        if (-not $selectedPeriod) {
            $selectedPeriod = Read-LogHarvestChoice -Title 'Período dos eventos' -Options @(Get-PeriodOption) -Ascii:$Ascii
            if (-not $selectedPeriod) { exit 0 }
        }
    }

    if (-not $selectedCase) { $selectedCase = Get-ForensicCaseId -Name $selectedCaseName }
    $range = Get-TimeRange -Period $selectedPeriod @dateArgs -Interactive:(-not $NoMenu)
    if ($null -eq $range) { exit 0 }
    $destination = Get-LogHarvestOutputDirectory -DefaultPath $defaultFolder -Path $OutputPath -Interactive:(-not $NoMenu)
    if ($null -eq $destination) { exit 0 }

    if (-not $NoMenu) {
        $culture = [cultureinfo]::GetCultureInfo('pt-BR')
        $currentProfile = $profiles | Where-Object Value -eq $selectedProfile
        Write-Host "$selectedCaseName | $($currentProfile.Label) | $selectedExaminer"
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
        if ($windowsHost -and $privilege -eq 'Usuário padrão') {
            if (Read-Confirmation -Prompt 'Relançar como administrador para incluir o canal Segurança?') {
                $elevated = @{
                    Platform = $hostPlatform; Profile = $selectedProfile; CaseId = $selectedCase; CaseName = $selectedCaseName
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
        Platform = $hostPlatform; Profile = $selectedProfile; CaseId = $selectedCase; CaseName = $selectedCaseName; Examiner = $selectedExaminer
        Notes = $selectedNotes; Range = $range; Directory = $destination; MaxEvents = $MaxEvents
        Privilege = $privilege; Silent = $Silent; TerminalProgress = (-not $NoMenu); Ascii = $Ascii
    }
    $result = Invoke-ForensicCollection @settings
    $visitCount = ''
    if ($null -ne $result.BrowserVisitCount) { $visitCount = " $($result.BrowserVisitCount) visita(s) de navegador." }
    Write-ToolLog -Path $diag -Level INFO -Message "Caso $selectedCase. Estado $($result.Status). Pacote $($result.Path).$visitCount"
    if (-not $Silent) {
        Write-Host "Coleta $($result.Status.ToLowerInvariant()). $($result.EventCount) evento(s).$visitCount"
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
