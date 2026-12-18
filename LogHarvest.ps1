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
.PARAMETER DomainControllerAudit
Caminhos de arquivos domain-password-changes.json exportados pelo LogHarvest no controlador para o mesmo caso.
.PARAMETER Period
Período dos eventos.
.PARAMETER Start
Data inicial local do intervalo personalizado.
.PARAMETER End
Data final local do intervalo personalizado.
.PARAMETER OutputPath
Pasta local onde o pacote será criado.
.PARAMETER MaxEvents
Limite de eventos por fonte e, separadamente, de visitas e downloads por perfil de navegador. Zero mantém todos.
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
    [string[]]$DomainControllerAudit = @(),
    [ValidateSet('LastHour','Last6Hours','Last24Hours','Today','Yesterday','Last7Days','Last30Days','Last90Days','Custom')]
    [string]$Period,
    [datetime]$Start,
    [datetime]$End,
    [ValidateNotNullOrEmpty()][string]$OutputPath,
    [ValidateRange(0,2147483647)][int]$MaxEvents,
    [switch]$NoMenu,
    [switch]$Silent,
    [switch]$Ascii,
    [Parameter(DontShow)][switch]$SkipWelcome,
    [Parameter(DontShow)][ref]$MenuAction,
    [Parameter(DontShow)][switch]$ElevatedRun,
    [ValidateSet('Full','Triage')][string]$Depth = 'Full'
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
    foreach ($module in 'Common/Runtime','Common/TimeRange','Terminal/Navigation','Terminal/Terminal.Input','Forensics/Collection') {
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

    if ($MenuAction) { $MenuAction.Value = 'Exit' }
    if (-not $NoMenu -and -not $Silent -and -not $SkipWelcome -and
        -not (Open-LogHarvestWelcome -Platform $hostPlatform -Privilege $privilege -Ascii:$Ascii)) { exit 0 }

    $selectedProfile = $Profile
    $selectedCase = $CaseId
    $selectedCaseName = if ($CaseName) { $CaseName.Trim() } else { $CaseId }
    $selectedExaminer = $Examiner
    $selectedNotes = $Notes
    $hasFixedNotes = $PSBoundParameters.ContainsKey('Notes')
    $selectedPeriod = $Period
    $dateArgs = @{}
    foreach ($key in 'Start','End') {
        if ($PSBoundParameters.ContainsKey($key)) { $dateArgs[$key] = $PSBoundParameters[$key] }
    }
    if ($dateArgs.Count -gt 0) {
        if ($selectedPeriod -and $selectedPeriod -ne 'Custom') { throw 'Combine -Start e -End com o período Custom.' }
        $selectedPeriod = 'Custom'
    }
    if ($NoMenu) {
        if (-not $selectedCaseName -or -not $selectedExaminer -or -not $selectedPeriod -or
            ($selectedPeriod -eq 'Custom' -and $dateArgs.Count -ne 2)) {
            throw 'Com -NoMenu, informe -CaseName (ou -CaseId), -Examiner e -Period ou o par -Start/-End.'
        }
        if (-not $selectedProfile) { $selectedProfile = 'Full' }
    }

    $profiles = @(
        @{ Label = 'Completo'; Value = 'Full'; Available = $true; Detail = 'Todos os coletores do plano' }
        @{ Label = 'Acesso e autenticação'; Value = 'Access'; Available = $true; Detail = 'Contas, sessões e autenticação' }
        @{ Label = 'Persistência e execução'; Value = 'Persistence'; Available = $true; Detail = 'Processos, serviços, tarefas e execução' }
    )
    $culture = [cultureinfo]::GetCultureInfo('pt-BR')
    $firstRun = $true
    :cases while ($true) {
        if (-not $firstRun) {
            $selectedProfile = $null
            $selectedCase = $null
            $selectedCaseName = $null
            $selectedExaminer = $null
            $selectedNotes = $null
            $hasFixedNotes = $false
            $selectedPeriod = $null
            $dateArgs = @{}
        }
        $firstRun = $false
        $exitCode = 0
        $fixedPeriod = [bool]$selectedPeriod
        $range = $null
        $destination = $null
        $elevate = $false
        $steps = @(
            if (-not $selectedProfile) { 'Profile' }
            if (-not $selectedCaseName) { 'CaseName' }
            if (-not $selectedExaminer) { 'Examiner' }
            if (-not $hasFixedNotes) { 'Notes' }
            if (-not $fixedPeriod -or ($selectedPeriod -eq 'Custom' -and $dateArgs.Count -lt 2)) { 'Period' }
            if (-not $OutputPath) { 'Destination' }
            'Confirm'
        )
        $index = 0
        try {
            :operation while ($true) {
                :setup while (-not $NoMenu -and $index -lt $steps.Count) {
                    if ($index -lt 0) {
                        if ($MenuAction) { $MenuAction.Value = 'Menu'; break cases }
                        if (-not $Silent -and -not (Open-LogHarvestWelcome -Platform $hostPlatform -Privilege $privilege -Ascii:$Ascii)) { break cases }
                        continue cases
                    }
                    switch ($steps[$index]) {
                        'Profile' {
                            $choice = Read-LogHarvestChoice -Title 'Perfil forense' -Options $profiles -Selected $selectedProfile -Ascii:$Ascii
                            if (-not $choice) { break cases }
                            if ($choice -eq 'Back') { $index--; continue setup }
                            $selectedProfile = $choice
                        }
                        { $_ -in 'CaseName','Examiner','Notes' } {
                            $field = switch ($steps[$index]) {
                                'CaseName' {
                                    Read-LogHarvestField -Prompt 'Nome do caso (exemplo: Caso 123)' -Current $selectedCaseName `
                                        -Pattern '^[^\p{Cc}\p{Cf}\p{Zl}\p{Zp}]{1,100}$' -InvalidMessage 'Informe um nome com até 100 caracteres em uma linha.'
                                }
                                'Examiner' { Read-LogHarvestField -Prompt 'Nome do examinador' -Current $selectedExaminer }
                                'Notes' { Read-LogHarvestField -Prompt 'Observações (opcional)' -Current $selectedNotes -Optional }
                            }
                            if ($field.Action -eq 'Quit') { break cases }
                            if ($field.Action -eq 'Back') { $index--; continue setup }
                            switch ($steps[$index]) {
                                'CaseName' { $selectedCaseName = $field.Value }
                                'Examiner' { $selectedExaminer = $field.Value }
                                'Notes' { $selectedNotes = $field.Value }
                            }
                        }
                        'Period' {
                            $periodResult = Read-LogHarvestPeriod -Title 'Período dos eventos' -Current $selectedPeriod -Dates $dateArgs `
                                -Fixed:$fixedPeriod -PreviousRange $range -Ascii:$Ascii
                            if ($periodResult.Action -eq 'Quit') { break cases }
                            if ($periodResult.Action -eq 'Back') { $range = $null; $index--; continue setup }
                            $selectedPeriod = $periodResult.Period
                            $range = $periodResult.Range
                        }
                        'Destination' {
                            $navigation = 'Quit'
                            $initialPath = if ($destination) { $destination } else { $defaultFolder }
                            $newPath = Get-LogHarvestOutputDirectory -DefaultPath $initialPath -Interactive -Navigation ([ref]$navigation)
                            if ($navigation -eq 'Back') { $index--; continue setup }
                            if (-not $newPath) { break cases }
                            $destination = $newPath
                        }
                        'Confirm' {
                            if (-not $range) { $range = Get-TimeRange -Period $selectedPeriod @dateArgs }
                            if (-not $destination) { $destination = Get-LogHarvestOutputDirectory -DefaultPath $defaultFolder -Path $OutputPath }
                            $currentProfile = $profiles | Where-Object { $_.Value -eq $selectedProfile }
                            Write-Host "Análise Forense | $hostPlatform | $privilege" -ForegroundColor Cyan
                            Write-Host "$selectedCaseName | $($currentProfile.Label) | $Depth | $selectedExaminer"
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
                            $answer = Read-LogHarvestDecision -Prompt 'Iniciar a coleta local?'
                            if ($answer -eq 'Quit') { break cases }
                            if ($answer -eq 'No') {
                                if ($MenuAction) { $MenuAction.Value = 'Menu'; break cases }
                                continue cases
                            }
                            if ($answer -eq 'Back') { $index--; continue setup }

                            if ($windowsHost -and $privilege -eq 'Usuário padrão') {
                                $answer = Read-LogHarvestDecision -Prompt 'Relançar como administrador para incluir o canal Segurança?'
                                if ($answer -eq 'Quit') { break cases }
                                if ($answer -eq 'Back') { continue setup }
                                $elevate = $answer -eq 'Yes'
                            }
                        }
                    }
                    $index++
                }
                if (-not $range) { $range = Get-TimeRange -Period $selectedPeriod @dateArgs }
                if (-not $destination) { $destination = Get-LogHarvestOutputDirectory -DefaultPath $defaultFolder -Path $OutputPath }
                $caseIdentifier = if ($selectedCase) { $selectedCase } else { Get-ForensicCaseId -Name $selectedCaseName }
                $exitCode = 0
                if ($elevate) {
                    $elevated = @{
                        Platform = $hostPlatform; Profile = $selectedProfile; CaseId = $caseIdentifier; CaseName = $selectedCaseName
                        Depth = $Depth
                        DomainControllerAudit = $DomainControllerAudit
                        Examiner = $selectedExaminer; Notes = [string]$selectedNotes; MaxEvents = $MaxEvents
                        Start = $range.Start; End = $range.End; OutputPath = $destination
                        NoMenu = $true; Silent = [bool]$Silent; Ascii = [bool]$Ascii; ElevatedRun = $true
                    }
                    $exitCode = Start-ElevatedExtraction -ScriptPath $PSCommandPath -Settings $elevated
                    if ($exitCode -eq 130) {
                        Write-Host 'Coleta elevada interrompida. Confira o pacote cancelado no destino.'
                        $exitCode = 0
                        $index = $steps.Count - 1
                        continue operation
                    }
                    $summary = @("A coleta elevada retornou o código $exitCode. Destino: $destination")
                    $folderToOpen = if ($exitCode -eq 0) { $destination }
                }
                else {
                    $settings = @{
                        Platform = $hostPlatform; Profile = $selectedProfile; CaseId = $caseIdentifier; CaseName = $selectedCaseName
                        Depth = $Depth
                        DomainControllerAudit = $DomainControllerAudit
                        Examiner = $selectedExaminer; Notes = $selectedNotes; Range = $range; Directory = $destination; MaxEvents = $MaxEvents
                        Privilege = $privilege; Silent = $Silent; TerminalProgress = (-not $NoMenu -or $ElevatedRun); Ascii = $Ascii
                    }
                    $result = Invoke-ForensicCollection @settings -ReturnFailedResult
                    $visitCount = ''
                    if ($null -ne $result.BrowserVisitCount) {
                        $visitCount = " $($result.BrowserVisitCount) visita(s) e $($result.BrowserDownloadCount) download(s) de navegador."
                    }
                    Write-ToolLog -Path $diag -Level INFO -Message "Caso $caseIdentifier. Estado $($result.Status). Pacote $($result.Path).$visitCount"
                    $summary = @("Coleta $($result.Status.ToLowerInvariant()). $($result.EventCount) evento(s).$visitCount", $result.Path)
                    $exportStatus = switch ($result.Status) {
                        'Concluído' { 'Completa' }
                        'Cancelado' { 'Cancelada' }
                        default { $result.Status }
                    }
                    if (-not $Silent) { $summary += @(Format-LogHarvestExportHistory -Status $exportStatus -History $result.ExportHistory) }
                    $folderToOpen = $result.Path
                    if ($result.Status -eq 'Falhou') {
                        $exitCode = 1
                        if ($Silent) {
                            $failures = $result.ExportHistory | Where-Object { $_.Status -eq 'Falhou' -and $_.Source -like 'Pacote / *' }
                            foreach ($failure in ($failures | ForEach-Object Details)) {
                                Write-Host "Falha na coleta forense. $failure" -ForegroundColor Red
                            }
                        }
                    }
                    if ($result.Status -eq 'Cancelado') {
                        foreach ($line in $summary) { Write-Host $line }
                        if ($ElevatedRun -and -not $Silent) { $null = Read-Host 'Pressione Enter para voltar à janela anterior' }
                        if ($NoMenu) { $exitCode = 130; break cases }
                        $index = $steps.Count - 1
                        continue operation
                    }
                }
                if (-not $Silent) { foreach ($line in $summary) { Write-Host $line } }
                if ($ElevatedRun -and -not $Silent) { $null = Read-Host 'Pressione Enter para voltar à janela anterior' }
                if (-not $NoMenu -and (Read-LogHarvestCompletion -Summary $summary -Directory $folderToOpen -FolderPrompt 'Abrir a pasta do caso?')) {
                    if ($MenuAction) { $MenuAction.Value = 'Menu'; break cases }
                    continue cases
                }
                break cases
            }
        }
        catch [System.Management.Automation.PipelineStoppedException] { throw }
        catch {
            $exitCode = 1
            Write-ToolLog -Path $diag -Level ERROR -Message "$($_.Exception) | $($_.ScriptStackTrace)"
            $message = "Falha na coleta forense. $($_.Exception.Message)"
            Write-Host $message -ForegroundColor Red
            if ($NoMenu -or -not (Read-LogHarvestCompletion -Summary @($message))) { break }
            if ($MenuAction) { $MenuAction.Value = 'Menu'; break }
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
