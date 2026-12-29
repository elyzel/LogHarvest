Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

Import-Module (Join-Path $PSScriptRoot 'Terminal.Input.psm1')
Import-Module (Join-Path $PSScriptRoot '../Common/TimeRange.psm1')

function Read-LogHarvestDecision {
    param([Parameter(Mandatory)][string]$Prompt)

    while ($true) {
        $answer = Read-Host "$Prompt [S] Sim  [N] Não  [B] Voltar"
        if ($null -eq $answer) { return 'Quit' }
        switch ($answer.Trim()) {
            'S' { return 'Yes' }
            'N' { return 'No' }
            'B' { return 'Back' }
            default { Write-Host 'Responda S, N ou B.' -ForegroundColor Yellow }
        }
    }
}

function Read-LogHarvestField {
    param(
        [Parameter(Mandatory)][string]$Prompt,
        [string]$Current,
        [string]$Pattern = '^.+$',
        [string]$InvalidMessage = 'Preencha o campo para continuar.',
        [switch]$Optional
    )

    while ($true) {
        $label = "$Prompt ([B] Voltar)"
        if ($Current -and $Optional) { $label += " Valor atual: $Current. [Enter] Limpar" }
        elseif ($Current) { $label += " [Enter] Manter: $Current" }
        $answer = Read-Host $label
        if ($null -eq $answer) { return @{ Action = 'Quit' } }
        $value = $answer.Trim()
        if ($value -eq 'B') { return @{ Action = 'Back' } }
        if (-not $value -and -not $Optional) { $value = $Current }
        if (($Optional -and -not $value) -or ($value -match $Pattern)) {
            return @{ Action = 'Next'; Value = $value }
        }
        Write-Host $InvalidMessage -ForegroundColor Yellow
    }
}

function Read-LogHarvestPeriod {
    param(
        [Parameter(Mandatory)][string]$Title,
        [string]$Current,
        [hashtable]$Dates = @{},
        [psobject]$PreviousRange,
        [switch]$Fixed,
        [switch]$Ascii
    )

    $period = $Current
    $resumeDates = $period -eq 'Custom' -and $null -ne $PreviousRange
    do {
        if (-not $Fixed -and -not $resumeDates) {
            $period = Read-LogHarvestChoice -Title $Title -Options @(Get-PeriodOption) -Selected $period -Ascii:$Ascii
            if (-not $period) { return @{ Action = 'Quit' } }
            if ($period -eq 'Back') { return @{ Action = 'Back' } }
        }
        $action = 'Quit'
        $dateState = if ($resumeDates) { $PreviousRange }
        $resumeDates = $false
        $range = Get-TimeRange -Period $period @Dates -Interactive -Navigation ([ref]$action) -PreviousRange $dateState
        if ($range) { return @{ Action = 'Next'; Period = $period; Range = $range } }
    } while ($action -eq 'Back' -and -not $Fixed)

    return @{ Action = $action }
}

function Format-LogHarvestExportHistory {
    param([string]$Status, [object[]]$History)

    if (-not $History.Count) { return }
    $labels = [ordered]@{
        'Falhou' = 'falha','falhas'
        'Parcial' = 'parcial','parciais'
        'Completa' = 'completa','completas'
        'Sem resultados' = 'sem resultados','sem resultados'
        'Ignorada' = 'ignorada','ignoradas'
        'Cancelada' = 'cancelada','canceladas'
        'Não executada' = 'não executada','não executadas'
    }
    ''
    "EXPORTAÇÃO $($Status.ToUpperInvariant())"
    $counts = foreach ($state in $labels.Keys) {
        $count = @($History | Where-Object Status -eq $state).Count
        if ($count -or $state -in 'Falhou','Parcial','Completa','Sem resultados') {
            $singular, $plural = $labels[$state]
            $label = if ($count -eq 1) { $singular } else { $plural }
            "$count $label"
        }
    }
    $counts -join ' | '

    foreach ($state in $labels.Keys) {
        $entries = @($History | Where-Object Status -eq $state)
        if (-not $entries.Count) { continue }
        ''
        $state.ToUpperInvariant()
        foreach ($entry in $entries) {
            "  $($entry.Source)"
            foreach ($detail in $entry.Details) {
                if ($detail) { "    $($detail -replace '[\r\n]+', ' ')" }
            }
            foreach ($file in $entry.Files) { "    Arquivo  $file" }
        }
    }
}

function Open-UbuntuLogHarvestFolder {
    param([string]$Directory)

    $PSNativeCommandUseErrorActionPreference = $false
    $currentUid = & /usr/bin/id -u 2>$null
    if ($LASTEXITCODE -ne 0) { return $false }
    if ($currentUid -ne '0') {
        & /bin/sh -c 'exec xdg-open "$1" </dev/null >/dev/null 2>&1' sh $Directory 2>$null
        return $LASTEXITCODE -eq 0
    }

    $user = $env:SUDO_USER
    if ([string]::IsNullOrWhiteSpace($user) -or $user -eq 'root') { return $false }
    $uid = & /usr/bin/id -u -- $user 2>$null
    if ($LASTEXITCODE -ne 0 -or $uid -notmatch '^[1-9][0-9]*$') { return $false }

    $session = & /usr/bin/loginctl show-user $uid --property=Display --value 2>$null
    if ($LASTEXITCODE -ne 0 -or -not $session) { return $false }
    $type = & /usr/bin/loginctl show-session $session --property=Type --value 2>$null
    if ($LASTEXITCODE -ne 0 -or $type -notin 'wayland', 'x11') { return $false }

    # O gerenciador systemd do usuário já tem o ambiente gráfico importado pela sessão.
    $open = @'
exec </dev/null >/dev/null 2>&1
parent=${1%/*}
[ -x "${parent:-/}" ] && [ -d "$1" ] || exit 1
[ -r "$1" ] && [ -x "$1" ] || exit 77
/usr/bin/env -i PATH=/usr/bin:/bin "XDG_RUNTIME_DIR=/run/user/$2" \
    "DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$2/bus" \
    /usr/bin/systemd-run --user --wait --quiet --collect --expand-environment=no --service-type=oneshot \
    --property=TimeoutStartSec=10s --property=StandardOutput=null --property=StandardError=null \
    /usr/bin/xdg-open "$1" || exit 1
'@
    $runAsUser = @('--user', $user, '--', '/bin/sh', '-c', $open, 'sh', $Directory, $uid)
    & /usr/sbin/runuser @runAsUser *> $null
    $openStatus = $LASTEXITCODE
    if ($openStatus -ne 77) { return $openStatus -eq 0 }

    $target = & /usr/bin/realpath -e -- $Directory 2>$null
    if ($LASTEXITCODE -ne 0 -or -not $target) { return $false }
    $metadata = & /usr/bin/stat -Lc '%d:%i %u %a' -- $target 2>$null
    if ($LASTEXITCODE -ne 0 -or $metadata -notmatch '^\d+:\d+ 0 [57][0-7]{2}$') { return $false }
    $answer = Read-Host "A conta '$user' não consegue abrir '$target'. Transferir apenas o dono dessa pasta para '$user'? [s/N]"
    if ($null -eq $answer -or $answer.Trim() -ne 'S') { return $false }

    # Prende a operação ao diretório aberto e evita seguir um caminho redirecionado.
    $grant = @'
exec 3<"$1" || exit 1
[ -d /proc/self/fd/3 ] && [ "$(/usr/bin/readlink -- /proc/self/fd/3)" = "$1" ] || exit 1
[ "$(/usr/bin/stat -Lc '%d:%i %u %a' -- /proc/self/fd/3)" = "$3" ] || exit 1
exec /usr/bin/chown --from=0 -- "$2" /proc/self/fd/3
'@
    & /bin/sh -c $grant sh $target $uid $metadata *> $null
    if ($LASTEXITCODE -ne 0) { return $false }
    & /usr/sbin/runuser @runAsUser *> $null
    return $LASTEXITCODE -eq 0
}

function Read-LogHarvestCompletion {
    param(
        [string[]]$Summary,
        [string]$Directory,
        [string]$FolderPrompt = 'Abrir a pasta de destino?'
    )

    $openFolder = [bool]$Directory
    while ($true) {
        if ($openFolder) {
            $answer = Read-LogHarvestDecision -Prompt $FolderPrompt
            if ($answer -eq 'Quit') { return $false }
            if ($answer -eq 'Back') {
                foreach ($line in $Summary) { Write-Host $line }
                continue
            }
            if ($answer -eq 'Yes') {
                try {
                    if ([Environment]::OSVersion.Platform -eq [PlatformID]::Win32NT) {
                        Invoke-Item -LiteralPath $Directory -ErrorAction Stop | Out-Host
                    }
                    else {
                        if (-not (Open-UbuntuLogHarvestFolder -Directory $Directory)) { Write-Host $Directory }
                    }
                }
                catch [System.Management.Automation.PipelineStoppedException] { throw }
                catch {
                    if ([Environment]::OSVersion.Platform -eq [PlatformID]::Win32NT) {
                        Write-Warning "Não foi possível abrir a pasta. $($_.Exception.Message)"
                    }
                    else { Write-Host $Directory }
                }
            }
        }
        $answer = Read-LogHarvestDecision -Prompt 'Voltar ao menu inicial?'
        if ($answer -ne 'Back') { return $answer -eq 'Yes' }
        if (-not $openFolder) {
            foreach ($line in $Summary) { Write-Host $line }
        }
    }
}

Export-ModuleMember -Function Read-LogHarvestDecision, Read-LogHarvestField, Read-LogHarvestPeriod, Read-LogHarvestCompletion, Format-LogHarvestExportHistory
