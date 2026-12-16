Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$script:Utf8Bom = [Text.UTF8Encoding]::new($true)

function Publish-CaseFile {
    param([string]$Temporary, [string]$Destination)

    if ([IO.File]::Exists($Destination)) { [IO.File]::Replace($Temporary, $Destination, [NullString]::Value) }
    else { [IO.File]::Move($Temporary, $Destination) }
}

function Write-CaseJson {
    <#
    .SYNOPSIS
    Grava dados estruturados do caso em UTF-8.
    .PARAMETER Path
    Destino do JSON.
    .PARAMETER Value
    Dados serializáveis.
    .EXAMPLE
    Write-CaseJson -Path $manifest -Value $metadata
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][ValidateNotNullOrEmpty()][string]$Path,
        [Parameter(Mandatory)][AllowEmptyCollection()][object]$Value
    )

    $json = ConvertTo-Json -InputObject $Value -Depth 8
    $destination = [IO.Path]::GetFullPath($Path)
    $temporary = "$destination.$([guid]::NewGuid().ToString('N')).tmp"
    try {
        [IO.File]::WriteAllText($temporary,$json + [Environment]::NewLine,$script:Utf8Bom)
        Publish-CaseFile $temporary $destination
    }
    finally { if ([IO.File]::Exists($temporary)) { [IO.File]::Delete($temporary) } }
}

function Write-CaseCsv {
    <#
    .SYNOPSIS
    Escreve a representação tabular da evidência.
    .PARAMETER Path
    Destino do CSV.
    .PARAMETER Rows
    Eventos em ordem de tempo.
    .PARAMETER Columns
    Colunas na ordem de exportação, inclusive quando a coleta estiver vazia.
    .EXAMPLE
    Write-CaseCsv -Path $timeline -Rows $events
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][ValidateNotNullOrEmpty()][string]$Path,
        [Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Rows,
        [string[]]$Columns = @('TimeCreatedUtc','TimeLocal','Platform','LogName','EventId','Level',
            'ProviderName','MachineName','UserId','Account','RemoteAddress','Message')
    )

    $encoding = 'UTF8'
    if ($PSVersionTable.PSVersion.Major -ge 6) { $encoding = 'utf8BOM' }
    $destination = [IO.Path]::GetFullPath($Path)
    $temporary = "$destination.$([guid]::NewGuid().ToString('N')).tmp"
    try {
        if ($Rows.Count -eq 0) {
            $header = '"' + ($Columns -join '";"') + '"'
            [IO.File]::WriteAllText($temporary,$header + [Environment]::NewLine,$script:Utf8Bom)
        }
        else {
            & {
                foreach ($row in $Rows) {
                    $fields = [ordered]@{}
                    foreach ($column in $Columns) {
                        $value = $row.$column
                        if ($value -is [string]) {
                            $value = $value -replace '[\r\n]+',' '
                            # A versão JSON preserva o conteúdo integral do registro.
                            if ($value -match '^\s*[=+@-]') { $value = "'" + $value }
                        }
                        $fields[$column] = $value
                    }
                    [pscustomobject]$fields
                }
            } | Export-Csv -LiteralPath $temporary -NoTypeInformation -Encoding $encoding -WarningAction SilentlyContinue -Delimiter ';'
        }
        Publish-CaseFile $temporary $destination
    }
    finally { if ([IO.File]::Exists($temporary)) { [IO.File]::Delete($temporary) } }
}

function Get-CaseIndicator {
    <#
    .SYNOPSIS
    Sinaliza eventos para revisão com base em regras de triagem.
    .PARAMETER Event
    Evento normalizado.
    .EXAMPLE
    Get-CaseIndicator -Event $event
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][psobject]$Event)

    if ($Event.Platform -eq 'Windows') {
        if (($Event.LogName -eq 'Security' -and $Event.EventId -eq 1102) -or
            ($Event.ProviderName -eq 'Microsoft-Windows-Eventlog' -and $Event.EventId -eq 104)) {
            'Limpeza de log registrada'
        }
        elseif ($Event.LogName -eq 'Security' -and $Event.EventId -eq 4720) { 'Criação de conta' }
        elseif ($Event.LogName -eq 'Security' -and $Event.EventId -eq 4698) { 'Criação de tarefa agendada' }
        elseif ($Event.LogName -eq 'System' -and $Event.EventId -eq 7045) { 'Instalação de serviço' }
        elseif ($Event.LogName -eq 'Security' -and $Event.EventId -eq 4625) { 'Falha de autenticação' }
        elseif ($Event.LogName -eq 'Microsoft-Windows-TaskScheduler/Operational' -and $Event.EventId -eq 106) { 'Registro de tarefa agendada' }
    }
    else {
        if ($Event.Message -match '(?i)\b(failed password|authentication failure)\b') { 'Falha de autenticação' }
        if ($Event.Message -match '(?i)\buseradd\b.*\bnew user\b') { 'Criação de conta' }
        if ($Event.Message -match '(?i)\b(?:install|upgrade)\s+[a-z0-9][a-z0-9+.-]+:[a-z0-9]+\s') { 'Alteração de pacote' }
        if ($Event.Message -match '(?i)\bsudo\b.*(not in sudoers|authentication failure|COMMAND=/(?:usr/)?bin/(?:bash|sh)\b)') { 'Uso de sudo para revisão' }
    }
}

function Get-CaseTriageSignals {
    param([object[]]$Records)

    $seen = @{}
    $failedLogons = @{}
    foreach ($record in $Records) {
        $event = $record.Event
        $key = "$($event.LogName)/$($record.RecordId)"
        if ($null -ne $record.RecordId) {
            if ($seen.ContainsKey($key)) { continue }
            $seen[$key] = $true
        }
        $signal = @(Get-CaseIndicator -Event $event)
        $references = @()
        if ($event.Platform -eq 'Windows') {
            switch ($event.LogName) {
                'Security' {
                    if ($event.EventId -eq 4697) { $signal += 'Instalação de serviço' }
                    if ($event.EventId -eq 4702) { $signal += 'Alteração de tarefa agendada' }
                    if ($event.EventId -in 4728,4732,4756) { $signal += 'Inclusão em grupo. Verificar o grupo de destino.' }
                }
                'Microsoft-Windows-TaskScheduler/Operational' {
                    if ($event.EventId -eq 140) { $signal += 'Alteração de tarefa agendada' }
                }
                'Microsoft-Windows-PowerShell/Operational' {
                    if ($record.ScriptMarker) { $signal += 'Marcador de codificação ou avaliação de código em ScriptBlock. Revisar contexto.' }
                }
                'Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational' {
                    if ($event.EventId -eq 1149) { $signal += 'Autenticação RDP registrada. Revisar origem e sessão.' }
                }
                'Microsoft-Windows-Windows Defender/Operational' {
                    if ($event.EventId -eq 1116) { $signal += 'Detecção registrada pelo Defender' }
                    if ($event.EventId -eq 5001) { $signal += 'Proteção em tempo real desativada' }
                }
            }
        }
        $logonFailure = ($event.LogName -eq 'Security' -and $event.EventId -eq 4625) -or
            ($event.Platform -eq 'Ubuntu' -and $event.Message -match '(?i)\bfailed password\b')
        $logonSuccess = ($event.LogName -eq 'Security' -and $event.EventId -eq 4624) -or
            ($event.Platform -eq 'Ubuntu' -and $event.Message -match '(?i)\baccepted \S+ for\b')
        $ip = $null
        if (($logonFailure -or $logonSuccess) -and $event.Account -and
            [Net.IPAddress]::TryParse($event.RemoteAddress, [ref]$ip)) {
            $identity = "$($event.MachineName)|$($event.Account)|$ip"
            if ($logonFailure) {
                if (-not $failedLogons.ContainsKey($identity)) { $failedLogons[$identity] = [Collections.Generic.Queue[object]]::new() }
                $queue = $failedLogons[$identity]
                $queue.Enqueue($record)
                if ($queue.Count -gt 5) { [void]$queue.Dequeue() }
            }
            elseif ($failedLogons.ContainsKey($identity)) {
                $queue = $failedLogons[$identity]
                $elapsed = [datetimeoffset]::Parse($event.TimeCreatedUtc) - [datetimeoffset]::Parse($queue.Peek().Event.TimeCreatedUtc)
                if ($queue.Count -eq 5 -and $elapsed.TotalMinutes -le 10) {
                    $signal += 'Cinco falhas seguidas de êxito na mesma conta e origem em até dez minutos.'
                    $references = @($queue | ForEach-Object {
                        [ordered]@{ Channel = $_.Event.LogName; EventId = $_.Event.EventId; RecordId = $_.RecordId }
                    })
                }
                $failedLogons.Remove($identity)
            }
        }
        foreach ($description in $signal) {
            [pscustomobject][ordered]@{
                TimeCreatedUtc = $event.TimeCreatedUtc; Channel = $event.LogName; EventId = $event.EventId
                RecordId = $record.RecordId; SourceKey = $record.SourceKey; Signal = $description
                RelatedRecords = $references
            }
        }
    }
}

function Add-CaseStep {
    <#
    .SYNOPSIS
    Registra o resultado de uma etapa no manifesto e no log.
    .PARAMETER Metadata
    Manifesto em construção.
    .PARAMETER Log
    Log da coleta.
    .PARAMETER Phase
    Fase do pacote.
    .PARAMETER Source
    Identificador da fonte.
    .PARAMETER Status
    Estado da operação.
    .PARAMETER Detail
    Diagnóstico ou resultado.
    .PARAMETER Files
    Caminhos dos arquivos gravados, relativos à pasta do caso.
    .EXAMPLE
    Add-CaseStep $case $log 'Eventos' 'System' 'Concluído' '3 eventos'
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][System.Collections.IDictionary]$Metadata,
        [Parameter(Mandatory)][ValidateNotNullOrEmpty()][string]$Log,
        [Parameter(Mandatory)][ValidateNotNullOrEmpty()][string]$Phase,
        [Parameter(Mandatory)][ValidateNotNullOrEmpty()][string]$Source,
        [Parameter(Mandatory)][ValidateSet('Concluído','Vazio','Ignorado','Atenção','Falhou','Cancelado')][string]$Status,
        [string]$Detail,
        [string[]]$Files = @()
    )

    $utc = [datetime]::UtcNow.ToString('o')
    $entry = [pscustomobject]@{ Utc = $utc; Phase = $Phase; Source = $Source; Status = $Status; Detail = $Detail; Files = $Files }
    $Metadata.Steps.Add($entry)
    $line = ('{0} [{1}] {2}/{3} {4}' -f $utc,$Status,$Phase,$Source,($Detail -replace '[\r\n]+',' '))
    [IO.File]::AppendAllText($Log,$line + [Environment]::NewLine,$script:Utf8Bom)
}

function Get-CaseExportHistory {
    param([object[]]$Steps)

    $exportSteps = $Steps | Where-Object { $_.Phase -ne 'Pacote' -or $_.Source -ne 'Resultado' }
    foreach ($group in ($exportSteps | Group-Object -Property Phase,Source)) {
        $entries = $group.Group
        $states = $entries.Status
        $files = @($entries | ForEach-Object { $_.Files } | Select-Object -Unique)
        $status = if ('Cancelado' -in $states) { 'Cancelada' }
        elseif ('Falhou' -in $states -or 'Atenção' -in $states) {
            if ($files.Count -or 'Concluído' -in $states) { 'Parcial' } else { 'Falhou' }
        }
        elseif ('Concluído' -in $states) { 'Completa' }
        elseif ('Vazio' -in $states) { 'Sem resultados' }
        else { 'Ignorada' }
        [pscustomobject]@{
            Source = "$($entries[0].Phase) / $($entries[0].Source)"
            Status = $status
            Details = @($entries.Detail | Where-Object { $_ } | Select-Object -Unique)
            Files = $files
        }
    }
}

Export-ModuleMember -Function Write-CaseJson, Write-CaseCsv, Get-CaseIndicator, Get-CaseTriageSignals, Add-CaseStep, Get-CaseExportHistory
