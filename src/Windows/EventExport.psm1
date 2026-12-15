Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$script:BrazilianCulture = [cultureinfo]::GetCultureInfo('pt-BR')
$script:Utf8Bom = [Text.UTF8Encoding]::new($true)
$script:Columns = @('TimeCreated', 'Id', 'Level', 'LevelDisplayName', 'ProviderName', 'LogName', 'MachineName', 'UserId', 'Message')
$script:QuickColumns = @('TimeCreated', 'Id', 'Level', 'ProviderName', 'LogName', 'MachineName', 'UserId', 'RecordId')

function Export-NativeEventLog {
    <#
    .SYNOPSIS
    Exporta registros originais de um canal e confere todos os RecordIds selecionados.
    .PARAMETER Path
    Caminho temporário para o EVTX.
    .PARAMETER LogName
    Canal de origem.
    .PARAMETER Start
    Início do intervalo.
    .PARAMETER End
    Fim do intervalo.
    .PARAMETER Events
    Registros selecionados na consulta original.
    .PARAMETER Id
    IDs usados na consulta original.
    .PARAMETER Level
    Níveis usados na consulta original.
    .PARAMETER OnValidationProgress
    Recebe o número de IDs conferidos e o total esperado.
    .EXAMPLE
    Export-NativeEventLog -Path $arquivo -LogName System -Start $inicio -End $fim -Events $eventos
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][ValidateNotNullOrEmpty()][string]$Path,
        [Parameter(Mandatory)][ValidateNotNullOrEmpty()][string]$LogName,
        [Parameter(Mandatory)][datetime]$Start,
        [Parameter(Mandatory)][datetime]$End,
        [Parameter(Mandatory)][ValidateNotNullOrEmpty()][object[]]$Events,
        [ValidateRange(0, 65535)][int[]]$Id,
        [ValidateRange(1, 5)][int[]]$Level,
        [scriptblock]$OnValidationProgress
    )

    if ($LogName -eq '*') { throw 'EVTX está disponível apenas para um canal por vez.' }
    $utcStart = $Start.ToUniversalTime().ToString('o', [cultureinfo]::InvariantCulture)
    $utcEnd = $End.ToUniversalTime().ToString('o', [cultureinfo]::InvariantCulture)
    $endAge = [long][math]::Max(0, [math]::Floor(([datetime]::UtcNow - $End.ToUniversalTime()).TotalMilliseconds))
    $recordIds = [Collections.Generic.HashSet[long]]::new()
    $firstRecord = [long]::MaxValue
    $lastRecord = [long]::MinValue
    foreach ($event in $Events) {
        if ($null -eq $event.RecordId -or -not $recordIds.Add([long]$event.RecordId)) {
            throw 'O canal não retornou IDs de registro únicos para exportar EVTX.'
        }
        $firstRecord = [math]::Min($firstRecord, [long]$event.RecordId)
        $lastRecord = [math]::Max($lastRecord, [long]$event.RecordId)
    }

    # O Windows calcula timediff no momento da exportação. As datas UTC também
    # delimitam a janela para manter os mesmos limites da consulta original.
    $predicates = @(
        "TimeCreated[timediff(@SystemTime) >= $endAge and @SystemTime >= '$utcStart' and @SystemTime <= '$utcEnd']"
        "EventRecordID >= $firstRecord"
        "EventRecordID <= $lastRecord"
    )
    if ($null -ne $Id -and $Id.Count -gt 0) { $predicates += '(' + (($Id | ForEach-Object { "EventID=$_" }) -join ' or ') + ')' }
    if ($Level) { $predicates += '(' + (($Level | ForEach-Object { "Level=$_" }) -join ' or ') + ')' }
    $xpath = '*[System[' + ($predicates -join ' and ') + ']]'

    $nativeOutput = @(& "$env:SystemRoot\System32\wevtutil.exe" epl $LogName $Path "/q:$xpath" 2>&1)
    if ($LASTEXITCODE -ne 0) {
        throw "O Windows não conseguiu exportar '$LogName' para EVTX (código $LASTEXITCODE). $($nativeOutput -join ' ')"
    }

    $unexpectedRecord = $false
    $checked = 0
    $validated = 0
    if ($OnValidationProgress) { $null = & $OnValidationProgress 0 $Events.Count }
    $reader = [Diagnostics.Eventing.Reader.EventLogReader]::new(
        $Path, [Diagnostics.Eventing.Reader.PathType]::FilePath)
    try {
        $reader.BatchSize = 128
        while ($null -ne ($event = $reader.ReadEvent())) {
            try {
                $recordId = $event.RecordId
                if ($null -ne $recordId -and $recordIds.Remove([long]$recordId)) {
                    $validated++
                }
                else { $unexpectedRecord = $true }
                $checked++
                if ($OnValidationProgress -and ($checked % 32) -eq 0) {
                    $null = & $OnValidationProgress $validated $Events.Count
                }
            }
            finally { $event.Dispose() }
        }
    }
    finally { $reader.Dispose() }
    if ($recordIds.Count -ne 0 -or $unexpectedRecord) {
        throw 'Os registros mudaram entre a consulta e a exportação EVTX. Tente novamente.'
    }
    if ($OnValidationProgress) { $null = & $OnValidationProgress $validated $Events.Count }
}

function Export-LogEvent {
    <#
    .SYNOPSIS
    Grava a exportação completa antes de publicar o arquivo final.
    .PARAMETER Events
    Registros normalizados ou metadados para EVTX.
    .PARAMETER Format
    Formato de exportação.
    .PARAMETER Quick
    Usa o conjunto de colunas da extração rápida.
    .PARAMETER Directory
    Pasta de destino validada.
    .PARAMETER LogType
    Chave do catálogo usada no nome do arquivo.
    .PARAMETER LogName
    Canal consultado.
    .PARAMETER Start
    Início do intervalo.
    .PARAMETER End
    Fim do intervalo.
    .PARAMETER Id
    IDs usados para consultar os eventos.
    .PARAMETER Level
    Níveis usados para consultar os eventos.
    .PARAMETER OnValidationProgress
    Recebe o número de IDs conferidos e o total esperado durante a validação de EVTX.
    .EXAMPLE
    Export-LogEvent -Events $eventos -Format csv -Directory $pasta -LogType System -LogName System -Start $inicio -End $fim
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][ValidateNotNullOrEmpty()][object[]]$Events,
        [Parameter(Mandatory)][ValidateSet('csv', 'json', 'txt', 'html', 'evtx')][string]$Format,
        [Parameter(Mandatory)][ValidateNotNullOrEmpty()][string]$Directory,
        [Parameter(Mandatory)][ValidateNotNullOrEmpty()][string]$LogType,
        [Parameter(Mandatory)][ValidateNotNullOrEmpty()][string]$LogName,
        [Parameter(Mandatory)][datetime]$Start,
        [Parameter(Mandatory)][datetime]$End,
        [ValidateRange(0, 65535)][int[]]$Id,
        [ValidateRange(1, 5)][int[]]$Level,
        [switch]$Quick,
        [scriptblock]$OnValidationProgress
    )

    $Format = $Format.ToLowerInvariant()
    $invalid = '[' + [regex]::Escape((-join [IO.Path]::GetInvalidFileNameChars())) + ']'
    $timestamp = (Get-Date).ToString('yyyyMMdd-HHmm', [cultureinfo]::InvariantCulture)
    $baseName = ('{0}_{1}_{2}' -f $LogType, $timestamp, [Environment]::MachineName) -replace $invalid, '_'
    if ($Quick) { $baseName += '_metadados' }
    $tempPath = Join-Path $Directory ('.winlog-' + [guid]::NewGuid().ToString('N') + '.' + $Format)
    $writer = $null
    try {
        if ($Format -eq 'evtx') {
            $filters = @{}
            if ($null -ne $Id -and $Id.Count -gt 0) { $filters.Id = $Id }
            if ($null -ne $Level -and $Level.Count -gt 0) { $filters.Level = $Level }
            Export-NativeEventLog -Path $tempPath -LogName $LogName -Start $Start -End $End -Events $Events @filters -OnValidationProgress $OnValidationProgress
        }
        else {
            $columns = $script:Columns
            $dateFormat = 'dd/MM/yyyy HH:mm'
            if ($Quick) {
                $columns = $script:QuickColumns
                $dateFormat = 'o'
            }
            $flattenMessage = $Format -eq 'csv' -and -not $Quick
            $readRows = {
                foreach ($event in $Events) {
                    $row = [ordered]@{}
                    foreach ($column in $columns) { $row[$column] = $event.$column }
                    if ($null -ne $event.TimeCreated) {
                        $row.TimeCreated = $event.TimeCreated.ToString($dateFormat, $script:BrazilianCulture)
                    }
                    if ($flattenMessage) { $row.Message = $row.Message -replace '[\r\n]+', ' ' }
                    [pscustomobject]$row
                }
            }

            switch ($Format) {
                'csv' {
                    $encoding = 'UTF8'
                    if ($PSVersionTable.PSVersion.Major -ge 6) { $encoding = 'utf8BOM' }
                    & $readRows | Export-Csv -LiteralPath $tempPath -NoTypeInformation -WarningAction SilentlyContinue -Encoding $encoding -Delimiter $script:BrazilianCulture.TextInfo.ListSeparator
                }
                'json' {
                    $json = ConvertTo-Json -InputObject @(& $readRows) -Depth 5
                    [IO.File]::WriteAllText($tempPath, $json + [Environment]::NewLine, $script:Utf8Bom)
                }
                'txt' {
                    $writer = [IO.StreamWriter]::new($tempPath, $false, $script:Utf8Bom)
                    & $readRows | ForEach-Object {
                        $row = $_
                        $writer.WriteLine(('=' * 72))
                        foreach ($column in $columns) {
                            if ($column -eq 'Message') {
                                $writer.WriteLine('Mensagem')
                                $writer.WriteLine([string]$row.Message)
                            }
                            else {
                                $writer.WriteLine(('{0,-17} {1}' -f $column, $row.$column))
                            }
                        }
                        $writer.WriteLine()
                    }
                }
                'html' {
                    $writer = [IO.StreamWriter]::new($tempPath, $false, $script:Utf8Bom)
                    $writer.WriteLine('<!doctype html><html lang="pt-BR"><meta charset="utf-8"><title>Eventos do Windows</title>')
                    $writer.WriteLine('<style>body{font:15px system-ui;background:#f4f6f8;color:#17212b;margin:2rem}table{border-collapse:collapse;width:100%;background:white}th,td{border:1px solid #dbe2e9;padding:.55rem;text-align:left;vertical-align:top}th{background:#16324f;color:white}tr:nth-child(even){background:#eef4f8}td:last-child{white-space:pre-wrap;overflow-wrap:anywhere}</style>')
                    $writer.WriteLine('<h1>Eventos do Windows</h1><table><thead><tr>')
                    foreach ($column in $columns) { $writer.WriteLine("<th>$column</th>") }
                    $writer.WriteLine('</tr></thead><tbody>')
                    & $readRows | ForEach-Object {
                        $row = $_
                        $writer.Write('<tr>')
                        foreach ($column in $columns) {
                            $encoded = [System.Net.WebUtility]::HtmlEncode([string]$row.$column)
                            $writer.Write("<td>$encoded</td>")
                        }
                        $writer.WriteLine('</tr>')
                    }
                    $writer.WriteLine('</tbody></table></html>')
                }
            }
        }

        if ($null -ne $writer) {
            $writer.Dispose()
            $writer = $null
        }

        # File.Move falha se o destino já existir, inclusive entre processos.
        for ($index = 1; ; $index++) {
            $name = $baseName
            if ($index -gt 1) { $name += '_{0:D2}' -f $index }
            $path = Join-Path $Directory "$name.$Format"
            try {
                [IO.File]::Move($tempPath, $path)
                return $path
            }
            catch [IO.IOException] {
                if (-not [IO.File]::Exists($path)) { throw }
            }
        }
    }
    finally {
        try {
            if ($null -ne $writer) { $writer.Dispose() }
        }
        finally {
            if ([IO.File]::Exists($tempPath)) {
                try { [IO.File]::Delete($tempPath) }
                catch [IO.IOException] { Write-Verbose "Não foi possível limpar '$tempPath'." }
                catch [UnauthorizedAccessException] { Write-Verbose "Não foi possível limpar '$tempPath'." }
            }
        }
    }
}

Export-ModuleMember -Function Export-LogEvent
