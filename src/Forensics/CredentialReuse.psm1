Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Get-ObservedValue {
    param($Value)
    $text = ([string]$Value).Trim()
    if ($text -notin '','-','(null)','unknown') { return $text }
    return ''
}

function Get-CredentialReuseReport {
    param([Parameter(Mandatory)]$Storage, [Parameter(Mandatory)]$Audit, [Parameter(Mandatory)][string]$ComputerName)

    $storeNumber = 0
    $stores = @(foreach ($store in $Storage.Stores) {
        $storeNumber++
        if ($store.Status -eq 'Present') {
            [pscustomobject]@{ StoreIndex = $storeNumber; Application = [string]$store.Application; Store = [string]$store.Store }
        }
    })
    $policies = @(foreach ($policy in $Storage.WindowsPolicies) {
        [pscustomobject]@{ Application = [string]$policy.Application; Scope = [string]$policy.Scope; Policy = [string]$policy.Policy; Status = [string]$policy.Status }
    })
    $uncertain = @($Storage.Stores | Where-Object Status -in 'Unavailable','SkippedLink','UnexpectedType').Count
    $rows = @(foreach ($failure in $Audit.Failures) {
        if ($failure.LogonType -notin 3,4,5 -or '0xC000006A' -notin @($failure.Status,$failure.SubStatus)) { continue }
        $account = Get-ObservedValue $failure.Account
        $domain = Get-ObservedValue $failure.Domain
        $workstation = Get-ObservedValue $failure.Workstation
        if ($workstation -in 'localhost','127.0.0.1','::1') { $workstation = '' }
        $process = Get-ObservedValue $failure.Process
        $hostName = Get-ObservedValue $failure.RecordedOn
        $address = ''
        $parsed = $null
        if ([Net.IPAddress]::TryParse([string]$failure.RemoteAddress,[ref]$parsed)) {
            if ($parsed.IsIPv4MappedToIPv6) { $parsed = $parsed.MapToIPv4() }
            if (-not $parsed.Equals([Net.IPAddress]::Any) -and -not $parsed.Equals([Net.IPAddress]::IPv6Any)) { $address = $parsed.ToString() }
        }
        $remoteIp = $address -and -not [Net.IPAddress]::IsLoopback($parsed)
        $origin = if ($remoteIp -and $workstation -eq $ComputerName) { $address }
        elseif ($workstation) { $workstation }
        elseif ($remoteIp) { $address }
        elseif ($hostName -and $process -and ($failure.LogonType -in 4,5 -or $address)) { $hostName }
        $applies = $origin -and $origin -eq $ComputerName
        $context = if (-not $applies) { 'Sem inventário da origem' }
        elseif ($stores.Count) { 'Indicadores presentes' }
        elseif ($uncertain -or -not $Storage.Stores.Count) { 'Inconclusivo' }
        else { 'Nenhum indicador observado' }
        $linked = $failure.PasswordChangeRecordId -and $failure.PasswordChangeEventId -in 4723,4724 -and $failure.PasswordChangeUtc
        $priority = if (-not $account -or -not $origin) { 'Inconclusivo' }
        elseif (-not $linked) { 'Media' }
        elseif ($context -eq 'Inconclusivo') { 'Inconclusivo' }
        elseif ($context -eq 'Indicadores presentes') { 'Alta' }
        else { 'Baixa' }
        $change = if ($linked) {
            [pscustomobject]@{
                TimeUtc = $failure.PasswordChangeUtc; Host = $failure.PasswordChangeRecordedOn
                Channel = 'Security'; EventId = $failure.PasswordChangeEventId
                RecordId = [string]$failure.PasswordChangeRecordId; MatchBasis = $failure.MatchBasis
                Source = if ($failure.PSObject.Properties['PasswordChangeSource']) { $failure.PasswordChangeSource }
            }
        }
        [pscustomobject]@{
            Priority = $priority; Account = $account; Domain = $domain; Origin = [string]$origin; Workstation = $workstation
            RemoteAddress = $address; Process = $process; RecordedOn = $hostName; LogonType = [int]$failure.LogonType
            Context = $context; TimeUtc = $failure.TimeUtc; RecordId = $failure.FailureRecordId; Change = $change
            TargetSid = if ($failure.PSObject.Properties['TargetSid']) { $failure.TargetSid }
        }
    })

    $counts = [ordered]@{ Alta = 0; Media = 0; Baixa = 0; Inconclusivo = 0 }
    $signals = @(foreach ($priority in @($counts.Keys)) {
        $matching = @($rows | Where-Object Priority -eq $priority)
        foreach ($group in ($matching | Group-Object Domain,Account,Origin,Workstation,RemoteAddress,Process,RecordedOn,LogonType,Context | Sort-Object Count -Descending)) {
            $counts[$priority]++
            $ordered = @($group.Group | Sort-Object TimeUtc,RecordId)
            $first = $ordered[0]
            [pscustomobject]@{
                Priority = $priority; Account = $first.Account; Domain = $first.Domain; Origin = $first.Origin
                Workstation = $first.Workstation; RemoteAddress = $first.RemoteAddress; Process = $first.Process
                RecordedOn = $first.RecordedOn; LogonType = $first.LogonType; FailureCount = $ordered.Count
                FirstUtc = $first.TimeUtc; LastUtc = $ordered[-1].TimeUtc; RepositoryContext = $first.Context
                StoreReferences = @(if ($first.Context -eq 'Indicadores presentes') { $stores | ForEach-Object StoreIndex })
                Evidence = @(foreach ($row in $ordered) {
                    [pscustomobject]@{
                        Channel = 'Security'; EventId = 4625; Host = $row.RecordedOn; RecordId = [string]$row.RecordId
                        TimeUtc = $row.TimeUtc; Change = $row.Change; TargetSid = $row.TargetSid
                    }
                })
                Notice = 'Indício de possível reuso de credencial antiga. Não confirma a existência de senha salva para este serviço específico. Requer verificação manual.'
            }
        }
    })
    [pscustomobject]@{
        SchemaVersion = 1; ComputerName = $ComputerName; Counts = $counts; Signals = $signals
        MachineContext = [pscustomobject]@{ ObservedUtc = $Storage.CapturedUtc; PresentIndicators = $stores.Count; InconclusiveStores = $uncertain; Stores = $stores; WindowsPolicies = $policies }
    }
}

function Write-CredentialReuseHtml {
    param([string]$Path, $Report)

    $rows = foreach ($signal in $Report.Signals) {
        $references = foreach ($event in $signal.Evidence) {
            "$($event.Host) / Security / 4625 / $($event.RecordId)"
            if ($event.Change) { "$($event.Change.Host) / Security / $($event.Change.EventId) / $($event.Change.RecordId)" }
        }
        $values = @(
            ($signal.Priority -replace '^Media$','Média'), "$($signal.Domain)\$($signal.Account)", $signal.Origin, $signal.Process,
            "$($signal.FailureCount) / tipo $($signal.LogonType)", "$($signal.FirstUtc) – $($signal.LastUtc)",
            "$($signal.RepositoryContext) $($signal.StoreReferences -join ', ')", ($references -join ' · '), $signal.Notice
        )
        '<tr>' + (($values | ForEach-Object { '<td>' + [Net.WebUtility]::HtmlEncode([string]$_) + '</td>' }) -join '') + '</tr>'
    }
    $html = @"
<!doctype html><html lang="pt-BR"><meta charset="utf-8"><title>Possível reuso de credencial antiga</title>
<style>body{font:15px system-ui;margin:2rem}table{border-collapse:collapse}th,td{border:1px solid #b8c0cc;padding:.5rem;text-align:left;vertical-align:top;overflow-wrap:anywhere}th{background:#eef1f5}</style>
<h1>Possível reuso de credencial antiga</h1>
<p>Alta: $($Report.Counts.Alta) · Média: $($Report.Counts.Media) · Baixa: $($Report.Counts.Baixa) · Inconclusivo: $($Report.Counts.Inconclusivo)</p>
<table><thead><tr><th>Prioridade</th><th>Conta</th><th>Origem</th><th>Processo</th><th>Falhas</th><th>Janela UTC</th><th>Contexto da máquina</th><th>Evidência</th><th>Observação</th></tr></thead><tbody>$($rows -join "`n")</tbody></table>
<h2>Próximos passos</h2>
<ul><li>Revise serviços e tarefas agendadas que usam a conta afetada.</li><li>Verifique mapeamentos de rede, scripts e aplicações na origem observada.</li><li>Quando aplicável, atualize a senha salva pela interface normal do navegador ou do Gerenciador de Credenciais.</li></ul></html>
"@
    $tmp = "$Path.$([guid]::NewGuid().ToString('N')).tmp"
    try {
        [IO.File]::WriteAllText($tmp, $html, [Text.UTF8Encoding]::new($false))
        [IO.File]::Move($tmp,$Path)
    }
    finally { if ([IO.File]::Exists($tmp)) { [IO.File]::Delete($tmp) } }
}

Export-ModuleMember -Function Get-CredentialReuseReport,Write-CredentialReuseHtml
