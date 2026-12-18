Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Get-AccountKey {
    param([string]$Domain, [string]$Account)
    $Domain = $Domain.Trim()
    $Account = $Account.Trim()
    if ($Domain -and $Domain -ne '-' -and $Account -and $Account -ne '-') { "$Domain\$Account" }
}

function Test-DomainAccount {
    param([string]$Domain, [string]$Computer)
    $shortName = ($Computer -split '\.', 2)[0]
    $Domain -and $Domain -notin '-','.','BUILTIN','NT AUTHORITY','NT SERVICE','WORKGROUP','MicrosoftAccount','AzureAD',$Computer,$shortName
}

function Get-DomainPasswordChanges {
    param([object[]]$Events, [string]$ComputerName)
    foreach ($event in $Events) {
        $fields = $event.PasswordAudit
        if ($event.Id -notin 4723,4724 -or -not $fields -or -not $fields['AuditSuccess'] -or
            -not $event.TimeCreated -or $event.RecordId -le 0 -or ($event.MachineName -split '\.',2)[0] -ne $ComputerName) { continue }
        $account = [string]$fields['TargetUserName']
        $domain = [string]$fields['TargetDomainName']
        $sid = [string]$fields['TargetSid']
        if (-not (Get-AccountKey $domain $account) -or -not (Test-DomainAccount $domain $event.MachineName) -or
            $sid -notmatch '^S-1-5-21-(?:\d+-){3}\d+$') { continue }
        [pscustomobject]@{
            TimeUtc = $event.TimeCreated.ToUniversalTime().ToString('o'); Host = $event.MachineName
            EventId = $event.Id; RecordId = [string]$event.RecordId; Channel = 'Security'
            Account = $account; Domain = $domain; TargetSid = $sid
        }
    }
}

function Import-DomainPasswordChanges {
    param([string]$Path, [string]$CaseId)
    $file = Get-Item -LiteralPath $Path -ErrorAction Stop
    if ($file -isnot [IO.FileInfo] -or $file.Extension -ne '.json') { throw 'Informe um arquivo JSON de eventos do controlador.' }
    $stream = [IO.File]::OpenRead($file.FullName)
    try {
        $hash = (Get-FileHash -InputStream $stream -Algorithm SHA256).Hash
        $stream.Position = 0
        $reader = [IO.StreamReader]::new($stream)
        try { $document = $reader.ReadToEnd() | ConvertFrom-Json }
        finally { $reader.Dispose() }
    }
    finally { $stream.Dispose() }
    if ($document.SchemaVersion -ne 1 -or $document.CaseId -ne $CaseId -or -not $document.ComputerName -or $document.Changes -isnot [array]) {
        throw 'Arquivo de controlador inválido ou associado a outro caso.'
    }
    $changes = @(foreach ($row in $document.Changes) {
        if (($row.TimeUtc -is [datetime] -and $row.TimeUtc.Kind -eq [DateTimeKind]::Unspecified) -or
            ($row.TimeUtc -is [string] -and $row.TimeUtc -notmatch '(?:Z|[+-]\d{2}:\d{2})$')) {
            throw 'O evento de controlador precisa informar o fuso do horário.'
        }
        $at = [datetimeoffset]$row.TimeUtc
        if ($row.Channel -ne 'Security' -or $row.EventId -notin 4723,4724 -or [string]$row.RecordId -notmatch '^[1-9]\d*$' -or
            ([string]$row.Host -split '\.',2)[0] -ne $document.ComputerName -or
            -not (Get-AccountKey $row.Domain $row.Account) -or -not (Test-DomainAccount $row.Domain $row.Host) -or
            $row.TargetSid -notmatch '^S-1-5-21-(?:\d+-){3}\d+$') { throw 'O arquivo contém um evento de controlador inválido.' }
        [pscustomobject]@{
            TimeUtc = $at.UtcDateTime.ToString('o'); Host = [string]$row.Host; Channel = 'Security'
            EventId = [int]$row.EventId; RecordId = [string]$row.RecordId
            Account = [string]$row.Account; Domain = [string]$row.Domain; TargetSid = [string]$row.TargetSid
        }
    })
    [pscustomobject]@{
        SchemaVersion = 1; CaseId = $CaseId; ComputerName = [string]$document.ComputerName
        SourceFile = $file.Name; SHA256 = $hash; Changes = $changes
    }
}

function Get-PasswordChangeAudit {
    [CmdletBinding()]
    param([Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Events, [object[]]$DomainChanges = @())

    $bySid = @{}
    $byAccount = @{}
    $domainBySid = @{}
    $domainByAccount = @{}
    $domainAccountSids = @{}
    $timeline = @($Events) + @(foreach ($row in $DomainChanges) {
        $qualified = Get-AccountKey $row.Domain $row.Account
        if ($domainAccountSids.ContainsKey($qualified) -and $domainAccountSids[$qualified] -ne $row.TargetSid) {
            $domainAccountSids[$qualified] = ''
        }
        else { $domainAccountSids[$qualified] = $row.TargetSid }
        [pscustomobject]@{
            TimeCreated = ([datetimeoffset]$row.TimeUtc).UtcDateTime; Id = $row.EventId; RecordId = $row.RecordId; MachineName = $row.Host
            PasswordAudit = @{ AuditSuccess = $true; FromDomainController = $true
                TargetUserName = $row.Account; TargetDomainName = $row.Domain; TargetSid = $row.TargetSid }
        }
    })
    $failures = [Collections.Generic.List[object]]::new()
    $changes = 0
    $matched = 0
    # Uma falha no mesmo instante que uma troca só pode ser associada a uma troca anterior.
    $timeOrder = @{ Expression = { if ($_.TimeCreated) { $_.TimeCreated.ToUniversalTime() } } }
    $tieOrder = @{ Expression = { if ($_.Id -eq 4625) { 0 } else { 1 } } }
    foreach ($event in ($timeline | Sort-Object $timeOrder, $tieOrder, RecordId)) {
        if (-not $event.TimeCreated -or -not $event.PasswordAudit) { continue }
        $audit = $event.PasswordAudit
        $utc = $event.TimeCreated.ToUniversalTime()
        $account = [string]$audit['TargetUserName']
        $domain = [string]$audit['TargetDomainName']
        $sid = if ($event.Id -eq 4625) { [string]$audit['TargetUserSid'] } else { [string]$audit['TargetSid'] }
        $hasSid = $sid -match '^S-1-(?!0-0$)\d+(?:-\d+)+$'
        $qualified = Get-AccountKey $domain $account
        if ($event.Id -in 4723,4724 -and $audit['AuditSuccess']) {
            $changes++
            $change = @{ Time = $utc; RecordId = $event.RecordId; EventId = $event.Id; Machine = $event.MachineName
                FromDomainController = [bool]$audit['FromDomainController'] }
            $sidIndex = if ($change.FromDomainController) { $domainBySid } else { $bySid }
            $accountIndex = if ($change.FromDomainController) { $domainByAccount } else { $byAccount }
            if ($hasSid) { $sidIndex[$sid] = $change }
            if ($qualified) { $accountIndex[$qualified] = $change }
            continue
        }

        $logonType = [string]$audit['LogonType']
        if ($event.Id -ne 4625 -or $logonType -notin '3','4','5' -or
            '0xC000006A' -notin @($audit['Status'],$audit['SubStatus'])) { continue }

        $previous = $null
        $matchBasis = $null
        if ($hasSid) {
            $previous = $bySid[$sid]
            $matchBasis = 'SID'
        }
        elseif ($qualified) {
            $previous = $byAccount[$qualified]
            $matchBasis = 'DomainAndAccount'
        }
        if ((Test-DomainAccount $domain $event.MachineName) -or ($hasSid -and $domain -in '','-')) {
            $candidate = if ($hasSid) { $domainBySid[$sid] }
            elseif ($qualified -and $domainAccountSids[$qualified]) { $domainByAccount[$qualified] }
            if ($candidate -and (-not $previous -or $candidate.Time -gt $previous.Time)) {
                $previous = $candidate
                $matchBasis = if ($hasSid) { 'SID' } else { 'DomainAndAccount' }
            }
        }
        if ($previous -and $previous.Time -ge $utc) { $previous = $null }
        if (-not $previous) { $matchBasis = $null }
        else { $matched++ }
        $changeUtc = if ($previous) { $previous.Time.ToString('o') }
        $changeId = if ($previous) { $previous.EventId }
        $changeRecord = if ($previous) { $previous.RecordId }
        $changeMachine = if ($previous) { $previous.Machine }
        $failures.Add([pscustomobject][ordered]@{
            TimeUtc = $utc.ToString('o'); FailureRecordId = $event.RecordId; RecordedOn = $event.MachineName
            Account = $account; Domain = $domain; TargetSid = if ($hasSid) { $sid }; LogonType = [int]$logonType
            Workstation = $audit['WorkstationName']; RemoteAddress = $audit['IpAddress']
            Process = $audit['ProcessName']; AuthenticationPackage = $audit['AuthenticationPackageName']
            Status = $audit['Status']; SubStatus = $audit['SubStatus']
            PasswordChangeUtc = $changeUtc; PasswordChangeEventId = $changeId
            PasswordChangeRecordId = $changeRecord; PasswordChangeRecordedOn = $changeMachine; MatchBasis = $matchBasis
            PasswordChangeSource = if ($previous -and $previous.FromDomainController) { 'DomainController' }
        })
    }
    [pscustomobject][ordered]@{
        SuccessfulChanges = $changes; RelevantFailures = $failures.Count
        FailuresAfterObservedChange = $matched; Failures = $failures.ToArray()
    }
}

Export-ModuleMember -Function Get-PasswordChangeAudit, Get-DomainPasswordChanges, Import-DomainPasswordChanges
