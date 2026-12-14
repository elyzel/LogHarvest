Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Get-PasswordChangeAudit {
    [CmdletBinding()]
    param([Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Events)

    $bySid = @{}
    $byAccount = @{}
    $failures = [Collections.Generic.List[object]]::new()
    $changes = 0
    $matched = 0
    # Uma falha no mesmo instante que uma troca só pode ser associada a uma troca anterior.
    $tieOrder = @{ Expression = { if ($_.Id -eq 4625) { 0 } else { 1 } } }
    foreach ($event in ($Events | Sort-Object TimeCreated, $tieOrder, RecordId)) {
        if (-not $event.TimeCreated -or -not $event.PasswordAudit) { continue }
        $audit = $event.PasswordAudit
        $utc = $event.TimeCreated.ToUniversalTime()
        $account = [string]$audit['TargetUserName']
        $domain = [string]$audit['TargetDomainName']
        $sid = if ($event.Id -eq 4625) { [string]$audit['TargetUserSid'] } else { [string]$audit['TargetSid'] }
        $hasSid = $sid -match '^S-1-(?!0-0$)\d+(?:-\d+)+$'
        $qualified = if ($account -and $account -ne '-' -and $domain -and $domain -ne '-') { "$domain\$account" }
        if ($event.Id -in 4723,4724 -and $audit['AuditSuccess']) {
            $changes++
            $change = @{ Time = $utc; RecordId = $event.RecordId; EventId = $event.Id; Machine = $event.MachineName }
            if ($hasSid) { $bySid[$sid] = $change }
            if ($qualified) { $byAccount[$qualified] = $change }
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
        if ($previous -and $previous.Time -ge $utc) { $previous = $null }
        if (-not $previous) { $matchBasis = $null }
        else { $matched++ }
        $changeUtc = if ($previous) { $previous.Time.ToString('o') }
        $changeId = if ($previous) { $previous.EventId }
        $changeRecord = if ($previous) { $previous.RecordId }
        $changeMachine = if ($previous) { $previous.Machine }
        $failures.Add([pscustomobject][ordered]@{
            TimeUtc = $utc.ToString('o'); FailureRecordId = $event.RecordId; RecordedOn = $event.MachineName
            Account = $account; Domain = $domain; LogonType = [int]$logonType
            Workstation = $audit['WorkstationName']; RemoteAddress = $audit['IpAddress']
            Process = $audit['ProcessName']; AuthenticationPackage = $audit['AuthenticationPackageName']
            Status = $audit['Status']; SubStatus = $audit['SubStatus']
            PasswordChangeUtc = $changeUtc; PasswordChangeEventId = $changeId
            PasswordChangeRecordId = $changeRecord; PasswordChangeRecordedOn = $changeMachine; MatchBasis = $matchBasis
        })
    }
    [pscustomobject][ordered]@{
        SuccessfulChanges = $changes; RelevantFailures = $failures.Count
        FailuresAfterObservedChange = $matched; Failures = $failures.ToArray()
    }
}

Export-ModuleMember -Function Get-PasswordChangeAudit
