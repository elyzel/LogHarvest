$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
Import-Module (Join-Path $PSScriptRoot '../src/Forensics/PasswordChangeAudit.psm1') -Force
Import-Module (Join-Path $PSScriptRoot '../src/Forensics/CredentialReuse.psm1') -Force

function New-TestEvent($EventId, $RecordId, $Time, $Computer, $Domain, $Sid, [bool]$Success = $true) {
    [pscustomobject]@{
        Id = $EventId; RecordId = $RecordId; TimeCreated = $Time; MachineName = $Computer
        PasswordAudit = @{
            TargetUserName = 'conta-teste'; TargetDomainName = $Domain; TargetSid = $Sid; TargetUserSid = $Sid
            WorkstationName = 'PC-DEMO'; LogonType = '3'; Status = '0xC000006D'; SubStatus = '0xC000006A'
            AuditSuccess = $Success
        }
    }
}

$time = [datetimeoffset]::Parse('2026-12-18T13:00:00.0000000Z')
$sid = 'S-1-5-21-1-2-3-1001'
$changes = @(
    (New-TestEvent 4723 99 $time.UtcDateTime 'DC-DEMO.lab.test' 'LAB' $sid)
    (New-TestEvent 4724 100 $time.UtcDateTime.AddTicks(1) 'DC-DEMO.lab.test' 'LAB' $sid)
    (New-TestEvent 4724 101 $time.UtcDateTime.AddTicks(2) 'DC-DEMO.lab.test' 'LAB' $sid $false)
    (New-TestEvent 4724 102 $time.UtcDateTime.AddTicks(3) 'DC-DEMO.lab.test' 'DC-DEMO' $sid)
)
$domain = @(Get-DomainPasswordChanges -Events $changes -ComputerName DC-DEMO)
if ($domain.Count -ne 2 -or $domain[0].EventId -ne 4723) { throw 'Domain changes must be successful and belong to a domain account.' }

$file = Join-Path ([IO.Path]::GetTempPath()) ('domain-changes-' + [guid]::NewGuid().ToString('N') + '.json')
try {
    @{ SchemaVersion = 1; CaseId = 'AD-TESTE'; ComputerName = 'DC-DEMO'; Changes = $domain } |
        ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $file -Encoding UTF8
    $imported = Import-DomainPasswordChanges -Path $file -CaseId 'AD-TESTE'
    if ($imported.SHA256 -ne (Get-FileHash -LiteralPath $file).Hash) { throw 'Imported evidence hash mismatch.' }
    $rejected = $false
    try { $null = Import-DomainPasswordChanges -Path $file -CaseId 'OUTRO-CASO' }
    catch { $rejected = $true }
    if (-not $rejected) { throw 'Evidence was accepted for a different case.' }

    $failures = @(
        (New-TestEvent 4625 10 $time.LocalDateTime.AddTicks(5) 'PC-DEMO' 'LAB' 'S-1-0-0')
        (New-TestEvent 4625 11 $time.LocalDateTime.AddTicks(6) 'PC-DEMO' 'LAB' $sid)
        (New-TestEvent 4625 12 $time.LocalDateTime.AddTicks(7) 'PC-DEMO' 'PC-DEMO' 'S-1-0-0')
        (New-TestEvent 4625 13 $time.LocalDateTime.AddTicks(8) 'PC-DEMO' 'LAB' 'S-1-5-21-1-2-3-9999')
        (New-TestEvent 4625 14 $time.LocalDateTime 'PC-DEMO' 'LAB' $sid)
    )
    $audit = Get-PasswordChangeAudit -Events $failures -DomainChanges $imported.Changes
    if ($audit.FailuresAfterObservedChange -ne 2) { throw 'Unexpected domain correlation count.' }
    $linked = @($audit.Failures | Where-Object PasswordChangeSource -eq 'DomainController')
    if (($linked.FailureRecordId -join ',') -ne '10,11' -or ($linked.MatchBasis -join ',') -ne 'DomainAndAccount,SID' -or
        @($linked | Where-Object { $_.PasswordChangeRecordId -ne '100' -or $_.PasswordChangeRecordedOn -ne 'DC-DEMO.lab.test' }).Count) {
        throw 'Domain cross-host references or identity matches are incorrect.'
    }
    $storage = [pscustomobject]@{ CapturedUtc = $time.ToString('o'); WindowsPolicies = @(); Stores = @(
        [pscustomobject]@{ Status = 'Present'; Application = 'Windows'; Store = 'Example' }
    ) }
    $reuse = Get-CredentialReuseReport -Storage $storage -Audit $audit -ComputerName PC-DEMO
    if ($reuse.Counts.Alta -ne 1 -or @($reuse.Signals[0].Evidence | Where-Object { $_.Change.Source -ne 'DomainController' }).Count) {
        throw 'The signal did not preserve the domain controller as the source of the changes.'
    }
}
finally { [IO.File]::Delete($file) }
"Domain password correlation passed on PowerShell $($PSVersionTable.PSVersion)"
