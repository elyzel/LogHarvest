[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
Import-Module (Join-Path $PSScriptRoot '../src/Forensics/CredentialReuse.psm1') -Force
Import-Module (Join-Path $PSScriptRoot '../src/Forensics/CaseArtifacts.psm1') -Force

function New-TestFailure {
    param([int]$Id, [string]$Workstation = '', [string]$Address = '', [int]$Change = 0,
        [string]$Process = '', [int]$LogonType = 3, [string]$Account = 'svc-demo')
    [pscustomobject]@{
        Account = $Account; Domain = 'TEST'; LogonType = $LogonType; Status = '0xC000006D'; SubStatus = '0xC000006A'
        Workstation = $Workstation; RemoteAddress = $Address; Process = $Process; RecordedOn = 'PC-DEMO'
        TimeUtc = "2026-12-18T13:00:$('{0:00}' -f $Id).0000000Z"; FailureRecordId = [long]$Id
        PasswordChangeRecordId = $Change; PasswordChangeEventId = 4724; PasswordChangeRecordedOn = 'DC-DEMO'
        PasswordChangeUtc = '2026-12-18T12:00:00.0000000Z'; MatchBasis = 'DomainAndAccount'
    }
}

$storage = [pscustomobject]@{
    CapturedUtc = '2026-12-18T14:00:00Z'; WindowsPolicies = @()
    Stores = @([pscustomobject]@{ Status = 'Present'; Application = 'Browser'; Store = 'Login Data'; Secret = 'PRIVATE_TEST_FIELD' })
}
$audit = [pscustomobject]@{ Failures = @(
    (New-TestFailure -Id 2 -Workstation 'PC-DEMO' -Change 90 -Process '<script>')
    (New-TestFailure -Id 1 -Workstation 'PC-DEMO' -Change 90 -Process '<script>')
    (New-TestFailure -Id 3 -Address '192.0.2.15')
    (New-TestFailure -Id 4 -Workstation 'PC-OTHER' -Change 90)
    (New-TestFailure -Id 5 -Process 'local.exe')
    (New-TestFailure -Id 6 -Process 'example.exe' -LogonType 5)
    (New-TestFailure -Id 7 -Address '127.0.0.1' -Account '-')
) }
$result = Get-CredentialReuseReport -Storage $storage -Audit $audit -ComputerName 'PC-DEMO'
if ($result.Counts.Alta -ne 1 -or $result.Counts.Media -ne 2 -or $result.Counts.Baixa -ne 1 -or $result.Counts.Inconclusivo -ne 2) {
    throw "Unexpected priority totals: $($result.Counts | ConvertTo-Json -Compress)"
}
$high = $result.Signals[0]
if ($high.FailureCount -ne 2 -or ($high.Evidence.RecordId -join ',') -ne '1,2' -or $high.Evidence[0].Change.Host -ne 'DC-DEMO') {
    throw 'Grouping or evidence order is incorrect.'
}
$outside = $result.Signals | Where-Object Origin -eq 'PC-OTHER'
if ($outside.StoreReferences.Count -ne 0 -or $high.StoreReferences[0] -ne 1) { throw 'Incorrect machine scope.' }
$storage.Stores[0].Status = 'Unavailable'
$uncertain = Get-CredentialReuseReport -Storage $storage -Audit $audit -ComputerName 'PC-DEMO'
if ($uncertain.Counts.Media -ne 2 -or $uncertain.Counts.Inconclusivo -ne 3) { throw 'Coverage changed the priority of unlinked failures.' }
$empty = Get-CredentialReuseReport -Storage $storage -Audit ([pscustomobject]@{ Failures = @() }) -ComputerName 'PC-DEMO'
if ($empty.Signals.Count -ne 0) { throw 'Empty audit generated signals.' }

$base = Join-Path ([IO.Path]::GetTempPath()) ('credential-reuse-' + [guid]::NewGuid().ToString('N'))
try {
    Write-CaseJson -Path "$base.json" -Value $result -WarningAction Stop
    Write-CredentialReuseHtml -Path "$base.html" -Report $result
    $json = [IO.File]::ReadAllText("$base.json")
    $html = [IO.File]::ReadAllText("$base.html")
    if ($json.Contains('PRIVATE_TEST_FIELD') -or $html.Contains('<script>') -or -not $html.Contains('&lt;script&gt;')) {
        throw 'Output exposed an unexpected field or unescaped text.'
    }
    if (($json | ConvertFrom-Json).Signals[0].Evidence[0].Change.RecordId -ne '90') { throw 'Evidence did not round trip.' }
}
finally {
    foreach ($ext in 'json','html') { [IO.File]::Delete("$base.$ext") }
}
"Credential reuse tests passed on PowerShell $($PSVersionTable.PSVersion)"
