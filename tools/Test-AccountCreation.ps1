$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$module = Import-Module (Join-Path $PSScriptRoot '../src/Forensics/UserProfiles.psm1') -Force -PassThru
try {
    & $module {
        function script:Get-WinEvent {
            param($FilterHashtable, [switch]$Oldest, $ErrorAction)
            if ($FilterHashtable.LogName -ne 'Security' -or $FilterHashtable.Id -ne 4720 -or -not $Oldest) {
                throw 'Unexpected Windows event selection.'
            }
            $rows = @(
                @{ Target = 'S-1-5-21-42-11-12-1009'; Created = '2020-01-01T12:00:00Z'; Id = 1 }
                @{ Target = 'S-1-5-21-42-11-12-1001'; Created = '2021-01-01T12:00:00Z'; Id = 2 }
                @{ Target = 'S-1-5-21-42-11-12-1001'; Created = '2022-01-01T12:00:00Z'; Id = 3 }
            )
            foreach ($row in $rows) {
                $event = [pscustomobject]@{ Target = $row.Target; RecordId = $row.Id; TimeCreated = [datetime]$row.Created }
                $event | Add-Member -MemberType ScriptMethod -Name ToXml -Value {
                    "<Event><EventData><Data Name='TargetSid'>$($this.Target)</Data><Data Name='TargetUserName'>same-name</Data></EventData></Event>"
                }
                $event | Add-Member -MemberType ScriptMethod -Name Dispose -Value {}
                $event
            }
        }
        function script:Get-DomainAccountCreationDates {
            param($Domain,$SIDs)
            if ($Domain -ne 'LAB' -or $SIDs.Count -ne 2) { throw 'Unexpected domain request.' }
            @{ 'S-1-5-21-43-11-12-1002' = '2023-01-01T12:00:00.0000000Z' }
        }
    }
    $rows = @(
        [pscustomobject]@{ SID = 'S-1-5-21-42-11-12-1001'; AccountType = 'Local'; Name = 'same-name'; Domain = 'PC' }
        [pscustomobject]@{ SID = 'S-1-5-21-43-11-12-1002'; AccountType = 'Domain'; Name = 'same-name'; Domain = 'LAB' }
        [pscustomobject]@{ SID = 'S-1-5-21-43-11-12-1003'; AccountType = 'Domain'; Name = 'offline'; Domain = 'LAB' }
    )
    $result = @(Add-WindowsAccountCreationEvidence -Accounts $rows -RegisteredProfiles)
    if ($result.Count -ne 3 -or $result[0].AccountCreatedUtc -ne '2021-01-01T12:00:00.0000000Z' -or
        $result[0].AccountCreationSource -ne 'Security/4720' -or $result[0].AccountCreationRecordId -ne 2 -or
        $result[1].AccountCreatedUtc -ne '2023-01-01T12:00:00.0000000Z' -or
        $result[1].AccountCreationSource -ne 'ActiveDirectory/whenCreated' -or $null -ne $result[1].AccountCreationRecordId -or
        $null -ne $result[2].AccountCreatedUtc -or $null -ne $result[2].AccountCreationSource) {
        throw 'Account creation evidence was not associated by SID or the source was lost.'
    }
    "OK account creation evidence on PowerShell $($PSVersionTable.PSVersion)"
}
finally { Remove-Module -ModuleInfo $module }
