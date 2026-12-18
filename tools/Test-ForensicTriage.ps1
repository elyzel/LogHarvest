$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$collectorModule = Import-Module (Join-Path $PSScriptRoot '../src/Forensics/Collection.psm1') -PassThru -Force
Import-Module (Join-Path $PSScriptRoot '../src/Forensics/HarvestHistory.psm1')
& $collectorModule {
    param($AuditModulePath, $ReuseModulePath)
    Import-Module $AuditModulePath
    Import-Module $ReuseModulePath
    $script:Calls = [Collections.Generic.List[string]]::new()
    $script:ProgressCalls = [Collections.Generic.List[string]]::new()
    $script:CancelFixture = $false
    $script:FullScenario = $true
    function script:Import-Module {}
    function script:Import-PowerShellDataFile {
        param($LiteralPath)
        $plan = Microsoft.PowerShell.Utility\Import-PowerShellDataFile -LiteralPath $LiteralPath
        $keys = @('System','SecurityExecution','PowerShellClassic')
        if ($script:FullScenario) { $keys += 'SecurityAccess','PowerShell','TaskScheduler' }
        $plan.Sources = @($plan.Sources | Where-Object Key -in $keys)
        $plan
    }
    function script:Get-WindowsForensicCollector {
        foreach ($key in 'processos','conexoes-tcp','softwares') { @{ Key = $key; Profiles = @('Persistence') } }
        @{ Key = 'perfis-usuarios'; Profiles = @() }
        @{ Key = 'discos-presentes'; Profiles = @() }
        @{ Key = 'historico-armazenamento'; Profiles = @(); UseRange = $true }
    }
    function script:Get-WindowsForensicInventory {
        [CmdletBinding()]param($Collector,[switch]$Quick,$Range,$MaxEvents)
        $script:Calls.Add("inventory $($Collector.Key) $Quick")
        if ($Collector.Key -eq 'perfis-usuarios') {
            return @{ Data = @([pscustomobject]@{
                Name = 'analista'; Domain = 'LAB'; SID = 'S-1-5-21-42-11-12-1001'
                AccountType = 'Domain'; ProfilePath = 'C:\Users\analista'
            }) }
        }
        if ($Collector.Key -eq 'discos-presentes') {
            return @{ Data = @([pscustomobject]@{ Name = 'Test disk'; BusType = 'NVMe'; SizeBytes = 128GB }) }
        }
        if ($Collector.Key -eq 'historico-armazenamento') {
            if (-not $Range -or $MaxEvents -ne 5) { throw 'The storage history lost the case range or event limit.' }
            return @{ Data = @([pscustomobject]@{
                Name = 'Test USB disk'; ObservationKind = 'Recognized'; Source = 'Security/6416'; RecordId = 19
                ObservedUtc = $Range.Start.ToUniversalTime().ToString('o')
            }) }
        }
        @{ Data = @('fixture') }
    }
    function script:Get-WindowsForensicSourceStatus { param($Channel); [pscustomobject]@{ Missing = $false; Disabled = $false } }
    function script:Get-WindowsForensicEvent {
        [CmdletBinding()]param($Source,$Range,$MaxEvents,$ChannelStatus,[switch]$Quick,[scriptblock]$OnProgress)
        if ($OnProgress) { & $OnProgress @{ Processed = 0 } }
        $script:Calls.Add("query $($Source.Key) $Quick")
        if ($Source.Key -eq 'System') {
            $expected = if ($Quick) { '104,7045,7034,7036,7040,41,6005,6006,6008,1074' } else { '104,7045,41,6008' }
            if (($Source.Ids -join ',') -ne $expected) { throw 'The selection changed.' }
        }
        $ids = if ($script:FullScenario) {
            switch ($Source.Key) {
                'SecurityAccess' { 4625; 4624 }
                'SecurityExecution' { 4688; 4698 }
                'PowerShell' { 4104 }
                'TaskScheduler' { 106 }
                default { $Source.Ids[0] }
            }
        }
        else { $Source.Ids[0] }
        $processed = 0
        foreach ($id in $ids) {
            $processed++
            $audit = if ($id -eq 4625) {
                @{ TargetUserName = 'svc-demo'; TargetDomainName = 'LAB'; TargetUserSid = ''; LogonType = '3'
                    Status = '0xC000006D'; SubStatus = '0xC000006A'; WorkstationName = [Environment]::MachineName }
            }
            [pscustomobject]@{
                TimeCreated = $Range.Start.AddSeconds($processed - 1); LogName = $Source.Channel; Id = $id
                Level = 'Info'; ProviderName = 'Microsoft-Windows-Eventlog'; MachineName = 'Fixture'; UserId = ''
                Account = 'test-account'; RemoteAddress = '192.0.2.10'; Message = 'Synthetic test event'
                RecordId = $processed; PasswordAudit = $audit
            }
        }
        if ($OnProgress) { & $OnProgress @{ Processed = $processed } }
    }
    function script:Export-WindowsForensicRaw {
        [CmdletBinding()]param($Source,$Range,$Directory,$Events,[scriptblock]$OnValidationProgress)
        if ($OnValidationProgress) {
            & $OnValidationProgress 0 $Events.Count
            & $OnValidationProgress $Events.Count $Events.Count
        }
        $script:Calls.Add("export $($Source.Key)")
        $path = Join-Path $Directory ($Source.Key + '.fixture')
        [IO.File]::WriteAllText($path, 'fixture')
        $path
    }
    function script:Assert-LogHarvestContinue {
        if ($script:CancelFixture -and $script:Calls -contains 'export SecurityExecution') {
            throw [OperationCanceledException]::new('fixture cancellation')
        }
    }
    function script:New-LogHarvestProgress {
        param($Names,[switch]$Ascii,$Unit)
        @{ Names = $Names }
    }
    function script:Update-LogHarvestProgress {
        param($Session,$Index,$Phase,$Count,$Total,$SubPercent,$DurationMs)
        if ($Phase -in 'Reading','Validating') {
            $script:ProgressCalls.Add("$($Session.Names[$Index])|${Phase}|${Count}|${Total}")
        }
    }
    function script:Close-LogHarvestProgress { param($Session) }
    function script:Export-ForensicFileArtifacts {
        param($Platform,$Profile,$Range,$Directory)
        $relative = 'startup-files/000002.ini'
        $path = Join-Path $Directory $relative
        [void][IO.Directory]::CreateDirectory((Split-Path -Parent $path))
        [IO.File]::WriteAllText($path, 'fixture')
        [IO.File]::SetAttributes($path, [IO.FileAttributes]::Hidden -bor [IO.FileAttributes]::System)
        @{
            Files = @([pscustomobject]@{ Source = 'startup-files'; File = $relative })
            Steps = @(
                @{ Source = 'srum'; Status = 'Atenção'; Detail = 'Arquivo em uso.' }
                @{ Source = 'startup-files'; Status = 'Concluído'; Detail = '1 arquivo.' }
            )
        }
    }
    function script:Get-ForensicBrowserHistory {
        param($Platform,$Range,$MaxEvents)
        $at = $Range.Start.ToUniversalTime().ToString('o')
        @{
            Visits = @([pscustomobject]@{
                TimeCreatedUtc = $at; Browser = 'Chrome'; VisitId = 17; Url = 'https://example.test/visit'; Title = 'Test visit'
                UserProfile = 'fixture'; Profile = 'Default'; Database = 'History'
            })
            Downloads = @([pscustomobject]@{
                TimeCreatedUtc = $at; EndTimeUtc = $at; Browser = 'Edge'; Engine = 'Chromium'; DownloadId = 18
                Url = 'https://example.test/download'; FinalUrl = 'https://example.test/file'; Target = 'fixture.txt'
                UserProfile = 'fixture'; Profile = 'Default'; Database = 'History'; State = 'Complete'; ReceivedBytes = 42; TotalBytes = 42
            })
            Context = @(); Steps = @(@{ Kind = 'Visits'; Source = 'Fixture'; Status = 'Concluído'; Detail = '1 visit.' })
        }
    }
    function script:Get-ForensicCredentialStorage {
        [CmdletBinding()]param($Platform)
        @{
            CapturedUtc = [datetime]::UtcNow.ToString('o'); PresentIndicators = 1; WindowsPolicies = @()
            Stores = @(@{ Status = 'Present'; Application = 'Browser'; Store = 'Login Data' })
        }
    }
    function script:Get-WindowsLogCoverage {
        param($Channels,$RequestedStart)
        foreach ($channel in $Channels) { [pscustomobject]@{Channel=$channel;Error=$null} }
    }
} (Join-Path $PSScriptRoot '../src/Forensics/PasswordChangeAudit.psm1') (Join-Path $PSScriptRoot '../src/Forensics/CredentialReuse.psm1')

$parent = [IO.Path]::GetTempPath()
$root = Join-Path $parent ('logharvest-triage-test-' + [guid]::NewGuid().ToString('N'))
[void][IO.Directory]::CreateDirectory($root)
try {
    $settings = @{
        Platform = 'Windows'; Profile = 'Persistence'; CaseId = 'TEST'; Examiner = 'Fixture'; Directory = $root
        Range = [pscustomobject]@{ Start = (Get-Date).AddHours(-1); End = Get-Date }; Silent = $true
    }
    $fullSettings = $settings.Clone()
    $fullSettings.Profile = 'Full'
    $fullSettings.Silent = $false
    $full = Invoke-ForensicCollection @fullSettings -TerminalProgress -MaxEvents 5
    $fullCalls = (& $collectorModule { $script:Calls -join '|' })
    if ($full.EventCount -ne 7 -or $fullCalls -notlike '*inventory softwares False*' -or $fullCalls -like '*PowerShellClassic*') {
        throw "Legacy Full plan changed: $fullCalls"
    }
    $progressCalls = & $collectorModule { $script:ProgressCalls.ToArray() }
    foreach ($expected in 'Eventos / System|Reading|0|','Eventos / System|Reading|1|','Brutos / System|Validating|0|1','Brutos / System|Validating|1|1') {
        if ($expected -notin $progressCalls) { throw "Full terminal progress missing: $expected" }
    }
    foreach ($relative in '02_events/browser-history.csv','02_events/browser-downloads.csv','01_volatile/credential-storage.json') {
        if (-not [IO.File]::Exists((Join-Path $full.Path $relative))) { throw "Full acquisition skipped $relative." }
    }
    $events = @(Get-Content -LiteralPath (Join-Path $full.Path '02_events/events.json') -Raw | ConvertFrom-Json | ForEach-Object { $_ })
    foreach ($id in 4624,4625,4688,4698,4104,106) {
        if ($id -notin $events.EventId) { throw "Missing event $id in the Full case." }
    }
    $visits = @(Import-Csv -LiteralPath (Join-Path $full.Path '02_events/browser-history.csv') -Delimiter ';')
    $downloads = @(Import-Csv -LiteralPath (Join-Path $full.Path '02_events/browser-downloads.csv') -Delimiter ';')
    if ($visits.Count -ne 1 -or $visits[0].VisitId -ne '17' -or $downloads.Count -ne 1 -or $downloads[0].DownloadId -ne '18') {
        throw 'Missing browser visit or download in the published CSV.'
    }
    $disk = Get-Content -LiteralPath (Join-Path $full.Path '01_volatile/discos-presentes.json') -Raw | ConvertFrom-Json
    $storage = Get-Content -LiteralPath (Join-Path $full.Path '01_volatile/historico-armazenamento.json') -Raw | ConvertFrom-Json
    if ($disk.Data[0].BusType -ne 'NVMe' -or $storage.Data[0].RecordId -ne 19 -or -not $storage.Data[0].ObservedUtc) {
        throw 'Missing published storage inventory or history.'
    }
    $profilesPath = Join-Path $full.Path '01_volatile/perfis-usuarios.json'
    $profiles = Get-Content -LiteralPath $profilesPath -Raw | ConvertFrom-Json
    if ($profiles.Data.Count -ne 1 -or $profiles.Data[0].AccountType -ne 'Domain' -or $profiles.Data[0].Name -ne 'analista') {
        throw 'The registered profiles inventory did not preserve the domain account.'
    }
    $relative = '03_raw/artifacts/startup-files/000002.ini'
    $hash = (Get-FileHash -LiteralPath (Join-Path $full.Path $relative)).Hash.ToLowerInvariant()
    $history = (Read-HarvestHistory (Join-Path $full.Path '00_manifest/harvest-history.jsonl')).Records
    $reuseEntry = $history | Where-Object sourceKey -like '*reuso de credencial antiga'
    $reuseJson = Get-Content -LiteralPath (Join-Path $full.Path '02_events/credential-reuse-signals.json') -Raw | ConvertFrom-Json
    if ($reuseJson.Counts.Media -ne 1 -or $reuseEntry.status -ne 'Completa' -or $reuseEntry.recordCount -ne 1 -or
        $reuseEntry.validation -notlike '*Media: 1*' -or '04_report/credential-reuse.html' -notin $reuseEntry.outputFiles.path) {
        throw 'Full did not publish the credential-reuse evidence and ledger counts.'
    }
    $artifact = @($history | Where-Object sourceKey -eq 'startup-files')
    if ($full.Status -ne 'Parcial' -or $artifact.Count -ne 1 -or $artifact[0].outputFiles[0].sha256 -ne $hash -or
        "$hash  $relative" -notin (Get-Content -LiteralPath $full.HashFile)) {
        throw "The hidden artifact was not verified in both the history and the case checksums. Matching history records: $($artifact.Count)."
    }

    $domainPath = Join-Path $root 'domain-password-changes.json'
    @{
        SchemaVersion = 1; CaseId = 'TEST'; ComputerName = 'DC-DEMO'
        Changes = @(@{
            Host = 'DC-DEMO.lab.test'; Channel = 'Security'; EventId = 4724; RecordId = '70'
            TimeUtc = $settings.Range.Start.AddMinutes(-1).ToUniversalTime().ToString('o')
            Domain = 'LAB'; Account = 'svc-demo'; TargetSid = 'S-1-5-21-42-11-12-1001'
        })
    } | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $domainPath -Encoding UTF8
    $domainFull = Invoke-ForensicCollection @fullSettings -DomainControllerAudit $domainPath -MaxEvents 5
    $domainReuse = Get-Content -LiteralPath (Join-Path $domainFull.Path '02_events/credential-reuse-signals.json') -Raw | ConvertFrom-Json
    $domainHistory = (Read-HarvestHistory (Join-Path $domainFull.Path '00_manifest/harvest-history.jsonl')).Records
    $import = $domainHistory | Where-Object sourceKey -eq 'Eventos importados de controladores'
    if ($domainFull.EventCount -ne 7 -or $domainReuse.Counts.Alta -ne 1 -or $import.recordCount -ne 1 -or
        $domainReuse.Signals[0].Evidence[0].Change.Host -ne 'DC-DEMO.lab.test' -or
        $domainReuse.Signals[0].Evidence[0].Change.RecordId -ne '70' -or
        $domainReuse.Signals[0].Evidence[0].Change.Source -ne 'DomainController') {
        throw 'Full did not preserve the imported domain-controller change and original station timeline.'
    }

    & $collectorModule { $script:Calls.Clear(); $script:FullScenario = $false }
    $triage = Invoke-ForensicCollection @settings -Depth Triage
    $triageHistory = (Read-HarvestHistory (Join-Path $triage.Path '00_manifest/harvest-history.jsonl')).Records
    $reuseEntry = $triageHistory | Where-Object sourceKey -like '*reuso de credencial antiga'
    if ($reuseEntry.status -ne 'Ignorado' -or [IO.File]::Exists((Join-Path $triage.Path '02_events/credential-reuse-signals.json'))) {
        throw 'Triage did not record the credential-reuse step as skipped.'
    }
    $triageCalls = (& $collectorModule { $script:Calls -join '|' })
    if ($triage.EventCount -ne 3 -or $triageCalls -notlike 'inventory conexoes-tcp True|inventory processos True|query SecurityExecution True|export SecurityExecution|query System True|export System|query PowerShellClassic True|export PowerShellClassic') {
        throw "Triage did not publish sources in priority order: $triageCalls"
    }
    $signals = ConvertFrom-Json -InputObject (Get-Content -LiteralPath (Join-Path $triage.Path '02_events/triage-signals.json') -Raw)
    if ($signals.Count -ne 1 -or $signals[0].Channel -ne 'System' -or $signals[0].RecordId -ne 1 -or
        $signals[0].PSObject.Properties['Message']) { throw 'Triage signal lost its source or copied the raw event body.' }
    $normalized = ConvertFrom-Json -InputObject (Get-Content -LiteralPath (Join-Path $triage.Path '02_events/events.json') -Raw)
    if (($normalized.LogName -join ',') -ne 'Security,System,Windows PowerShell' -or
        $normalized[0].PSObject.Properties['RecordId']) { throw 'The triage tie-breaker or legacy JSON schema changed.' }

    & $collectorModule { $script:Calls.Clear(); $script:CancelFixture = $true }
    $cancelled = Invoke-ForensicCollection @settings -Depth Triage -TerminalProgress
    $ledger = (Read-HarvestHistory (Join-Path $cancelled.Path '00_manifest/harvest-history.jsonl')).Records
    if ($cancelled.Status -ne 'Cancelado' -or ($ledger.status -join ',') -ne 'Completa,Completa,Completa,Cancelado' -or
        $ledger[2].sourceKey -ne 'SecurityExecution' -or -not (Test-Path -LiteralPath $cancelled.HashFile)) {
        throw 'Cancellation lost a published source or left the case without checksums.'
    }
    foreach ($file in ($ledger | ForEach-Object outputFiles)) {
        if ((Get-FileHash -LiteralPath (Join-Path $cancelled.Path $file.path)).Hash -ne $file.sha256) { throw 'Cancelled case evidence changed.' }
    }
    "OK Full, priority Triage and cooperative cancellation on PowerShell $($PSVersionTable.PSVersion)"
}
finally {
    Remove-Module -ModuleInfo $collectorModule
    $resolved = (Resolve-Path -LiteralPath $root).Path
    if ($resolved -eq $root -and $resolved.StartsWith((Join-Path $parent 'logharvest-triage-test-'), [StringComparison]::OrdinalIgnoreCase)) {
        Remove-Item -LiteralPath $resolved -Recurse -Force
    }
}
