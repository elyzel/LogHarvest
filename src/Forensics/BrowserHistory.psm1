Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

Import-Module (Join-Path $PSScriptRoot 'UserProfiles.psm1')
Import-Module (Join-Path $PSScriptRoot 'SqliteSnapshot.psm1')

$script:HistoryQueries = @{
    Chromium = @{
        File = 'History'
        Epoch = [datetime]::new(1601, 1, 1, 0, 0, 0, [DateTimeKind]::Utc)
        Query = @'
SELECT v.id AS visit_id, v.visit_time AS visit_time, '~' || u.url AS url, '~' || u.title AS title
FROM visits AS v JOIN urls AS u ON u.id = v.url
WHERE v.visit_time BETWEEN {0} AND {1}
ORDER BY v.visit_time DESC, v.id DESC
'@
    }
    Firefox = @{
        File = 'places.sqlite'
        Epoch = [datetime]::new(1970, 1, 1, 0, 0, 0, [DateTimeKind]::Utc)
        # TRANSITION_DOWNLOAD no Firefox.
        Query = @'
SELECT v.id AS visit_id, v.visit_date AS visit_time, '~' || p.url AS url, '~' || p.title AS title
FROM moz_historyvisits AS v JOIN moz_places AS p ON p.id = v.place_id
WHERE v.visit_date BETWEEN {0} AND {1} AND v.visit_type <> 7
ORDER BY v.visit_date DESC, v.id DESC
'@
    }
}

$script:DownloadQueries = @{
    Chromium = @'
WITH chain AS ({2})
SELECT d.id, d.start_time, d.end_time, '~' || d.target_path AS target,
       d.received_bytes, d.total_bytes, d.state,
       '~' || (SELECT url FROM chain WHERE id = d.id ORDER BY chain_index LIMIT 1) AS url,
       '~' || (SELECT url FROM chain WHERE id = d.id ORDER BY chain_index DESC LIMIT 1) AS final_url
FROM downloads AS d
WHERE d.start_time BETWEEN {0} AND {1} AND d.start_time > 0
ORDER BY d.start_time DESC, d.id DESC
'@
    Firefox = @'
WITH annotations AS ({2}), selected AS (
    SELECT v.id, v.visit_date AS start_time, p.url,
           CASE WHEN NOT EXISTS (
               SELECT 1 FROM moz_historyvisits n
               WHERE n.place_id = v.place_id AND n.visit_type = 7
               AND (n.visit_date > v.visit_date OR (n.visit_date = v.visit_date AND n.id > v.id))
           ) THEN v.place_id END AS annotated_place
    FROM moz_historyvisits v JOIN moz_places p ON p.id = v.place_id
    WHERE v.visit_type = 7 AND v.visit_date BETWEEN {0} AND {1}
), details AS (
    SELECT s.*,
           (SELECT content FROM annotations a WHERE a.place_id = s.annotated_place
              AND a.name = 'downloads/destinationFileURI' AND a.changed >= s.start_time
              ORDER BY a.changed DESC, a.id DESC LIMIT 1) AS target,
           (SELECT content FROM annotations a WHERE a.place_id = s.annotated_place
              AND a.name = 'downloads/metaData' AND a.changed >= s.start_time
              ORDER BY a.changed DESC, a.id DESC LIMIT 1) AS meta
    FROM selected s
)
SELECT id, start_time, '~' || url AS url, NULL AS final_url, '~' || target AS target,
       CASE WHEN json_valid(meta) THEN CAST(json_extract(meta, '$.endTime') AS INTEGER) * 1000 END AS end_time,
       CASE WHEN json_valid(meta) THEN json_extract(meta, '$.state') END AS state,
       CASE WHEN json_valid(meta) THEN json_extract(meta, '$.fileSize') END AS total_bytes,
       NULL AS received_bytes
FROM details
ORDER BY start_time DESC, id DESC
'@
}

function Get-HistoryDatabase {
    [CmdletBinding()]
    param([string]$Platform, [hashtable[]]$Browsers)

    $seen = [Collections.Generic.HashSet[string]]::new((Get-ForensicProfileComparison $Platform))
    $homes = @(Get-ForensicUserProfile -Platform $Platform)
    foreach ($profile in Get-ForensicBrowserProfile -UserProfiles $homes -Browsers $Browsers) {
        $fileName = $script:HistoryQueries[$profile.Engine].File
        $path = [IO.Path]::Combine($profile.Directory, $fileName)
        try { $attributes = Get-ForensicPathAttributes -Path $path }
        catch [System.Management.Automation.PipelineStoppedException] { throw }
        catch { Write-Warning "Falha ao localizar '$path'. $($_.Exception.Message)"; continue }
        if ($null -eq $attributes -or ($attributes -band [IO.FileAttributes]::Directory) -or -not $seen.Add($path)) { continue }
        [pscustomobject]@{
            Browser = $profile.Browser; Engine = $profile.Engine; Profile = $profile.Profile
            UserProfile = $profile.UserProfile; Database = $path
        }
    }
}

function Invoke-BrowserSqliteQuery {
    param([string]$Sqlite, [string]$Path, [string]$Engine, [string]$Query)
    if (-not $Sqlite) {
        if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT -or $Engine -ne 'Chromium') {
            throw 'sqlite3 não foi encontrado no PATH.'
        }
        if (-not ('LogHarvest.WindowsBrowserSqlite' -as [type])) {
            Add-Type -Path (Join-Path $PSScriptRoot 'WindowsBrowserSqlite.cs')
        }
        foreach ($row in [LogHarvest.WindowsBrowserSqlite]::Read($Path, $Query)) { [pscustomobject]$row }
        return
    }

    # A URI percent-encoded também funciona com builds do sqlite3 que recebem argv em ANSI.
    if ([Environment]::OSVersion.Platform -eq [PlatformID]::Win32NT) {
        $nullDevice = 'NUL'
        $databaseUri = ([uri]$Path).AbsoluteUri
    }
    else {
        $nullDevice = '/dev/null'
        $segments = $Path.Split('/') | ForEach-Object { [uri]::EscapeDataString($_) }
        $databaseUri = 'file://' + ($segments -join '/')
    }
    $arguments = @('-batch','-bail','-safe','-init',$nullDevice,'-readonly','-json','-cmd','.timeout 2500',$databaseUri,$query)
    $startInfo = [Diagnostics.ProcessStartInfo]::new()
    $startInfo.FileName = $Sqlite
    $startInfo.UseShellExecute = $false
    $startInfo.CreateNoWindow = $true
    $startInfo.RedirectStandardOutput = $true
    $startInfo.RedirectStandardError = $true
    $startInfo.StandardOutputEncoding = [Text.Encoding]::UTF8
    $startInfo.StandardErrorEncoding = [Text.Encoding]::UTF8
    if ($PSVersionTable.PSVersion.Major -ge 6) {
        foreach ($argument in $arguments) { $startInfo.ArgumentList.Add($argument) }
    }
    else {
        # Caminhos do Windows e a consulta fixa não contêm aspas duplas.
        $startInfo.Arguments = ($arguments | ForEach-Object { '"' + $_ + '"' }) -join ' '
    }

    $process = [Diagnostics.Process]::Start($startInfo)
    try {
        $output = $process.StandardOutput.ReadToEndAsync()
        $errors = $process.StandardError.ReadToEndAsync()
        $process.WaitForExit()
        if ($process.ExitCode -ne 0) {
            $detail = $errors.GetAwaiter().GetResult().Trim()
            $error = [IO.IOException]::new("SQLite retornou código $($process.ExitCode). $detail")
            $error.Data['SQLiteResultCode'] = if ($detail -match '\(([56])\)\s*$') { [int]$Matches[1] } else { $process.ExitCode }
            throw $error
        }
        $json = $output.GetAwaiter().GetResult()
    }
    finally { $process.Dispose() }

    if ([string]::IsNullOrWhiteSpace($json)) { return }
    foreach ($row in (ConvertFrom-Json -InputObject $json)) { $row }
}

function Invoke-BrowserSqlite {
    param([string]$Sqlite, [psobject]$Database, [string]$Query)

    if ($Database.Snapshot) {
        Invoke-BrowserSqliteQuery $Sqlite $Database.Snapshot.Database $Database.Engine $Query
        return
    }
    try {
        $rows = @(Invoke-BrowserSqliteQuery $Sqlite $Database.Database $Database.Engine $Query)
        $rows
        return
    }
    catch [System.Management.Automation.PipelineStoppedException] { throw }
    catch {
        $code = $_.Exception.GetBaseException().Data['SQLiteResultCode']
        if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT -or $null -eq $code -or (($code -band 255) -notin 5,6)) { throw }
        $locked = $_.Exception.Message
    }
    if (-not $Database.SnapshotFailure) {
        try {
            $Database.Snapshot = New-ForensicSqliteSnapshot -Database $Database.Database -Parent ([IO.Path]::GetTempPath())
        }
        catch [System.Management.Automation.PipelineStoppedException] { throw }
        catch { $Database.SnapshotFailure = $_.Exception.Message }
    }
    if ($Database.SnapshotFailure) {
        throw "$locked Cópia de leitura indisponível. $($Database.SnapshotFailure)"
    }
    Invoke-BrowserSqliteQuery $Sqlite $Database.Snapshot.Database $Database.Engine $Query
}

function Read-HistoryDatabase {
    param([string]$Sqlite, [psobject]$Database, [psobject]$Range, [int]$MaxEvents, [switch]$Downloads)

    $schema = $script:HistoryQueries[$Database.Engine]
    $start = [decimal]::Ceiling(([decimal]($Range.Start.ToUniversalTime().Ticks - $schema.Epoch.Ticks)) / 10)
    $end = [decimal]::Floor(([decimal]($Range.End.ToUniversalTime().Ticks - $schema.Epoch.Ticks)) / 10)
    $culture = [cultureinfo]::InvariantCulture
    $query = $schema.Query -f $start.ToString($culture), $end.ToString($culture)
    if ($Downloads) {
        $tables = @(Invoke-BrowserSqlite $Sqlite $Database "SELECT name FROM sqlite_master WHERE type = 'table'")
        $names = @(foreach ($table in $tables) { $table.name })
        if ($Database.Engine -eq 'Chromium') {
            if ('visits' -notin $names -or 'urls' -notin $names) { throw 'Base History com esquema incompatível.' }
            if ('downloads' -notin $names) { return }
            $extra = 'SELECT NULL AS id, NULL AS chain_index, NULL AS url WHERE 0'
            if ('downloads_url_chains' -in $names) { $extra = 'SELECT id, chain_index, url FROM downloads_url_chains' }
        }
        else {
            $extra = 'SELECT NULL AS id, NULL AS place_id, NULL AS name, NULL AS changed, NULL AS content WHERE 0'
            if ('moz_annos' -in $names -and 'moz_anno_attributes' -in $names) {
                $extra = 'SELECT a.id, a.place_id, n.name, max(coalesce(a.lastModified, 0), coalesce(a.dateAdded, 0)) AS changed, a.content FROM moz_annos a JOIN moz_anno_attributes n ON n.id = a.anno_attribute_id'
            }
        }
        $query = $script:DownloadQueries[$Database.Engine] -f $start.ToString($culture), $end.ToString($culture), $extra
    }
    if ($MaxEvents -gt 0) { $query += ' LIMIT ' + $MaxEvents.ToString($culture) }

    foreach ($visit in (Invoke-BrowserSqlite $Sqlite $Database $query)) {
        if ($Downloads) {
            $url = if ($null -ne $visit.url) { $visit.url.Substring(1) }
            $finalUrl = if ($null -ne $visit.final_url) { $visit.final_url.Substring(1) }
            $target = if ($null -ne $visit.target) { $visit.target.Substring(1) }
            $endTime = if ($visit.end_time -gt 0 -and $visit.end_time -ge $visit.start_time) {
                $schema.Epoch.AddTicks([long]$visit.end_time * 10L).ToString('o', $culture)
            }
            [pscustomobject][ordered]@{
                TimeCreatedUtc = $schema.Epoch.AddTicks([long]$visit.start_time * 10L).ToString('o', $culture)
                EndTimeUtc = $endTime; Browser = $Database.Browser; Engine = $Database.Engine
                UserProfile = $Database.UserProfile; Profile = $Database.Profile; Database = $Database.Database
                DownloadId = [long]$visit.id; Url = $url; FinalUrl = $finalUrl; Target = $target
                State = $visit.state; ReceivedBytes = $visit.received_bytes; TotalBytes = $visit.total_bytes
            }
            continue
        }
        $time = $schema.Epoch.AddTicks([long]$visit.visit_time * 10L)
        # O prefixo da consulta mantém o texto literal em versões que convertem datas no JSON.
        $url = if ($null -ne $visit.url) { $visit.url.Substring(1) }
        $title = if ($null -ne $visit.title) { $visit.title.Substring(1) }
        [pscustomobject][ordered]@{
            TimeCreatedUtc = $time.ToString('o', $culture)
            Browser = $Database.Browser
            UserProfile = $Database.UserProfile
            Profile = $Database.Profile
            Database = $Database.Database
            VisitId = [long]$visit.visit_id
            Url = $url
            Title = $title
        }
    }
}

function Read-ChromiumBookmark {
    param($Node, [datetime]$Epoch, [psobject]$Range, [string]$SourcePath)

    if ($null -eq $Node) { return }
    if ($Node.PSObject.Properties['children']) {
        foreach ($child in $Node.children) { Read-ChromiumBookmark $child $Epoch $Range $SourcePath }
        return
    }
    if (-not ($Node.PSObject.Properties['url'] -and $Node.PSObject.Properties['date_added'])) { return }
    $microseconds = 0L
    if (-not [long]::TryParse([string]$Node.date_added, [ref]$microseconds) -or $microseconds -le 0) { return }
    $utc = $Epoch.AddTicks($microseconds * 10L)
    if ($utc -ge $Range.Start.ToUniversalTime() -and $utc -le $Range.End.ToUniversalTime()) {
        $title = if ($Node.PSObject.Properties['name']) { $Node.name }
        [pscustomobject]@{ Kind = 'Bookmark'; TimeUtc = $utc.ToString('o'); Basis = 'DateAdded'; Value = $Node.url; Label = $title; SourcePath = $SourcePath }
    }
}

function Read-BrowserContext {
    param([string]$Sqlite, [psobject]$Database, [psobject]$Range, [int]$MaxEvents)

    $directory = Split-Path -Parent $Database.Database
    $epoch = $script:HistoryQueries[$Database.Engine].Epoch
    $start = [decimal]::Ceiling(([decimal]($Range.Start.ToUniversalTime().Ticks - $epoch.Ticks)) / 10)
    $end = [decimal]::Floor(([decimal]($Range.End.ToUniversalTime().Ticks - $epoch.Ticks)) / 10)
    $culture = [cultureinfo]::InvariantCulture
    $table = if ($Database.Engine -eq 'Chromium') { 'keyword_search_terms' } else { 'moz_bookmarks' }
    $exists = Invoke-BrowserSqlite $Sqlite $Database "SELECT name FROM sqlite_master WHERE type = 'table' AND name = '$table'"
    $dated = @()
    if ($exists) {
        if ($Database.Engine -eq 'Chromium') {
            $template = "SELECT max(v.visit_time) AS time, '~' || k.term AS value, '~' || u.url AS label FROM keyword_search_terms k JOIN visits v ON v.url = k.url_id JOIN urls u ON u.id = k.url_id WHERE v.visit_time BETWEEN {0} AND {1} GROUP BY k.term,u.url ORDER BY time DESC,value,label"
            $kind = 'SearchTerm'
            $basis = 'AssociatedVisit'
        }
        else {
            $template = "SELECT b.dateAdded AS time, '~' || p.url AS value, '~' || b.title AS label FROM moz_bookmarks b JOIN moz_places p ON p.id = b.fk WHERE b.type = 1 AND b.dateAdded BETWEEN {0} AND {1} ORDER BY time DESC,b.id DESC"
            $kind = 'Bookmark'
            $basis = 'DateAdded'
        }
        $query = $template -f $start.ToString($culture), $end.ToString($culture)
        if ($MaxEvents -gt 0) { $query += ' LIMIT ' + $MaxEvents.ToString($culture) }
        $dated = @(foreach ($row in (Invoke-BrowserSqlite $Sqlite $Database $query)) {
            $value = if ($null -ne $row.value) { $row.value.Substring(1) }
            $label = if ($null -ne $row.label) { $row.label.Substring(1) }
            [pscustomobject]@{ Kind = $kind; TimeUtc = $epoch.AddTicks([long]$row.time * 10L).ToString('o')
                Basis = $basis; Value = $value; Label = $label; SourcePath = $Database.Database }
        })
    }
    if ($Database.Engine -eq 'Chromium') {
        $bookmarksPath = Join-Path $directory 'Bookmarks'
        if (Test-Path -LiteralPath $bookmarksPath -PathType Leaf) {
            $bookmarks = Get-Content -LiteralPath $bookmarksPath -Raw -Encoding UTF8 | ConvertFrom-Json
            $items = @(foreach ($root in $bookmarks.roots.PSObject.Properties) { Read-ChromiumBookmark $root.Value $epoch $Range $bookmarksPath })
            if ($MaxEvents -gt 0) { $items = @($items | Sort-Object TimeUtc -Descending | Select-Object -First $MaxEvents) }
            $dated += $items
        }
        $extensionsPath = Join-Path $directory 'Extensions'
        if (Test-Path -LiteralPath $extensionsPath -PathType Container) {
            foreach ($extension in Get-ChildItem -LiteralPath $extensionsPath -Directory) {
                foreach ($version in Get-ChildItem -LiteralPath $extension.FullName -Directory) {
                    $manifest = Join-Path $version.FullName 'manifest.json'
                    if (Test-Path -LiteralPath $manifest -PathType Leaf) {
                        $definition = Get-Content -LiteralPath $manifest -Raw -Encoding UTF8 | ConvertFrom-Json
                        $name = if ($definition.PSObject.Properties['name']) { $definition.name }
                        [pscustomobject]@{ Kind = 'Extension'; TimeUtc = $null; Basis = 'Snapshot'
                            Value = $extension.Name; Label = $name; Version = $version.Name; Active = $null; SourcePath = $manifest }
                    }
                }
            }
        }
    }
    else {
        $extensionsPath = Join-Path $directory 'extensions.json'
        if (Test-Path -LiteralPath $extensionsPath -PathType Leaf) {
            $extensions = Get-Content -LiteralPath $extensionsPath -Raw -Encoding UTF8 | ConvertFrom-Json
            foreach ($extension in $extensions.addons) {
                $name = if ($extension.PSObject.Properties['defaultLocale'] -and $extension.defaultLocale) { $extension.defaultLocale.name }
                [pscustomobject]@{ Kind = 'Extension'; TimeUtc = $null; Basis = 'Snapshot'
                    Value = $extension.id; Label = $name; Version = $extension.version; Active = $extension.active; SourcePath = $extensionsPath }
            }
        }
    }
    $sessionFiles = @(if ($Database.Engine -eq 'Chromium') {
        $path = Join-Path $directory 'Sessions'
        if (Test-Path -LiteralPath $path -PathType Container) {
            Get-ChildItem -LiteralPath $path -File | Where-Object Name -match '^(Session|Tabs)_\d+$'
        }
    }
    else {
        $path = Join-Path $directory 'sessionstore.jsonlz4'
        if (Test-Path -LiteralPath $path -PathType Leaf) { Get-Item -LiteralPath $path }
        $path = Join-Path $directory 'sessionstore-backups'
        if (Test-Path -LiteralPath $path -PathType Container) { Get-ChildItem -LiteralPath $path -File -Filter '*.jsonlz4' }
    })
    foreach ($file in $sessionFiles) {
        if ($file.LastWriteTimeUtc -lt $Range.Start.ToUniversalTime() -or $file.LastWriteTimeUtc -gt $Range.End.ToUniversalTime()) { continue }
        [pscustomobject]@{ Kind = 'SessionFile'; TimeUtc = $file.LastWriteTimeUtc.ToString('o'); Basis = 'LastWriteUtc'
            Value = $file.Name; SourcePath = $file.FullName; Length = $file.Length }
    }
    $dated
}

function Get-ForensicBrowserHistory {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][ValidateSet('Windows','Ubuntu')][string]$Platform,
        [Parameter(Mandatory)][psobject]$Range,
        [ValidateRange(0,2147483647)][int]$MaxEvents
    )

    $catalog = Import-PowerShellDataFile -LiteralPath (Join-Path $PSScriptRoot '../../config/Forensic.Browsers.psd1')
    $warnings = @()
    $databases = @(Get-HistoryDatabase -Platform $Platform -Browsers $catalog[$Platform] -WarningVariable warnings -WarningAction SilentlyContinue)
    $visits = [Collections.Generic.List[object]]::new()
    $downloadsFound = [Collections.Generic.List[object]]::new()
    $context = [Collections.Generic.List[object]]::new()
    $steps = [Collections.Generic.List[object]]::new()
    foreach ($warning in $warnings) {
        $steps.Add(@{ Source = 'Descoberta'; Kind = 'Discovery'; Status = 'Atenção'; Detail = [string]$warning })
    }
    if ($databases.Count -eq 0 -and $warnings.Count -eq 0) {
        $steps.Add(@{ Source = 'Descoberta'; Kind = 'Discovery'; Status = 'Vazio'; Detail = 'Nenhuma base compatível localizada.' })
    }

    $sqlite = $null
    if ($databases.Count) {
        $sqlite = Get-Command sqlite3 -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1 -ExpandProperty Source
    }
    foreach ($database in $databases) {
        $source = "$($database.Browser) / $($database.Profile)"
        $database | Add-Member -NotePropertyMembers @{ Snapshot = $null; SnapshotFailure = $null }
        try {
            $settings = @{ Sqlite = $sqlite; Database = $database; Range = $Range; MaxEvents = $MaxEvents }
            foreach ($kind in 'Visits','Downloads','Context') {
                $status = 'Falhou'
                $label = $source
                try {
                    switch ($kind) {
                        'Visits' {
                            $entries = @(Read-HistoryDatabase @settings)
                            $visits.AddRange($entries)
                            $detail = "$($entries.Count) visita(s)."
                        }
                        'Downloads' {
                            $label += ' / Downloads'
                            $entries = @(Read-HistoryDatabase @settings -Downloads)
                            $downloadsFound.AddRange($entries)
                            $detail = "$($entries.Count) download(s)."
                        }
                        'Context' {
                            $label += ' / Contexto'
                            $entries = @(Read-BrowserContext @settings)
                            foreach ($item in $entries) {
                                $context.Add([pscustomobject]@{
                                    Browser = $database.Browser; UserProfile = $database.UserProfile; Profile = $database.Profile
                                    Database = $database.Database; Artifact = $item
                                })
                            }
                            $detail = "$($entries.Count) item(ns) de contexto."
                        }
                    }
                    $status = if ($entries.Count) { 'Concluído' } else { 'Vazio' }
                    if ($database.Snapshot) { $detail += ' Consulta em cópia temporária verificada após bloqueio da base.' }
                }
                catch [System.Management.Automation.PipelineStoppedException] { throw }
                catch { $detail = $_.Exception.Message }
                $steps.Add(@{ Source = $label; Kind = $kind; Status = $status; Detail = "$($database.Database). $detail" })
            }
        }
        finally {
            if ($database.Snapshot) {
                try { Remove-ForensicSqliteSnapshot $database.Snapshot.Database }
                catch [System.Management.Automation.PipelineStoppedException] { throw }
                catch { $steps.Add(@{ Source = $source; Kind = 'Discovery'; Status = 'Atenção'; Detail = "Não foi possível remover a cópia temporária. $($_.Exception.Message)" }) }
            }
        }
    }

    [pscustomobject]@{
        Visits = @($visits | Sort-Object TimeCreatedUtc, Browser, Database, VisitId)
        Downloads = @($downloadsFound | Sort-Object TimeCreatedUtc, Browser, Database, DownloadId)
        Context = $context.ToArray()
        Steps = $steps.ToArray()
    }
}

Export-ModuleMember -Function Get-ForensicBrowserHistory
