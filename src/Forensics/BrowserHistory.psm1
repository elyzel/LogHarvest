Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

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

function Get-BrowserHome {
    param([string]$Platform)

    $currentHome = [Environment]::GetFolderPath('UserProfile')
    if ($currentHome) { $currentHome }
    if ($Platform -eq 'Windows') {
        try { $profiles = Get-ChildItem -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList' -ErrorAction Stop }
        catch [System.Management.Automation.PipelineStoppedException] { throw }
        catch { Write-Warning "Falha ao listar os perfis do Windows. $($_.Exception.Message)"; return }
        foreach ($profile in $profiles) {
            try { $path = Get-ItemPropertyValue -LiteralPath $profile.PSPath -Name ProfileImagePath -ErrorAction Stop }
            catch [System.Management.Automation.PipelineStoppedException] { throw }
            catch { Write-Warning "Falha ao ler o registro do perfil '$($profile.PSChildName)'. $($_.Exception.Message)"; continue }
            if ($path) { [Environment]::ExpandEnvironmentVariables($path) }
        }
    }
    else {
        try { $accounts = Get-Content -LiteralPath '/etc/passwd' -ErrorAction Stop }
        catch [System.Management.Automation.PipelineStoppedException] { throw }
        catch { Write-Warning "Falha ao listar as contas locais do Ubuntu. $($_.Exception.Message)"; return }
        foreach ($line in $accounts) {
            $fields = $line.Split(':')
            $uid = 0
            if ($fields.Count -eq 7 -and [int]::TryParse($fields[2], [ref]$uid) -and
                ($uid -eq 0 -or ($uid -ge 1000 -and $uid -ne 65534)) -and $fields[5].StartsWith('/')) {
                $fields[5]
            }
        }
    }
}

function Get-HistoryDatabase {
    [CmdletBinding()]
    param([string]$Platform, [hashtable[]]$Browsers)

    $comparison = if ($Platform -eq 'Windows') { [StringComparer]::OrdinalIgnoreCase } else { [StringComparer]::Ordinal }
    $seenHomes = [Collections.Generic.HashSet[string]]::new($comparison)
    $seenFiles = [Collections.Generic.HashSet[string]]::new($comparison)
    $currentHome = [Environment]::GetFolderPath('UserProfile')

    foreach ($homePath in Get-BrowserHome -Platform $Platform) {
        if (-not $seenHomes.Add($homePath)) { continue }
        try { $homeFolder = Get-Item -LiteralPath $homePath -ErrorAction Stop }
        catch [System.Management.Automation.ItemNotFoundException] { continue }
        catch [System.Management.Automation.PipelineStoppedException] { throw }
        catch { Write-Warning "Falha ao inspecionar '$homePath'. $($_.Exception.Message)"; continue }
        if (-not $homeFolder.PSIsContainer) { continue }

        $bases = @{
            Home = $homeFolder.FullName
            Local = Join-Path $homeFolder.FullName 'AppData/Local'
            Roaming = Join-Path $homeFolder.FullName 'AppData/Roaming'
            Config = Join-Path $homeFolder.FullName '.config'
        }
        if ($comparison.Equals($homePath, $currentHome)) {
            if ($Platform -eq 'Windows') {
                if ($env:LOCALAPPDATA) { $bases.Local = $env:LOCALAPPDATA }
                if ($env:APPDATA) { $bases.Roaming = $env:APPDATA }
            }
            elseif ([IO.Path]::IsPathRooted([string]$env:XDG_CONFIG_HOME)) { $bases.Config = $env:XDG_CONFIG_HOME }
        }
        foreach ($browser in $Browsers) {
            $fileName = $script:HistoryQueries[$browser.Engine].File
            foreach ($relative in $browser.Paths) {
                $path = Join-Path $bases[$browser.Base] $relative
                try {
                    $root = Get-Item -LiteralPath $path -ErrorAction Stop
                    if (-not $root.PSIsContainer) { continue }
                    $profiles = @($root; Get-ChildItem -LiteralPath $path -Directory -Force -ErrorAction Stop)
                }
                catch [System.Management.Automation.ItemNotFoundException] { continue }
                catch [System.Management.Automation.PipelineStoppedException] { throw }
                catch { Write-Warning "Falha ao listar perfis de $($browser.Name) em '$path'. $($_.Exception.Message)"; continue }

                foreach ($profile in $profiles) {
                    $pathToDatabase = Join-Path $profile.FullName $fileName
                    try { $database = Get-Item -LiteralPath $pathToDatabase -Force -ErrorAction Stop }
                    catch [System.Management.Automation.ItemNotFoundException] { continue }
                    catch [System.Management.Automation.PipelineStoppedException] { throw }
                    catch { Write-Warning "Falha ao localizar '$pathToDatabase'. $($_.Exception.Message)"; continue }
                    if ($database.PSIsContainer -or -not $seenFiles.Add($database.FullName)) { continue }
                    [pscustomobject]@{
                        Browser = $browser.Name; Engine = $browser.Engine; Profile = $profile.Name
                        UserProfile = $homeFolder.FullName; Database = $database.FullName
                    }
                }
            }
        }
    }
}

function Read-HistoryDatabase {
    param([string]$Sqlite, [psobject]$Database, [psobject]$Range, [int]$MaxEvents)

    $schema = $script:HistoryQueries[$Database.Engine]
    # Bancos guardam microssegundos inteiros, enquanto DateTime usa ticks de 100 ns.
    $start = [decimal]::Ceiling(([decimal]($Range.Start.ToUniversalTime().Ticks - $schema.Epoch.Ticks)) / 10)
    $end = [decimal]::Floor(([decimal]($Range.End.ToUniversalTime().Ticks - $schema.Epoch.Ticks)) / 10)
    $culture = [cultureinfo]::InvariantCulture
    $query = $schema.Query -f $start.ToString($culture), $end.ToString($culture)
    if ($MaxEvents -gt 0) { $query += ' LIMIT ' + $MaxEvents.ToString($culture) }
    # A URI percent-encoded também funciona com builds do sqlite3 que recebem argv em ANSI.
    if ([Environment]::OSVersion.Platform -eq [PlatformID]::Win32NT) {
        $nullDevice = 'NUL'
        $databaseUri = ([uri]$Database.Database).AbsoluteUri
    }
    else {
        $nullDevice = '/dev/null'
        $segments = $Database.Database.Split('/') | ForEach-Object { [uri]::EscapeDataString($_) }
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
            throw "SQLite retornou código $($process.ExitCode). $($errors.GetAwaiter().GetResult().Trim())"
        }
        $json = $output.GetAwaiter().GetResult()
    }
    finally { $process.Dispose() }

    if ([string]::IsNullOrWhiteSpace($json)) { return }
    $parsed = ConvertFrom-Json -InputObject $json
    foreach ($visit in $parsed) {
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
    $steps = [Collections.Generic.List[object]]::new()
    foreach ($warning in $warnings) {
        $steps.Add(@{ Source = 'Descoberta'; Status = 'Atenção'; Detail = [string]$warning })
    }
    if ($databases.Count -eq 0 -and $warnings.Count -eq 0) {
        $steps.Add(@{ Source = 'Descoberta'; Status = 'Vazio'; Detail = 'Nenhuma base compatível localizada.' })
    }

    $sqlite = $null
    if ($databases.Count) {
        $sqlite = Get-Command sqlite3 -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    }
    foreach ($database in $databases) {
        $source = "$($database.Browser) / $($database.Profile)"
        $status = 'Falhou'
        try {
            if (-not $sqlite) { throw 'sqlite3 não foi encontrado no PATH.' }
            $entries = @(Read-HistoryDatabase -Sqlite $sqlite.Source -Database $database -Range $Range -MaxEvents $MaxEvents)
            $visits.AddRange($entries)
            $status = if ($entries.Count) { 'Concluído' } else { 'Vazio' }
            $detail = "$($entries.Count) visita(s)."
        }
        catch [System.Management.Automation.PipelineStoppedException] { throw }
        catch { $detail = $_.Exception.Message }
        $steps.Add(@{ Source = $source; Status = $status; Detail = "$($database.Database). $detail" })
    }

    [pscustomobject]@{ Visits = @($visits | Sort-Object TimeCreatedUtc, Browser, Database, VisitId); Steps = $steps.ToArray() }
}

Export-ModuleMember -Function Get-ForensicBrowserHistory
