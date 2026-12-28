Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'UserProfiles.psm1')
Import-Module (Join-Path $PSScriptRoot 'SqliteSnapshot.psm1')
Import-Module (Join-Path $PSScriptRoot 'Providers/WindowsSecurityLogs.psm1')

function Get-ForensicArtifactSource {
    [CmdletBinding()]
    param([string]$Platform, [string]$Profile)

    if ($Platform -eq 'Windows') {
        if ($Profile -ne 'Persistence') {
            @{ Key = 'hosts'; Path = Join-Path $env:SystemRoot 'System32/drivers/etc'; Pattern = 'hosts'; Depth = 0; Filter = 'Snapshot' }
        }
        if ($Profile -ne 'Access') {
            if ($env:ProgramData) {
                @{ Key = 'startup-files'; Path = Join-Path $env:ProgramData 'Microsoft/Windows/Start Menu/Programs/Startup'; Pattern = '*'; Depth = 0; Filter = 'Snapshot' }
            }
            @{ Key = 'prefetch'; Path = Join-Path $env:SystemRoot 'Prefetch'; Pattern = '*.pf'; Depth = 0; Filter = 'LastWriteUtc' }
            @{ Key = 'amcache'; Path = Join-Path $env:SystemRoot 'AppCompat/Programs'; Pattern = 'Amcache.hve'; Depth = 0; Filter = 'Snapshot' }
            @{ Key = 'srum'; Path = Join-Path $env:SystemRoot 'System32/sru'; Pattern = 'SRUDB.dat'; Depth = 0; Filter = 'Snapshot' }
        }
        if ($Profile -ne 'Persistence') {
            @{ Key = 'usb-setupapi'; Path = Join-Path $env:SystemRoot 'INF'; Pattern = 'setupapi.dev.log*'; Depth = 0; Filter = 'WholeFile' }
            @{ Key = 'recycle-metadata'; Path = Join-Path ($env:SystemDrive + '\') '$Recycle.Bin'; Pattern = '$I*'; Depth = 1; Filter = 'LastWriteUtc' }
        }
    }
    elseif ($Profile -ne 'Access') {
        foreach ($name in 'cron.hourly','cron.daily','cron.weekly','cron.monthly','systemd/system','systemd/user') {
            @{ Key = 'startup-config'; Path = Join-Path '/etc' $name; Pattern = '*'; Depth = 2; Filter = 'Snapshot' }
        }
        foreach ($name in 'rc.local','ld.so.preload') {
            @{ Key = 'startup-config'; Path = '/etc'; Pattern = $name; Depth = 0; Filter = 'Snapshot' }
        }
        @{ Key = 'at-jobs'; Path = '/var/spool/cron/atjobs'; Pattern = 'a*'; Depth = 0; Filter = 'Snapshot' }
    }
    if ($Platform -eq 'Ubuntu' -and $Profile -ne 'Persistence') {
        foreach ($name in 'passwd','group','sudoers') {
            @{ Key = 'access-config'; Path = '/etc'; Pattern = $name; Depth = 0; Filter = 'Snapshot' }
        }
        @{ Key = 'access-config'; Path = '/etc/sudoers.d'; Pattern = '*'; Depth = 0; Filter = 'Snapshot' }
        @{ Key = 'ssh-config'; Path = '/etc/ssh'; Pattern = 'sshd_config'; Depth = 0; Filter = 'Snapshot' }
        @{ Key = 'ssh-config'; Path = '/etc/ssh/sshd_config.d'; Pattern = '*.conf'; Depth = 0; Filter = 'Snapshot' }
        $logs = @{
            '/var/log/apache2' = '*.log*'; '/var/log/nginx' = '*.log*'
            '/var/log/audit' = 'audit.log*'; '/var/log' = @('mail.log*','mail.err*','fail2ban.log*','ufw.log*','cloud-init.log*','cloud-init-output.log*')
        }
        foreach ($path in $logs.Keys) {
            foreach ($pattern in $logs[$path]) {
                @{ Key = 'application-logs'; Path = $path; Pattern = $pattern; Depth = 0; Filter = 'WholeFile' }
            }
        }
    }

    foreach ($home in Get-ForensicUserProfile -Platform $Platform -SkipLinks) {
        $homePath = $home.Home
        if ($Platform -eq 'Windows') {
            if ($Profile -ne 'Persistence') {
                $roaming = $home.Bases.Roaming
                $recent = [IO.Path]::Combine($roaming, 'Microsoft/Windows/Recent')
                @{ Key = 'recent-lnk'; Path = $recent; Pattern = '*.lnk'; Depth = 0; Filter = 'LastWriteUtc' }
                @{ Key = 'jump-lists'; Path = [IO.Path]::Combine($recent, 'AutomaticDestinations'); Pattern = '*.automaticDestinations-ms'; Depth = 0; Filter = 'LastWriteUtc' }
                @{ Key = 'jump-lists'; Path = [IO.Path]::Combine($recent, 'CustomDestinations'); Pattern = '*.customDestinations-ms'; Depth = 0; Filter = 'LastWriteUtc' }
                @{ Key = 'powershell-history'; Path = [IO.Path]::Combine($roaming, 'Microsoft/Windows/PowerShell/PSReadLine'); Pattern = '*_history.txt'; Depth = 0; Filter = 'WholeFile' }
                @{ Key = 'powershell-transcripts'; Path = [IO.Path]::Combine($homePath, 'Documents'); Pattern = 'PowerShell_transcript*.txt'; Depth = 1; Filter = 'LastWriteUtc' }
                @{ Key = 'windows-activity'; Path = [IO.Path]::Combine($home.Bases.Local, 'ConnectedDevicesPlatform'); Pattern = 'ActivitiesCache.db*'; Depth = 1; Filter = 'Snapshot' }
            }
            if ($Profile -ne 'Access') {
                @{ Key = 'startup-files'; Path = [IO.Path]::Combine($home.Bases.Roaming, 'Microsoft/Windows/Start Menu/Programs/Startup'); Pattern = '*'; Depth = 0; Filter = 'Snapshot' }
            }
        }
        elseif ($Profile -ne 'Persistence') {
            foreach ($name in '.bash_history','.zsh_history','.viminfo','.lesshst') {
                @{ Key = 'shell-history'; Path = $homePath; Pattern = $name; Depth = 0; Filter = 'WholeFile' }
            }
            foreach ($name in 'authorized_keys','known_hosts') {
                @{ Key = 'ssh-access'; Path = [IO.Path]::Combine($homePath, '.ssh'); Pattern = $name; Depth = 0; Filter = 'Snapshot' }
            }
            $share = $home.Bases.Data
            @{ Key = 'recent-desktop'; Path = $share; Pattern = 'recently-used.xbel'; Depth = 0; Filter = 'Snapshot' }
            @{ Key = 'recycle-metadata'; Path = [IO.Path]::Combine($share, 'Trash/info'); Pattern = '*.trashinfo'; Depth = 0; Filter = 'LastWriteUtc' }
        }
    }
}

function Get-ForensicArtifactFile {
    [CmdletBinding()]
    param([IO.DirectoryInfo]$Folder, [string]$Pattern, [int]$Depth, [string]$FileNameRegex)

    if ($Folder.Attributes -band [IO.FileAttributes]::ReparsePoint) { return }
    $Folder.GetFiles($Pattern) |
        Where-Object {
            $_.Name -like $Pattern -and (-not $FileNameRegex -or $_.Name -match $FileNameRegex) -and
                -not ($_.Attributes -band [IO.FileAttributes]::ReparsePoint)
        }
    if ($Depth -gt 0) {
        foreach ($child in $Folder.GetDirectories()) {
            try { Get-ForensicArtifactFile $child $Pattern ($Depth - 1) $FileNameRegex }
            catch [System.Management.Automation.PipelineStoppedException] { throw }
            catch { Write-Warning "Falha ao listar '$($child.FullName)'. $($_.Exception.Message)" }
        }
    }
}

function Export-ForensicFileArtifacts {
    [CmdletBinding()]
    param([string]$Platform, [string]$Profile, [psobject]$Range, [string]$Directory)

    $warnings = @()
    $specs = @(Get-ForensicArtifactSource $Platform $Profile -WarningVariable warnings -WarningAction SilentlyContinue)
    $rows = [Collections.Generic.List[object]]::new()
    $steps = [Collections.Generic.List[object]]::new()
    $comparison = if ($Platform -eq 'Windows') { [StringComparer]::OrdinalIgnoreCase } else { [StringComparer]::Ordinal }
    $seen = [Collections.Generic.HashSet[string]]::new($comparison)
    $start = $Range.Start.ToUniversalTime()
    $end = $Range.End.ToUniversalTime()
    foreach ($warning in $warnings) { $steps.Add(@{ Source = 'Perfis'; Status = 'Atenção'; Detail = [string]$warning }) }
    if ($Platform -eq 'Windows') {
        $specs += @(Get-WindowsEndpointLogSource)
        $warnings = @()
        $specs += @(Get-WindowsFirewallLogSource -WarningVariable warnings -WarningAction SilentlyContinue)
        foreach ($warning in $warnings) { $steps.Add(@{ Source = 'firewall-traffic'; Status = 'Atenção'; Detail = [string]$warning }) }
    }

    foreach ($spec in $specs) {
        $warnings = @()
        try {
            $attributes = Get-ForensicPathAttributes -Path $spec.Path
            if (-not ($attributes -band [IO.FileAttributes]::Directory)) { continue }
            $folder = [IO.DirectoryInfo]::new($spec.Path)
            $files = @(Get-ForensicArtifactFile -Folder $folder -Pattern $spec.Pattern -Depth $spec.Depth `
                -FileNameRegex $spec['FileNameRegex'] -WarningVariable warnings -WarningAction SilentlyContinue)
        }
        catch [System.Management.Automation.PipelineStoppedException] { throw }
        catch {
            $steps.Add(@{ Source = $spec.Key; Status = 'Atenção'; Detail = "$($spec.Path). $($_.Exception.Message)" })
            continue
        }
        foreach ($warning in $warnings) { $steps.Add(@{ Source = $spec.Key; Status = 'Atenção'; Detail = [string]$warning }) }
        if ($spec.Key -eq 'windows-activity') {
            $bundleNames = 'ActivitiesCache.db','ActivitiesCache.db-wal','ActivitiesCache.db-shm','ActivitiesCache.db-journal'
            foreach ($group in ($files | Where-Object Name -in $bundleNames | Group-Object DirectoryName)) {
                $database = Join-Path $group.Name 'ActivitiesCache.db'
                if (-not $seen.Add($database)) { continue }
                $snapshot = $null
                $published = $false
                try {
                    $targetFolder = Join-Path $Directory $spec.Key
                    [void][IO.Directory]::CreateDirectory($targetFolder)
                    try { $snapshot = New-ForensicSqliteSnapshot -Database $database -Parent $targetFolder -IncludeSharedMemory }
                    catch [IO.InvalidDataException] {
                        Start-Sleep -Milliseconds 150
                        $snapshot = New-ForensicSqliteSnapshot -Database $database -Parent $targetFolder -IncludeSharedMemory
                    }
                    $name = '{0:D6}' -f ($rows.Count + 1)
                    [IO.Directory]::Move($snapshot.Directory, (Join-Path $targetFolder $name))
                    $published = $true
                    foreach ($member in $snapshot.Files) {
                        $rows.Add([pscustomobject][ordered]@{
                            Source = $spec.Key; SourcePath = $member.FullName; File = "$($spec.Key)/$name/$($member.Name)"
                            Filter = $spec.Filter; Length = $member.Length; CreationUtc = $member.CreationTimeUtc.ToString('o')
                            LastWriteUtc = $member.LastWriteTimeUtc.ToString('o')
                        })
                    }
                }
                catch [System.Management.Automation.PipelineStoppedException] { throw }
                catch {
                    $steps.Add(@{ Source = $spec.Key; Status = 'Atenção'; Detail = "$database. Conjunto SQLite não preservado. $($_.Exception.Message)" })
                }
                finally {
                    if ($snapshot -and -not $published) { Remove-ForensicSqliteSnapshot $snapshot.Database }
                }
            }
            $files = @($files | Where-Object Name -notin $bundleNames)
        }
        foreach ($file in $files) {
            $temporary = $null
            try {
                $changed = $file.LastWriteTimeUtc
                $created = $file.CreationTimeUtc
                if ($spec.Filter -eq 'LastWriteUtc' -and ($changed -lt $start -or $changed -gt $end)) { continue }
                if ($spec.Filter -eq 'FileWindow' -and ($changed.Ticks -lt $start.Ticks -or $created.Ticks -gt $end.Ticks)) { continue }
                if ($seen.Contains($file.FullName)) { continue }
                $targetFolder = [IO.Path]::Combine($Directory, $spec.Key)
                [void][IO.Directory]::CreateDirectory($targetFolder)
                $length = $file.Length
                $extension = if ($file.Extension -match '^\.[A-Za-z0-9_-]{1,32}$') { $file.Extension } else { '' }
                $name = '{0:D6}{1}' -f ($rows.Count + 1), $extension
                $target = [IO.Path]::Combine($targetFolder, $name)
                $temporary = "$target.tmp"
                [IO.File]::Copy($file.FullName, $temporary)
                $file.Refresh()
                if (-not $file.Exists -or $file.Length -ne $length -or $file.LastWriteTimeUtc -ne $changed) {
                    throw 'O arquivo mudou durante a leitura.'
                }
                [IO.File]::Move($temporary, $target)
                $row = [ordered]@{
                    Source = $spec.Key; SourcePath = $file.FullName; File = "$($spec.Key)/$name"
                    Filter = $spec.Filter; Length = $length; CreationUtc = $created.ToString('o')
                    LastWriteUtc = $changed.ToString('o')
                }
                if ($spec.ContainsKey('Product')) { $row.Product = $spec.Product }
                $rows.Add([pscustomobject]$row)
                [void]$seen.Add($file.FullName)
            }
            catch [System.Management.Automation.PipelineStoppedException] { throw }
            catch {
                $steps.Add(@{ Source = $spec.Key; Status = 'Atenção'; Detail = "$($file.FullName). $($_.Exception.Message)" })
            }
            finally { if ([IO.File]::Exists($temporary)) { [IO.File]::Delete($temporary) } }
        }
    }
    foreach ($key in ($specs.Key | Sort-Object -Unique)) {
        $count = @($rows | Where-Object Source -eq $key).Count
        if (-not $count -and ($steps | Where-Object { $_.Source -eq $key -and $_.Status -eq 'Atenção' })) { continue }
        $status = if ($count) { 'Concluído' } else { 'Vazio' }
        $steps.Add(@{ Source = $key; Status = $status; Detail = "$count arquivo(s)." })
    }
    [pscustomobject]@{ Files = $rows.ToArray(); Steps = $steps.ToArray() }
}

Export-ModuleMember -Function Export-ForensicFileArtifacts
