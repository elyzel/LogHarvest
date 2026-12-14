Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Get-ForensicUserHome {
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

function Get-ForensicProfileComparison {
    param([string]$Platform)

    if ($Platform -eq 'Windows') { return [StringComparer]::OrdinalIgnoreCase }
    return [StringComparer]::Ordinal
}

function Get-ForensicPathAttributes {
    param([Parameter(Mandatory)][string]$Path)

    # Evita erros do provedor FileSystem do PowerShell 5.1 durante sondagens com acesso restrito.
    try { [IO.File]::GetAttributes($Path) }
    catch [IO.FileNotFoundException], [IO.DirectoryNotFoundException] { return }
}

function Get-ForensicUserProfile {
    param([string]$Platform, [switch]$SkipLinks)

    $comparison = Get-ForensicProfileComparison $Platform
    $seen = [Collections.Generic.HashSet[string]]::new($comparison)
    $currentHome = [Environment]::GetFolderPath('UserProfile')
    foreach ($homePath in Get-ForensicUserHome -Platform $Platform) {
        if (-not $seen.Add($homePath)) { continue }
        try {
            if (-not [IO.Path]::IsPathRooted($homePath)) { continue }
            $homePath = [IO.Path]::GetFullPath($homePath)
            $attributes = Get-ForensicPathAttributes -Path $homePath
        }
        catch [System.Management.Automation.PipelineStoppedException] { throw }
        catch { Write-Warning "Falha ao inspecionar '$homePath'. $($_.Exception.Message)"; continue }
        if (-not ($attributes -band [IO.FileAttributes]::Directory)) { continue }
        if ($SkipLinks -and ($attributes -band [IO.FileAttributes]::ReparsePoint)) {
            Write-Warning "Perfil '$homePath' ignorado por apontar para outro local."
            continue
        }
        $bases = @{
            Home = $homePath
            Local = [IO.Path]::Combine($homePath, 'AppData/Local')
            Roaming = [IO.Path]::Combine($homePath, 'AppData/Roaming')
            Config = [IO.Path]::Combine($homePath, '.config')
            Data = [IO.Path]::Combine($homePath, '.local/share')
        }
        if ($comparison.Equals($homePath, $currentHome)) {
            if ($Platform -eq 'Windows') {
                if ($env:LOCALAPPDATA) { $bases.Local = $env:LOCALAPPDATA }
                if ($env:APPDATA) { $bases.Roaming = $env:APPDATA }
            }
            if ([IO.Path]::IsPathRooted([string]$env:XDG_CONFIG_HOME)) { $bases.Config = $env:XDG_CONFIG_HOME }
            if ($Platform -eq 'Ubuntu' -and [IO.Path]::IsPathRooted([string]$env:XDG_DATA_HOME)) { $bases.Data = $env:XDG_DATA_HOME }
        }
        [pscustomobject]@{ Home = $homePath; Bases = $bases }
    }
}

function Get-ForensicBrowserProfile {
    param([object[]]$UserProfiles, [hashtable[]]$Browsers, [switch]$SkipLinks)

    foreach ($userProfile in $UserProfiles) {
        foreach ($browser in $Browsers) {
            foreach ($relative in $browser.Paths) {
                $path = [IO.Path]::Combine($userProfile.Bases[$browser.Base], $relative)
                try {
                    $attributes = Get-ForensicPathAttributes -Path $path
                    if (-not ($attributes -band [IO.FileAttributes]::Directory)) { continue }
                    if ($SkipLinks -and ($attributes -band [IO.FileAttributes]::ReparsePoint)) {
                        Write-Warning "Diretório de navegador '$path' ignorado por apontar para outro local."
                        continue
                    }
                    $root = [IO.DirectoryInfo]::new($path)
                }
                catch [System.Management.Automation.PipelineStoppedException] { throw }
                catch { Write-Warning "Falha ao listar perfis de $($browser.Name) em '$path'. $($_.Exception.Message)"; continue }

                $profiles = @($root)
                try { $profiles += $root.GetDirectories() }
                catch [System.Management.Automation.PipelineStoppedException] { throw }
                catch { Write-Warning "Falha ao listar subdiretórios de '$path'. $($_.Exception.Message)" }
                foreach ($profile in $profiles) {
                    try { $attributes = Get-ForensicPathAttributes -Path $profile.FullName }
                    catch [System.Management.Automation.PipelineStoppedException] { throw }
                    catch { Write-Warning "Falha ao inspecionar '$($profile.FullName)'. $($_.Exception.Message)"; continue }
                    if (-not ($attributes -band [IO.FileAttributes]::Directory)) { continue }
                    if ($SkipLinks -and ($attributes -band [IO.FileAttributes]::ReparsePoint)) {
                        Write-Warning "Perfil de navegador '$($profile.FullName)' ignorado por apontar para outro local."
                        continue
                    }
                    [pscustomobject]@{
                        Browser = $browser.Name; Engine = $browser.Engine; Profile = $profile.Name
                        UserProfile = $userProfile.Home; Directory = $profile.FullName
                    }
                }
            }
        }
    }
}

Export-ModuleMember -Function Get-ForensicUserHome, Get-ForensicProfileComparison, Get-ForensicUserProfile, Get-ForensicBrowserProfile, Get-ForensicPathAttributes
