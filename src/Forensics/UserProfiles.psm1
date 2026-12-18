Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Get-WindowsProfileRegistration {
    foreach ($profile in Get-ChildItem -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList' -ErrorAction Stop) {
        $path = $null
        try { $path = Get-ItemPropertyValue -LiteralPath $profile.PSPath -Name ProfileImagePath -ErrorAction Stop }
        catch [System.Management.Automation.PipelineStoppedException] { throw }
        catch { Write-Warning "Falha ao ler o registro do perfil '$($profile.PSChildName)'. $($_.Exception.Message)" }
        [pscustomobject]@{
            SID = $profile.PSChildName
            ProfilePath = if ($path) { [Environment]::ExpandEnvironmentVariables($path) }
        }
    }
}

function Read-WindowsRegisteredUserProfile {
    foreach ($profile in Get-WindowsProfileRegistration) {
        # ProfileList pode conservar chaves .bak que não são registros ativos.
        if ($profile.SID -notmatch '^S-1-\d+(?:-\d+)+$') { continue }
        $sid = [Security.Principal.SecurityIdentifier]::new($profile.SID)
        $domain = $null
        $name = $null
        $type = 'Unresolved'
        try {
            $account = $sid.Translate([Security.Principal.NTAccount]).Value
            $domain, $name = $account -split '\\', 2
            if (-not $name) { $name = $domain; $domain = $null }
            if ($domain -eq [Environment]::MachineName) { $type = 'Local' }
            elseif ($sid.Value -in 'S-1-5-18','S-1-5-19','S-1-5-20') { $type = 'System' }
            elseif ($domain -and $sid.IsAccountSid() -and $domain -notin 'AzureAD','MicrosoftAccount','BUILTIN') { $type = 'Domain' }
            else { $type = 'External' }
        }
        catch [Security.Principal.IdentityNotMappedException] {
            # O SID registrado continua sendo a evidência quando o nome não pode ser resolvido.
        }
        [pscustomobject]@{
            Name = $name; Domain = $domain; SID = $sid.Value
            AccountType = $type; ProfilePath = $profile.ProfilePath
        }
    }
}

function Get-LocalAccountCreationEvents {
    param([string[]]$SIDs)

    $dates = @{}
    if ($SIDs.Count) {
        try {
            Get-WinEvent -FilterHashtable @{ LogName = 'Security'; ProviderName = 'Microsoft-Windows-Security-Auditing'; Id = 4720 } -Oldest -ErrorAction Stop |
                ForEach-Object {
                    $event = $_
                    try {
                        $xml = [xml]$event.ToXml()
                        $target = $xml.SelectSingleNode("//*[local-name()='EventData']/*[local-name()='Data'][@Name='TargetSid']")
                        if ($target -and $target.InnerText -in $SIDs -and $event.TimeCreated -and -not $dates.ContainsKey($target.InnerText)) {
                            $dates[$target.InnerText] = @{
                                Utc = $event.TimeCreated.ToUniversalTime().ToString('o')
                                RecordId = $event.RecordId
                            }
                        }
                    }
                    finally { $event.Dispose() }
                }
        }
        catch [System.Management.Automation.PipelineStoppedException] { throw }
        catch {
            if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound,*') {
                Write-Verbose "Datas de criação no log Segurança indisponíveis. $($_.Exception.Message)"
            }
        }
    }
    $dates
}

function Get-DomainAccountCreationDates {
    param([string]$Domain, [string[]]$SIDs)

    $dates = @{}
    $directory = $root = $search = $results = $null
    try {
        $context = [DirectoryServices.ActiveDirectory.DirectoryContext]::new('Domain', $Domain)
        $directory = [DirectoryServices.ActiveDirectory.Domain]::GetDomain($context)
        $root = $directory.GetDirectoryEntry()
        $search = [DirectoryServices.DirectorySearcher]::new($root)
        $search.ClientTimeout = [timespan]::FromSeconds(5)
        $search.ServerTimeLimit = [timespan]::FromSeconds(5)
        $filters = foreach ($value in $SIDs) {
            $sid = [Security.Principal.SecurityIdentifier]::new($value)
            $bytes = [byte[]]::new($sid.BinaryLength)
            $sid.GetBinaryForm($bytes, 0)
            $encoded = [BitConverter]::ToString($bytes).Replace('-', '\')
            "(objectSid=\$encoded)"
        }
        $search.Filter = "(&(objectCategory=person)(objectClass=user)(|$($filters -join '')))"
        [void]$search.PropertiesToLoad.AddRange([string[]]@('objectSid', 'whenCreated'))
        $results = $search.FindAll()
        foreach ($result in $results) {
            $properties = $result.Properties
            if (-not $properties['objectsid'].Count -or -not $properties['whencreated'].Count) { continue }
            $sid = [Security.Principal.SecurityIdentifier]::new([byte[]]$properties['objectsid'][0], 0)
            $created = [datetime]$properties['whencreated'][0]
            if ($created.Kind -eq [DateTimeKind]::Unspecified) { $created = [datetime]::SpecifyKind($created, [DateTimeKind]::Utc) }
            $dates[$sid.Value] = $created.ToUniversalTime().ToString('o')
        }
    }
    catch [System.Management.Automation.PipelineStoppedException] { throw }
    catch { Write-Verbose "Datas de criação de contas do domínio '$Domain' indisponíveis. $($_.Exception.Message)" }
    finally {
        foreach ($resource in $results, $search, $root, $directory) { if ($null -ne $resource) { $resource.Dispose() } }
    }
    $dates
}

function Add-WindowsAccountCreationEvidence {
    param([object[]]$Accounts, [switch]$RegisteredProfiles)

    $locals = @($Accounts | Where-Object { $_.SID -and (-not $RegisteredProfiles -or $_.AccountType -eq 'Local') } | ForEach-Object SID)
    $localDates = Get-LocalAccountCreationEvents -SIDs $locals
    $domainDates = @{}
    if ($RegisteredProfiles) {
        foreach ($group in ($Accounts | Where-Object AccountType -eq Domain | Group-Object Domain)) {
            $dates = Get-DomainAccountCreationDates -Domain $group.Name -SIDs @($group.Group | ForEach-Object SID)
            foreach ($sid in $dates.Keys) { $domainDates[$sid] = $dates[$sid] }
        }
    }
    foreach ($account in $Accounts) {
        $date = $source = $recordId = $null
        if ($account.SID -and $localDates.ContainsKey($account.SID)) {
            $date = $localDates[$account.SID].Utc
            $source = 'Security/4720'
            $recordId = $localDates[$account.SID].RecordId
        }
        elseif ($account.SID -and $domainDates.ContainsKey($account.SID)) {
            $date = $domainDates[$account.SID]
            $source = 'ActiveDirectory/whenCreated'
        }
        $account | Add-Member -NotePropertyMembers @{
            AccountCreatedUtc = $date; AccountCreationSource = $source; AccountCreationRecordId = $recordId
        } -PassThru
    }
}

function Get-WindowsRegisteredUserProfile {
    Add-WindowsAccountCreationEvidence -Accounts @(Read-WindowsRegisteredUserProfile) -RegisteredProfiles
}

function Get-ForensicUserHome {
    param([string]$Platform)

    $currentHome = [Environment]::GetFolderPath('UserProfile')
    if ($currentHome) { $currentHome }
    if ($Platform -eq 'Windows') {
        try { $profiles = @(Get-WindowsProfileRegistration) }
        catch [System.Management.Automation.PipelineStoppedException] { throw }
        catch { Write-Warning "Falha ao listar os perfis do Windows. $($_.Exception.Message)"; return }
        foreach ($profile in $profiles) {
            if ($profile.ProfilePath) { $profile.ProfilePath }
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

Export-ModuleMember -Function Get-ForensicUserHome, Get-ForensicProfileComparison, Get-ForensicUserProfile, Get-ForensicBrowserProfile, Get-ForensicPathAttributes, Get-WindowsProfileRegistration, Get-WindowsRegisteredUserProfile, Add-WindowsAccountCreationEvidence
