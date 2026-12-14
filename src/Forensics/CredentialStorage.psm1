Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'UserProfiles.psm1')

function Get-StorageIndicator {
    param([string]$Path, [switch]$Directory)

    try { $attributes = Get-ForensicPathAttributes -Path $Path }
    catch [System.Management.Automation.PipelineStoppedException] { throw }
    catch { return 'Unavailable' }
    if ($null -eq $attributes) { return 'NotFound' }
    if ($attributes -band [IO.FileAttributes]::ReparsePoint) { return 'SkippedLink' }
    if ([bool]($attributes -band [IO.FileAttributes]::Directory) -ne [bool]$Directory) { return 'UnexpectedType' }
    return 'Present'
}

function Get-LocalPasswordPolicy {
    $policies = @(
        @{ Application = 'Chrome'; Branch = 'Google/Chrome'; Name = 'PasswordManagerEnabled' }
        @{ Application = 'Edge'; Branch = 'Microsoft/Edge'; Name = 'PasswordManagerEnabled' }
        @{ Application = 'Firefox'; Branch = 'Mozilla/Firefox'; Name = 'OfferToSaveLogins' }
    )
    foreach ($hive in 'HKLM','HKCU') {
        $scope = if ($hive -eq 'HKLM') { 'Machine' } else { 'AcquisitionAccount' }
        foreach ($policy in $policies) {
            $key = $null
            $status = 'NotConfigured'
            try {
                $key = Get-Item -LiteralPath "${hive}:\Software\Policies\$($policy.Branch)" -ErrorAction Stop
                $value = if ($null -ne $key) {
                    $key.GetValue($policy.Name, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
                }
                if ($null -ne $value) {
                    $status = 'UnexpectedValue'
                    if ($value -is [int] -and $value -eq 0) { $status = 'Disabled' }
                    if ($value -is [int] -and $value -eq 1) { $status = 'Enabled' }
                }
            }
            catch [System.Management.Automation.ItemNotFoundException] { }
            catch [System.Management.Automation.PipelineStoppedException] { throw }
            catch { $status = 'Unavailable' }
            finally { if ($null -ne $key) { $key.Dispose() } }
            [pscustomobject]@{
                Application = $policy.Application; Scope = $scope; Policy = $policy.Name; Status = $status
            }
        }
    }
}

function Get-ForensicCredentialStorage {
    [CmdletBinding()]
    param([Parameter(Mandatory)][ValidateSet('Windows','Ubuntu')][string]$Platform)

    $catalog = Import-PowerShellDataFile -LiteralPath (Join-Path $PSScriptRoot '../../config/Forensic.Browsers.psd1')
    $homes = @(Get-ForensicUserProfile -Platform $Platform -SkipLinks)
    $seen = [Collections.Generic.HashSet[string]]::new((Get-ForensicProfileComparison $Platform))
    $stores = @(foreach ($profile in Get-ForensicBrowserProfile -UserProfiles $homes -Browsers $catalog[$Platform] -SkipLinks) {
        $markers = if ($profile.Engine -eq 'Firefox') {
            @{ File = 'logins.json'; Store = 'Profile' }
        }
        else {
            @{ File = 'Login Data'; Store = 'Profile' }
            @{ File = 'Login Data For Account'; Store = 'Account' }
        }
        foreach ($marker in $markers) {
            $path = [IO.Path]::Combine($profile.Directory, $marker.File)
            if (-not $seen.Add($path)) { continue }
            $status = Get-StorageIndicator -Path $path
            # As pastas de dados do navegador também contêm caches e outros diretórios sem perfil.
            if ($status -eq 'NotFound') { continue }
            [pscustomobject]@{
                Application = $profile.Browser; Store = $marker.Store; UserProfile = $profile.UserProfile
                BrowserProfile = $profile.Profile; Status = $status
            }
        }
    })
    $stores += @(foreach ($home in $homes) {
        $specs = @(
            @{ Application = 'Git'; Store = 'HomeCredentialStore'; Path = [IO.Path]::Combine($home.Home, '.git-credentials'); Directory = $false }
            @{ Application = 'Git'; Store = 'ConfigCredentialStore'; Path = [IO.Path]::Combine($home.Bases.Config, 'git/credentials'); Directory = $false }
            if ($Platform -eq 'Windows') {
                @{ Application = 'Windows Credential Manager'; Store = 'Local'; Path = [IO.Path]::Combine($home.Bases.Local, 'Microsoft/Credentials'); Directory = $true }
                @{ Application = 'Windows Credential Manager'; Store = 'Roaming'; Path = [IO.Path]::Combine($home.Bases.Roaming, 'Microsoft/Credentials'); Directory = $true }
                @{ Application = 'Windows Credential Manager'; Store = 'Vault'; Path = [IO.Path]::Combine($home.Bases.Local, 'Microsoft/Vault'); Directory = $true }
            }
            else {
                @{ Application = 'GNOME Keyring'; Store = 'Desktop'; Path = [IO.Path]::Combine($home.Bases.Data, 'keyrings'); Directory = $true }
            }
        )
        foreach ($spec in $specs) {
            [pscustomobject]@{
                Application = $spec.Application; Store = $spec.Store; UserProfile = $home.Home; BrowserProfile = $null
                Status = Get-StorageIndicator -Path $spec.Path -Directory:$spec.Directory
            }
        }
    })
    $policies = @(if ($Platform -eq 'Windows') { Get-LocalPasswordPolicy })
    [pscustomobject][ordered]@{
        CapturedUtc = [datetime]::UtcNow.ToString('o')
        TimeBasis = 'Snapshot'
        PresentIndicators = @($stores | Where-Object Status -eq 'Present').Count
        Stores = $stores
        WindowsPolicies = $policies
    }
}

Export-ModuleMember -Function Get-ForensicCredentialStorage
