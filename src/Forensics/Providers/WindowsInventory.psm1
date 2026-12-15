Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Get-RegistryArtifact {
    param([string]$Path, [int]$Depth = 0, [string[]]$Names)

    try { $key = Get-Item -LiteralPath $Path -ErrorAction Stop }
    catch [System.Management.Automation.ItemNotFoundException] { return }
    catch [UnauthorizedAccessException], [Security.SecurityException] {
        Write-Warning "Acesso ao Registro indisponível em '$Path'. $($_.Exception.Message)"
        return
    }
    if ($null -eq $key) { return }
    try {
        foreach ($name in $key.GetValueNames()) {
            if ($Names -and $name -notin $Names) { continue }
            $data = $key.GetValue($name, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
            $kind = $key.GetValueKind($name).ToString()
            if ($data -is [byte[]]) { $data = [Convert]::ToBase64String($data); $kind = 'BinaryBase64' }
            [pscustomobject]@{ Path = $key.Name; Name = $name; Kind = $kind; Data = $data }
        }
        $children = if ($Depth -gt 0) { $key.GetSubKeyNames() }
    }
    catch [UnauthorizedAccessException], [Security.SecurityException] {
        Write-Warning "Leitura do Registro incompleta em '$Path'. $($_.Exception.Message)"
        return
    }
    finally { $key.Dispose() }
    foreach ($child in $children) { Get-RegistryArtifact (Join-Path $Path $child) ($Depth - 1) }
}

function Invoke-WindowsInventoryCommand {
    param([string]$Name, [string[]]$Arguments)

    $PSNativeCommandUseErrorActionPreference = $false
    $ErrorActionPreference = 'Continue'
    $output = @(& (Join-Path $env:SystemRoot "System32/$Name.exe") @Arguments 2>&1)
    if ($LASTEXITCODE -ne 0) { throw "$Name retornou $LASTEXITCODE. $($output -join ' ')" }
    $output
}

function Get-WindowsAdditionalCollector {
    @{ Key = 'execution-registry'; Profiles = @('Persistence'); Read = {
        $controlSet = 'HKLM:\SYSTEM\CurrentControlSet'
        Get-RegistryArtifact (Join-Path $controlSet 'Control/Session Manager/AppCompatCache')
        foreach ($service in 'bam','dam') {
            foreach ($path in "Services/$service/UserSettings","Services/$service/State/UserSettings") {
                Get-RegistryArtifact (Join-Path $controlSet $path) 1
            }
        }
    } }
    @{ Key = 'user-registry'; Profiles = @('Access','Persistence'); Read = {
        foreach ($sid in [Microsoft.Win32.Registry]::Users.GetSubKeyNames()) {
            if ($sid -notmatch '^S-1-(?:5-21|12-1)-[\d-]+$') { continue }
            $name = "HKEY_USERS\$sid"
            $explorer = "Registry::$name\Software\Microsoft\Windows\CurrentVersion\Explorer"
            Get-RegistryArtifact (Join-Path $explorer 'UserAssist') 2
            Get-RegistryArtifact (Join-Path $explorer 'RunMRU')
            Get-RegistryArtifact (Join-Path $explorer 'RecentDocs') 1
            Get-RegistryArtifact (Join-Path $explorer 'ComDlg32/OpenSaveMRU') 1
            Get-RegistryArtifact (Join-Path $explorer 'ComDlg32/OpenSavePidlMRU') 1
            Get-RegistryArtifact "Registry::$name\Software\Microsoft\Windows\Shell\BagMRU" 2
            Get-RegistryArtifact "Registry::$name\Software\Microsoft\Windows\Shell\Bags" 3
            Get-RegistryArtifact "Registry::${name}_Classes\Local Settings\Software\Microsoft\Windows\Shell\BagMRU" 2
            Get-RegistryArtifact "Registry::${name}_Classes\Local Settings\Software\Microsoft\Windows\Shell\Bags" 3
        }
    } }
    @{ Key = 'usb-registry'; Profiles = @('Access'); Read = {
        Get-RegistryArtifact 'HKLM:\SYSTEM\MountedDevices'
        Get-RegistryArtifact 'HKLM:\SYSTEM\CurrentControlSet\Enum\USBSTOR' 2
    } }
    @{ Key = 'startup-registry'; Profiles = @('Persistence'); Read = {
        foreach ($branch in 'HKLM:\SOFTWARE','HKLM:\SOFTWARE\WOW6432Node','HKCU:\SOFTWARE') {
            Get-RegistryArtifact (Join-Path $branch 'Microsoft/Windows NT/CurrentVersion/Winlogon') -Names Shell,Userinit,Taskman,GinaDLL
            Get-RegistryArtifact (Join-Path $branch 'Microsoft/Windows NT/CurrentVersion/Image File Execution Options') 2
            $windows = Join-Path $branch 'Microsoft/Windows NT/CurrentVersion/Windows'
            try { Get-ItemProperty -LiteralPath $windows -ErrorAction Stop | Select-Object PSPath,AppInit_DLLs,LoadAppInit_DLLs,RequireSignedAppInit_DLLs }
            catch [System.Management.Automation.ItemNotFoundException] { }
        }
        $classes = 'HKCU:\SOFTWARE\Classes\CLSID'
        if (Test-Path -LiteralPath $classes) {
            foreach ($class in Get-ChildItem -LiteralPath $classes) {
                try { $name = $class.PSPath }
                finally { $class.Dispose() }
                foreach ($server in 'InprocServer32','LocalServer32') {
                    Get-RegistryArtifact (Join-Path $name $server) -Names @('', 'ThreadingModel', 'ServerExecutable')
                }
            }
        }
    } }
    @{ Key = 'scheduled-task-xml'; Profiles = @('Persistence'); Read = {
        Get-ScheduledTask -ErrorAction Stop | ForEach-Object {
            try {
                $xml = Export-ScheduledTask -TaskName $_.TaskName -TaskPath $_.TaskPath -ErrorAction Stop
                [pscustomobject]@{ Name = $_.TaskName; Path = $_.TaskPath; Xml = $xml }
            }
            catch [System.Management.Automation.PipelineStoppedException] { throw }
            catch { Write-Warning "Falha ao exportar XML de $($_.Exception.Message)" }
        }
    } }
    @{ Key = 'bits-jobs'; Profiles = @('Persistence'); Read = {
        Get-BitsTransfer -ErrorAction Stop | Select-Object JobId, DisplayName, JobState, OwnerAccount, CreationTime, TransferType, BytesTransferred, BytesTotal
    } }
    @{ Key = 'arp-neighbors'; Profiles = @('Access'); Read = { Invoke-WindowsInventoryCommand 'arp' @('-a') } }
    @{ Key = 'routes'; Profiles = @('Access'); Read = { Invoke-WindowsInventoryCommand 'route' @('print') } }
    @{ Key = 'firewall-rules'; Profiles = @('Access'); Read = {
        Get-NetFirewallRule -ErrorAction Stop | Select-Object Name,DisplayName,Enabled,Direction,Action,Profile
    } }
    @{ Key = 'smb-shares'; Profiles = @('Access'); Read = {
        Get-SmbShare -ErrorAction Stop | Select-Object Name,Path,Description,ShareState,ScopeName
    } }
    @{ Key = 'smb-sessions'; Profiles = @('Access'); Read = {
        Get-SmbSession -ErrorAction Stop | Select-Object SessionId,ClientComputerName,ClientUserName,NumOpens
    } }
    @{ Key = 'mapped-drives'; Profiles = @('Access'); Read = {
        Get-PSDrive -PSProvider FileSystem | Select-Object Name,Root,DisplayRoot
    } }
    @{ Key = 'wifi-profiles'; Profiles = @('Access'); Read = { Invoke-WindowsInventoryCommand 'netsh' @('wlan','show','profiles') } }
    @{ Key = 'proxy'; Profiles = @('Access'); Read = {
        Invoke-WindowsInventoryCommand 'netsh' @('winhttp','show','proxy')
        $path = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'
        Get-ItemProperty -LiteralPath $path -ErrorAction Stop | Select-Object ProxyEnable,ProxyServer,ProxyOverride,AutoConfigURL
    } }
    @{ Key = 'shadow-copies'; Profiles = @(); Read = {
        Get-CimInstance Win32_ShadowCopy -ErrorAction Stop | Select-Object ID,DeviceObject,VolumeName,InstallDate,State
    } }
    @{ Key = 'audit-policy'; Profiles = @(); Read = { Invoke-WindowsInventoryCommand 'auditpol' @('/get','/category:*') } }
    @{ Key = 'clock'; Profiles = @(); Read = { Invoke-WindowsInventoryCommand 'w32tm' @('/query','/status','/verbose') } }
}

function Get-WindowsProcessEvidence {
    param([switch]$Quick)

    $files = @{}
    try {
        $processes = @(Get-CimInstance Win32_Process -ErrorAction Stop | Select-Object ProcessId,ParentProcessId,Name,ExecutablePath,CreationDate,CommandLine)
    }
    catch [Microsoft.Management.Infrastructure.CimException] {
        Write-Warning 'CIM indisponível para PID pai, criação e linha de comando dos processos.'
        $processes = @(Get-Process | Select-Object @{n='ProcessId';e={$_.Id}},ParentProcessId,Name,@{n='ExecutablePath';e={$_.Path}},CreationDate,CommandLine)
    }
    foreach ($process in $processes) {
        if ($Quick) {
            [pscustomobject]@{
                ProcessId = $process.ProcessId; ParentProcessId = $process.ParentProcessId; Name = $process.Name
                ExecutablePath = $process.ExecutablePath; CreationDate = $process.CreationDate; CommandLine = $process.CommandLine
                Executable = $null; Modules = @(); ModuleError = $null
            }
            continue
        }
        $path = $process.ExecutablePath
        $file = $null
        if ($path -and $path -match '^[A-Za-z]:[\\/]') {
            if (-not $files.ContainsKey($path)) {
                try {
                    $drive = [IO.DriveInfo]::new([IO.Path]::GetPathRoot($path))
                    if ($drive.DriveType -ne [IO.DriveType]::Fixed) { throw 'Volume fora da coleta de executáveis locais.' }
                    $signature = Get-AuthenticodeSignature -LiteralPath $path -ErrorAction Stop
                    $files[$path] = @{
                        SHA256 = (Get-FileHash -LiteralPath $path -Algorithm SHA256 -ErrorAction Stop).Hash
                        Signature = $signature.Status.ToString()
                        Signer = if ($signature.SignerCertificate) { $signature.SignerCertificate.Subject } else { $null }
                        Error = $null
                    }
                }
                catch [System.Management.Automation.PipelineStoppedException] { throw }
                catch { $files[$path] = @{ SHA256 = $null; Signature = $null; Signer = $null; Error = $_.Exception.Message } }
            }
            $file = $files[$path]
        }
        $modules = @()
        $moduleError = $null
        try { $modules = @((Get-Process -Id $process.ProcessId -ErrorAction Stop).Modules | ForEach-Object { $_.FileName }) }
        catch [System.Management.Automation.PipelineStoppedException] { throw }
        catch { $moduleError = $_.Exception.Message }
        [pscustomobject]@{
            ProcessId = $process.ProcessId; ParentProcessId = $process.ParentProcessId; Name = $process.Name
            ExecutablePath = $path; CreationDate = $process.CreationDate; CommandLine = $process.CommandLine
            Executable = $file; Modules = $modules; ModuleError = $moduleError
        }
    }
}

Export-ModuleMember -Function Get-WindowsAdditionalCollector, Get-WindowsProcessEvidence
