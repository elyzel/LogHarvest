$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$module = Import-Module (Join-Path $PSScriptRoot '../src/Forensics/Providers/WindowsStorage.psm1') -Force -PassThru
try {
    & $module {
        function script:Get-Disk {
            param($ErrorAction)
            [pscustomobject]@{
                FriendlyName = 'System disk'; Number = 0; BusType = 'NVMe'; SerialNumber = 'demo'
                Size = 128GB; IsOffline = $false
            }
        }
        function script:Get-Partition {
            param($ErrorAction)
            [pscustomobject]@{
                DiskNumber = 0; PartitionNumber = 1; DriveLetter = $null
                AccessPaths = @(); Type = 'System'; GptType = '{C12A7328-F81F-11D2-BA4B-00A0C93EC93B}'; MbrType = $null
                Size = 260MB; Offset = 1MB; IsBoot = $false; IsSystem = $true; IsHidden = $true
            }
        }
        function script:Get-PnpDevice {
            param($Class, [switch]$PresentOnly, $ErrorAction)
            if ($ProgressPreference -ne 'SilentlyContinue') { throw 'PnP progress can overlap the collection panel.' }
            [pscustomobject]@{ FriendlyName = 'UASP disk'; InstanceId = 'SCSI\Disk\Current' }
            if (-not $PresentOnly) {
                [pscustomobject]@{ FriendlyName = 'Old USB disk'; InstanceId = 'USBSTOR\Disk\Previous' }
                [pscustomobject]@{ FriendlyName = 'Internal disk'; InstanceId = 'SCSI\Disk\Internal' }
            }
        }
        function script:Get-PnpDeviceProperty {
            param($InstanceId, $KeyName, $ErrorAction)
            if ($ProgressPreference -ne 'SilentlyContinue') { throw 'PnP property progress can overlap the collection panel.' }
            if ($KeyName -eq 'DEVPKEY_Device_Parent') {
                if ($InstanceId -eq 'SCSI\Disk\Current') { [pscustomobject]@{ Data = 'USB\Device\Bridge' } }
                else { [pscustomobject]@{ KeyName = $KeyName } }
                return
            }
            [pscustomobject]@{ KeyName = 'DEVPKEY_Device_LastArrivalDate'; Data = [datetime]'2025-01-01T12:00:00Z' }
            [pscustomobject]@{ KeyName = 'DEVPKEY_Device_LastRemovalDate' }
        }
        function script:Test-Path { param($LiteralPath); $false }
        function script:Get-WinEvent {
            param($LogName, $FilterXPath, $MaxEvents, $ErrorAction)
            if ($LogName -ne 'Security' -or $FilterXPath -notmatch 'EventID=6416' -or $FilterXPath -notmatch 'ClassName.*DiskDrive' -or $MaxEvents -ne 4) {
                throw 'Security audit query lost the disk filter or event limit.'
            }
            $event = [pscustomobject]@{ RecordId = 9; TimeCreated = [datetime]'2025-01-02T12:00:00Z' }
            $event | Add-Member -MemberType ScriptMethod -Name ToXml -Value {
                '<Event><EventData><Data Name="DeviceId">SCSI\Disk\Current</Data><Data Name="DeviceDescription">UASP disk</Data></EventData></Event>'
            }
            $event | Add-Member -MemberType ScriptMethod -Name Dispose -Value {}
            $event
        }
    }
    $disk = Get-WindowsStorageDisk
    if ($disk.BusType -ne 'NVMe' -or $disk.SizeBytes -ne 128GB -or $disk.IsExternalBus) { throw 'Incorrect physical disk inventory.' }
    $partition = Get-WindowsStoragePartition
    if ($partition.PartitionNumber -ne 1 -or $partition.DiskNumber -ne 0 -or -not $partition.IsSystem -or $partition.DriveLetter) {
        throw 'An unlettered system partition was lost.'
    }
    $fixture = Join-Path ([IO.Path]::GetTempPath()) ('logharvest-os-' + [guid]::NewGuid().ToString('N'))
    $metadata = Join-Path $fixture 'etc/os-release'
    try {
        [void][IO.Directory]::CreateDirectory((Split-Path -Parent $metadata))
        [IO.File]::WriteAllLines($metadata, [string[]]@('ID=ubuntu','PRETTY_NAME="Ubuntu Test"','VERSION_ID="24.04"'))
        $found = & $module { param($Root) Find-WindowsMountedOperatingSystem -Root $Root } $fixture
        if ($found.Name -ne 'Ubuntu Test' -or $found.State -ne 'Detected' -or $found.Version -ne '24.04') {
            throw 'Linux installation metadata was lost.'
        }
    }
    finally {
        [IO.File]::Delete($metadata)
        [IO.Directory]::Delete((Split-Path -Parent $metadata))
        [IO.Directory]::Delete($fixture)
    }
    $range = [pscustomobject]@{ Start = [datetime]'2025-01-01'; End = [datetime]'2025-01-03' }
    $warnings = @()
    $rows = @(Get-WindowsStorageHistory -Range $range -MaxEvents 4 -WarningVariable warnings)
    if ($warnings.Count -or $rows.Count -ne 3 -or $rows[0].BusType -ne 'USB' -or -not $rows[0].Present -or
        $rows[1].Present -or $rows[1].ObservedUtc -ne '2025-01-01T12:00:00.0000000Z' -or
        $rows[2].Source -ne 'Security/6416' -or $rows[2].RecordId -ne 9) {
        throw 'The storage timeline lost an observation, assigned the wrong presence, or accepted an internal device.'
    }
    "OK Windows storage inventory and history on PowerShell $($PSVersionTable.PSVersion)"
}
finally { Remove-Module -ModuleInfo $module }
