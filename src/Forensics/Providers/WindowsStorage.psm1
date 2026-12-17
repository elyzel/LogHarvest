Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Get-WindowsStorageDisk {
    $ProgressPreference = 'SilentlyContinue'
    try {
        foreach ($disk in Get-Disk -ErrorAction Stop) {
            $bus = [string]$disk.BusType
            [pscustomobject]@{
                Name = $disk.FriendlyName; DiskNumber = $disk.Number; BusType = $bus
                SerialNumber = $disk.SerialNumber; SizeBytes = $disk.Size
                IsExternalBus = $bus -in 'USB','SD','MMC','IEEE 1394'
                IsOffline = $disk.IsOffline; Source = 'Get-Disk'
            }
        }
    }
    catch [System.Management.Automation.PipelineStoppedException] { throw }
    catch {
        foreach ($disk in Get-CimInstance Win32_DiskDrive -ErrorAction Stop) {
            [pscustomobject]@{
                Name = $disk.Model; DiskNumber = $disk.Index; BusType = $disk.InterfaceType
                SerialNumber = $disk.SerialNumber; SizeBytes = $disk.Size
                IsExternalBus = $disk.InterfaceType -eq 'USB' -or $disk.PNPDeviceID -match '^(?:USBSTOR|SD|MMC)\\'
                DeviceInstanceId = $disk.PNPDeviceID; Source = 'Win32_DiskDrive'
            }
        }
    }
}

function Get-WindowsStoragePartition {
    $ProgressPreference = 'SilentlyContinue'
    try {
        $partitions = @(Get-Partition -ErrorAction Stop)
        foreach ($partition in $partitions) {
            $letter = if ([string]$partition.DriveLetter -match '^[A-Z]$') { [string]$partition.DriveLetter }
            [pscustomobject]@{
                Name = "Disco $($partition.DiskNumber) / Partição $($partition.PartitionNumber)"
                DiskNumber = $partition.DiskNumber; PartitionNumber = $partition.PartitionNumber
                DriveLetter = $letter
                AccessPaths = @($partition.AccessPaths | Where-Object { $_ })
                PartitionType = [string]$partition.Type; GptType = $partition.GptType; MbrType = $partition.MbrType
                SizeBytes = $partition.Size; OffsetBytes = $partition.Offset
                IsBoot = $partition.IsBoot; IsSystem = $partition.IsSystem; IsHidden = $partition.IsHidden
                Source = 'Get-Partition'
            }
        }
    }
    catch [System.Management.Automation.PipelineStoppedException] { throw }
    catch {
        foreach ($partition in Get-CimInstance Win32_DiskPartition -ErrorAction Stop) {
            [pscustomobject]@{
                Name = $partition.DeviceID; DiskNumber = $partition.DiskIndex; PartitionIndex = $partition.Index
                PartitionType = $partition.Type; SizeBytes = $partition.Size; OffsetBytes = $partition.StartingOffset
                Source = 'Win32_DiskPartition'
            }
        }
    }
}

function Find-WindowsMountedOperatingSystem {
    param([string]$Root)

    $systemHive = Join-Path $Root 'Windows/System32/config/SYSTEM'
    $kernel = Join-Path $Root 'Windows/System32/ntoskrnl.exe'
    if ([IO.File]::Exists($systemHive) -and [IO.File]::Exists($kernel)) {
        [pscustomobject]@{
            Name = 'Windows'; State = 'Detected'; Family = 'Windows'; Volume = $Root
            Version = [Diagnostics.FileVersionInfo]::GetVersionInfo($kernel).ProductVersion
            Source = 'Windows/System32/config/SYSTEM + ntoskrnl.exe'
        }
        return
    }
    foreach ($relative in 'etc/os-release','usr/lib/os-release') {
        $file = [IO.FileInfo]::new((Join-Path $Root $relative))
        if (-not $file.Exists -or $file.Length -gt 64KB -or ($file.Attributes -band [IO.FileAttributes]::ReparsePoint)) { continue }
        $fields = @{}
        foreach ($line in [IO.File]::ReadLines($file.FullName)) {
            if ($line -match '^(PRETTY_NAME|ID|VERSION_ID)=(.*)$') {
                $fields[$Matches[1]] = $Matches[2].Trim().Trim([char]34,[char]39)
            }
        }
        if (-not $fields['ID'] -and -not $fields['PRETTY_NAME']) { continue }
        $name = if ($fields['PRETTY_NAME']) { $fields['PRETTY_NAME'] } else { $fields['ID'] }
        [pscustomobject]@{
            Name = $name
            State = 'Detected'; Family = 'Linux'; Volume = $Root; Version = $fields['VERSION_ID']; Source = $relative
        }
        return
    }
}

function Get-WindowsOtherOperatingSystem {
    foreach ($drive in [IO.DriveInfo]::GetDrives()) {
        if ($drive.DriveType -notin [IO.DriveType]::Fixed,[IO.DriveType]::Removable -or
            -not $drive.IsReady -or $drive.Name.TrimEnd('\') -eq $env:SystemDrive) { continue }
        try { Find-WindowsMountedOperatingSystem -Root $drive.Name }
        catch [System.Management.Automation.PipelineStoppedException] { throw }
        catch { Write-Warning "Inventário de sistemas operacionais limitado em '$($drive.Name)'. $($_.Exception.Message)" }
    }
}

function Get-ExternalStorageBus {
    param([string]$InstanceId)

    # UASP pode aparecer como SCSI. Procura um ancestral USB ou SD na árvore PnP.
    for ($depth = 0; $InstanceId -and $depth -lt 12; $depth++) {
        if ($InstanceId -match '^(?:USBSTOR|USB)\\') { return 'USB' }
        if ($InstanceId -match '^(?:SD|MMC)\\') { return 'SD/MMC' }
        $InstanceId = Get-PnpDeviceProperty -InstanceId $InstanceId -KeyName 'DEVPKEY_Device_Parent' -ErrorAction SilentlyContinue |
            Select-Object -ExpandProperty Data -First 1 -ErrorAction SilentlyContinue
    }
}

function Get-WindowsStoragePnpObservation {
    # O coletor ja tem seu proprio painel. O CDXML do PnP emite Write-Progress internamente.
    $ProgressPreference = 'SilentlyContinue'
    $present = @{}
    $devices = @()
    try {
        $devices = @(Get-PnpDevice -Class DiskDrive -ErrorAction Stop)
        foreach ($device in Get-PnpDevice -Class DiskDrive -PresentOnly -ErrorAction Stop) { $present[$device.InstanceId] = $true }
    }
    catch [System.Management.Automation.PipelineStoppedException] { throw }
    catch {
        Write-Warning "Enumeração PnP de discos indisponível. $($_.Exception.Message)"
        $devices = @()
    }
    $seen = @{}
    $labels = [ordered]@{
        'DEVPKEY_Device_FirstInstallDate' = 'FirstInstall'
        'DEVPKEY_Device_LastArrivalDate' = 'LastArrival'
        'DEVPKEY_Device_LastRemovalDate' = 'LastRemoval'
    }
    foreach ($device in $devices) {
        $id = $device.InstanceId
        $bus = Get-ExternalStorageBus -InstanceId $id
        if (-not $bus) { continue }
        $seen[$id] = $true
        $observed = @{}
        foreach ($property in Get-PnpDeviceProperty -InstanceId $id -KeyName @($labels.Keys) -ErrorAction SilentlyContinue) {
            $data = $property.PSObject.Properties['Data']
            if ($data -and $data.Value -is [datetime] -and $data.Value.Year -gt 1601) {
                $observed[$property.KeyName] = $data.Value.ToUniversalTime().ToString('o')
            }
        }
        foreach ($key in $labels.Keys) {
            if (-not $observed.ContainsKey($key)) { continue }
            [pscustomobject]@{
                Name = $device.FriendlyName; DeviceInstanceId = $id; BusType = $bus; Present = $present.ContainsKey($id)
                ObservationKind = $labels[$key]; ObservedUtc = $observed[$key]; Source = $key
            }
        }
        if (-not $observed.Count) {
            [pscustomobject]@{
                Name = $device.FriendlyName; DeviceInstanceId = $id; BusType = $bus; Present = $present.ContainsKey($id)
                ObservationKind = 'Registered'; ObservedUtc = $null; Source = 'Plug and Play'
            }
        }
    }
    $path = 'HKLM:\SYSTEM\CurrentControlSet\Enum\USBSTOR'
    if (Test-Path -LiteralPath $path) {
        foreach ($family in Get-ChildItem -LiteralPath $path) {
            foreach ($instance in Get-ChildItem -LiteralPath $family.PSPath) {
                $id = "USBSTOR\$($family.PSChildName)\$($instance.PSChildName)"
                if ($seen.ContainsKey($id)) { continue }
                [pscustomobject]@{
                    Name = $family.PSChildName; DeviceInstanceId = $id; BusType = 'USB'; Present = $null
                    ObservationKind = 'Registered'; ObservedUtc = $null; Source = 'Registro USBSTOR'
                }
            }
        }
    }
}

function Get-WindowsStorageAuditObservation {
    param([psobject]$Range, [int]$MaxEvents)

    if (-not $Range) { return }
    $start = $Range.Start.ToUniversalTime().ToString('o')
    $end = $Range.End.ToUniversalTime().ToString('o')
    $class = '4D36E967-E325-11CE-BFC1-08002BE10318'
    $xpath = "*[System[Provider[@Name='Microsoft-Windows-Security-Auditing'] and EventID=6416 and TimeCreated[@SystemTime >= '$start' and @SystemTime <= '$end']] and EventData[Data[@Name='ClassName']='DiskDrive' or Data[@Name='ClassId']='{$class}' or Data[@Name='ClassId']='{$($class.ToLowerInvariant())}']]"
    $query = @{ LogName = 'Security'; FilterXPath = $xpath; ErrorAction = 'Stop' }
    if ($MaxEvents -gt 0) { $query.MaxEvents = $MaxEvents }
    try {
        Get-WinEvent @query | ForEach-Object {
            $event = $_
            try {
                $xml = [xml]$event.ToXml()
                $fields = @{}
                foreach ($field in $xml.SelectNodes("//*[local-name()='EventData']/*[local-name()='Data']")) {
                    $fields[$field.GetAttribute('Name')] = $field.InnerText
                }
                if ($fields.DeviceId -and $event.TimeCreated) {
                    [pscustomobject]@{
                        Name = $fields.DeviceDescription; DeviceInstanceId = $fields.DeviceId
                        ObservationKind = 'Recognized'; ObservedUtc = $event.TimeCreated.ToUniversalTime().ToString('o')
                        Source = 'Security/6416'; RecordId = $event.RecordId
                    }
                }
            }
            finally { $event.Dispose() }
        }
    }
    catch [System.Management.Automation.PipelineStoppedException] { throw }
    catch {
        if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound,*') {
            Write-Warning "Auditoria de reconhecimento de discos indisponível. $($_.Exception.Message)"
        }
    }
}

function Get-WindowsStorageHistory {
    [CmdletBinding()]
    param([psobject]$Range, [int]$MaxEvents)

    try { Get-WindowsStoragePnpObservation }
    catch [System.Management.Automation.PipelineStoppedException] { throw }
    catch { Write-Warning "Histórico PnP de armazenamento incompleto. $($_.Exception.Message)" }
    Get-WindowsStorageAuditObservation -Range $Range -MaxEvents $MaxEvents
}

Export-ModuleMember -Function Get-WindowsStorageDisk, Get-WindowsStoragePartition, Get-WindowsStorageHistory, Get-WindowsOtherOperatingSystem
