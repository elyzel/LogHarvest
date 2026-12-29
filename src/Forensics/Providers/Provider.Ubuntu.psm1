Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'UbuntuCoverage.psm1')
Import-Module (Join-Path $PSScriptRoot '../UserProfiles.psm1')

function Invoke-UbuntuInventory {
    <#
    .SYNOPSIS
    Executa uma ferramenta local de inventário e verifica o código de saída.
    .PARAMETER Name
    Comando disponível no Ubuntu.
    .PARAMETER Argument
    Argumentos enviados diretamente ao processo.
    .EXAMPLE
    Invoke-UbuntuInventory -Name who
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][ValidateNotNullOrEmpty()][string]$Name,
        [string[]]$Argument
    )

    $PSNativeCommandUseErrorActionPreference = $false
    $command = Get-Command -Name $Name -CommandType Application | Select-Object -First 1
    $lines = @(& $command.Source @Argument 2>&1)
    if ($LASTEXITCODE -ne 0) { throw "$Name retornou $LASTEXITCODE. $($lines -join ' ')" }
    $lines
}

function Get-UbuntuPackageIntegrity {
    param([scriptblock]$OnProgress, [ValidateRange(1,86400)][int]$TimeoutSeconds = 600)

    $dpkg = Get-Command dpkg -CommandType Application -ErrorAction Stop | Select-Object -First 1
    $info = [Diagnostics.ProcessStartInfo]::new()
    $info.FileName = $dpkg.Source
    $info.UseShellExecute = $false
    $info.RedirectStandardOutput = $true
    $info.RedirectStandardError = $true
    $info.ArgumentList.Add('-V')
    $process = [Diagnostics.Process]::Start($info)
    $timer = [Diagnostics.Stopwatch]::StartNew()
    try {
        $output = $process.StandardOutput.ReadToEndAsync()
        $errors = $process.StandardError.ReadToEndAsync()
        $timedOut = $false
        while (-not $process.WaitForExit(1000)) {
            if ($OnProgress) { $null = & $OnProgress $timer.Elapsed }
            if ($timer.Elapsed.TotalSeconds -ge $TimeoutSeconds) {
                $timedOut = $true
                try { $process.Kill($true) }
                catch [InvalidOperationException] { if (-not $process.HasExited) { throw } }
                Write-Warning "dpkg -V excedeu $TimeoutSeconds s. A verificação de integridade dos pacotes ficou incompleta."
                break
            }
        }
        if (-not $output.Wait(2000) -or -not $errors.Wait(2000)) {
            Write-Warning 'Não foi possível recuperar toda a saída da verificação de integridade dos pacotes.'
            return
        }
        $detail = $errors.GetAwaiter().GetResult().Trim()
        if (-not $timedOut -and $process.ExitCode -ne 0) { throw "dpkg -V retornou $($process.ExitCode). $detail" }
        if ($detail) { Write-Warning "dpkg -V: $detail" }
        $output.GetAwaiter().GetResult() -split '\r?\n' | Where-Object { $_ }
    }
    finally {
        try {
            if (-not $process.HasExited) {
                try { $process.Kill($true) }
                catch [InvalidOperationException] { if (-not $process.HasExited) { throw } }
            }
        }
        finally { $process.Dispose() }
    }
}

function Get-UbuntuInstalledSoftware {
    $format = '-f=${db:Status-Status}\t${binary:Package}\t${Version}\t${Architecture}\n'
    foreach ($line in Invoke-UbuntuInventory 'dpkg-query' @('-W',$format)) {
        $fields = ([string]$line).Split("`t")
        if ($fields.Count -ne 4 -or $fields[0] -ne 'installed' -or -not $fields[1]) { continue }
        [pscustomobject]@{ DisplayName = $fields[1]; DisplayVersion = $fields[2]; Architecture = $fields[3]; Source = 'dpkg' }
    }

    $snap = Get-Command snap -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($snap -and (Test-Path -LiteralPath '/run/snapd.socket')) {
        try {
            foreach ($line in (Invoke-UbuntuInventory 'timeout' @('15s',$snap.Source,'list') | Select-Object -Skip 1)) {
                $fields = ([string]$line).Trim() -split '\s+'
                if ($fields.Count -lt 5) { continue }
                [pscustomobject]@{ DisplayName = $fields[0]; DisplayVersion = $fields[1]; Publisher = $fields[4]; Source = 'Snap' }
            }
        }
        catch [System.Management.Automation.PipelineStoppedException] { throw }
        catch { Write-Warning "Inventário de pacotes Snap indisponível. $($_.Exception.Message)" }
    }
}

function Get-UbuntuMountedVolume {
    foreach ($line in (Invoke-UbuntuInventory 'df' @('-P','-T','-l','-B1') | Select-Object -Skip 1)) {
        if ([string]$line -notmatch '^(?<device>.+?)\s+(?<fs>\S+)\s+(?<total>\d+)\s+\d+\s+(?<available>-?\d+)\s+\d+%\s+(?<mount>.+)$') {
            Write-Warning "Linha do inventário de volumes não interpretada: $line"
            continue
        }
        [pscustomobject]@{
            Name = $Matches['mount']; MountPoint = $Matches['mount']; DevicePath = $Matches['device']
            FileSystem = $Matches['fs']; TotalSize = [long]$Matches['total']; AvailableFreeSpace = [long]$Matches['available']
            Source = 'df'
        }
    }
}

function Get-UbuntuBlockDevice {
    param([ValidateSet('disk','part')][string]$Type)

    $columns = 'NAME,PATH,TYPE,PKNAME,SIZE,FSTYPE,MOUNTPOINT,TRAN,RM,RO,MODEL,SERIAL,PARTTYPE,PARTUUID'
    $json = (Invoke-UbuntuInventory 'lsblk' @('--json','--list','--bytes','--output',$columns)) -join "`n"
    $devices = (ConvertFrom-Json -InputObject $json -AsHashtable)['blockdevices']
    foreach ($device in $devices) {
        if ($device['type'] -ne $Type) { continue }
        [pscustomobject]@{
            Name = $device['path']; DevicePath = $device['path']; ParentDisk = $device['pkname']
            SizeBytes = $device['size']; FileSystem = $device['fstype']; MountPoint = $device['mountpoint']
            BusType = $device['tran']; Model = $device['model']; SerialNumber = $device['serial']
            PartitionType = $device['parttype']; PartitionUuid = $device['partuuid']
            IsRemovable = $device['rm'] -in $true,1,'1'; IsReadOnly = $device['ro'] -in $true,1,'1'
            Source = 'lsblk'
        }
    }
}

function Get-UbuntuSshFingerprint {
    param([Parameter(Mandatory)][string]$Path)

    $PSNativeCommandUseErrorActionPreference = $false
    $keygen = $null
    $lineNumber = 0
    $invalid = 0
    foreach ($line in [IO.File]::ReadLines($Path)) {
        $lineNumber++
        $entry = $line.Trim()
        if (-not $entry -or $entry.StartsWith('#')) { continue }
        if (-not $keygen) {
            $keygen = Get-Command ssh-keygen -CommandType Application -ErrorAction Stop | Select-Object -First 1
        }
        # Entrega cada entrada ao OpenSSH para preservar a interpretação de opções entre aspas.
        $result = @($entry | & $keygen.Source -l -E sha256 -f - 2>&1)
        $code = $LASTEXITCODE
        $fingerprints = @($result | ForEach-Object {
            if ($_ -is [string] -and $_ -match '^\d+\s+(SHA256:[A-Za-z0-9+/=]+)') { $Matches[1] }
        })
        if ($code -ne 0 -or -not $fingerprints.Count) {
            $invalid++
            continue
        }
        foreach ($fingerprint in $fingerprints) {
            [pscustomobject]@{ Path = $Path; LineNumber = $lineNumber; Fingerprint = $fingerprint }
        }
    }
    if ($invalid) { Write-Warning "$invalid entrada(s) SSH sem impressão digital em '$Path'. As entradas válidas foram preservadas." }
}

function Get-UbuntuSocket {
    foreach ($line in Invoke-UbuntuInventory 'ss' @('-H','-a','-n','-t','-u','-p')) {
        $fields = ([string]$line).Trim() -split '\s+',7
        if ($fields.Count -lt 6 -or $fields[0] -notin 'tcp','udp') { continue }
        $local = [regex]::Match($fields[4], '^(?<address>.+):(?<port>\d+|\*)$')
        $remote = [regex]::Match($fields[5], '^(?<address>.+):(?<port>\d+|\*)$')
        if (-not $local.Success -or -not $remote.Success) { continue }
        [pscustomobject]@{
            Name = "$($fields[4]) → $($fields[5])"
            Protocol = $fields[0]; State = $fields[1]
            LocalAddress = $local.Groups['address'].Value.Trim('[',']'); LocalPort = $local.Groups['port'].Value
            RemoteAddress = $remote.Groups['address'].Value.Trim('[',']'); RemotePort = $remote.Groups['port'].Value
            Process = if ($fields.Count -eq 7) { $fields[6] }; Source = 'ss'
        }
    }
}

function Get-UbuntuNetworkInterface {
    $json = (Invoke-UbuntuInventory 'ip' @('-j','address','show')) -join "`n"
    foreach ($item in @(ConvertFrom-Json -InputObject $json -AsHashtable)) {
        [pscustomobject]@{
            Name = $item['ifname']; State = $item['operstate']; MacAddress = $item['address']; Source = 'ip'
            IPv4Address = @($item['addr_info'] | Where-Object { $_['family'] -eq 'inet' } | ForEach-Object { $_['local'] })
            IPv6Address = @($item['addr_info'] | Where-Object { $_['family'] -eq 'inet6' } | ForEach-Object { $_['local'] })
        }
    }
}

function Get-UbuntuRemovableStorageHistory {
    param([psobject]$Range, [int]$MaxEvents)

    $source = @{ Key = 'RemovableStorage'; Matches = @('_TRANSPORT=kernel'); Files = @() }
    $devices = @{}
    $observations = @(foreach ($event in Get-UbuntuForensicEvent -Source $source -Range $Range) {
        $port = $null
        $kind = $null
        if ($event.Message -match '^usb-storage (?<port>\d+-[\d.]+):\d+\.\d+: USB Mass Storage device detected\b') {
            $port = $Matches.port
            $kind = 'LinuxUsbAttached'
        }
        elseif ($event.Message -match '^usb (?<port>\d+-[\d.]+): USB disconnect\b') {
            $port = $Matches.port
            $kind = 'LinuxUsbRemoved'
        }
        if (-not $kind -or -not $event.BootId) { continue }
        $slot = "$($event.BootId)/$port"
        if ($kind -eq 'LinuxUsbAttached') { $devices[$slot] = "$slot/$($event.RecordId)" }
        elseif (-not $devices.ContainsKey($slot)) { continue }
        [pscustomobject]@{
            Name = "Armazenamento USB · $port"; BusType = 'USB'; DeviceInstanceId = $devices[$slot]
            ObservationKind = $kind; ObservedUtc = $event.TimeCreated.ToUniversalTime().ToString('o')
            Source = 'Journal do kernel'; RecordId = $event.RecordId
        }
        if ($kind -eq 'LinuxUsbRemoved') { $devices.Remove($slot) }
    })
    if ($MaxEvents -gt 0 -and $observations.Count -gt $MaxEvents) { $observations | Select-Object -Last $MaxEvents }
    else { $observations }
}

function Get-UbuntuObservedLogFiles {
    param([string]$Service, [string[]]$Paths, [psobject]$Range, [switch]$Nginx)

    $seen = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach ($path in $Paths) {
        $files = @(Get-UbuntuCoverageLogFile $path)
        if (-not $files.Count -and $Nginx) { Write-Warning "Log configurado não localizado ou ilegível: '$path'." }
        foreach ($file in $files) {
            if (-not $seen.Add($file.FullName)) { continue }
            [pscustomobject]@{
                Name = $Service; Source = 'File'; Path = $file.FullName
                TimeCreatedUtc = $null; Length = $file.Length; LastWriteUtc = $file.LastWriteTimeUtc.ToString('o')
            }
            try {
                foreach ($event in Get-UbuntuFileEvent -File $file -Range $Range -Nginx:$Nginx) {
                    [pscustomobject]@{
                        Name = $Service; Source = 'File'; Path = $file.FullName
                        TimeCreatedUtc = $event.TimeCreated.ToString('o'); RecordId = $event.RecordId
                        EventKind = if ($event.Id) { 'HttpResponse' } else { Get-UbuntuServiceEventKind $event.Message }
                        HttpStatus = $event.Id; Level = $event.Level
                    }
                }
            }
            catch [System.Management.Automation.PipelineStoppedException] { throw }
            catch { Write-Warning "Não foi possível ler o log de $Service em '$($file.FullName)'." }
        }
    }
}

function Limit-UbuntuObservedLog {
    param([object[]]$Rows, [int]$MaxEvents)

    $Rows | Where-Object { -not $_.TimeCreatedUtc }
    $events = @($Rows | Where-Object TimeCreatedUtc | Sort-Object TimeCreatedUtc -Stable)
    if ($MaxEvents -gt 0) { $events | Select-Object -Last $MaxEvents }
    else { $events }
}

function Get-UbuntuBestLog {
    param([psobject]$Range, [int]$MaxEvents)

    $install = '/opt/bitdefender-security-tools'
    if (-not (Get-ForensicPathAttributes $install)) { return }
    $directory = Join-Path $install 'var/log'
    $paths = @(Get-UbuntuCoverageFile $directory '*.log*' | ForEach-Object {
        if ($_.Name -match '^(?<name>.+\.log)(?:\.\d+(?:\.gz)?)?$') { Join-Path $directory $Matches.name }
    } | Select-Object -Unique)
    $rows = @(
        Get-UbuntuServiceJournal 'Bitdefender BEST' @('SYSLOG_IDENTIFIER=bdsecd','+','_COMM=bdsecd') $Range $MaxEvents
        Get-UbuntuObservedLogFiles 'Bitdefender BEST' $paths $Range
    )
    Limit-UbuntuObservedLog $rows $MaxEvents
}

function Get-UbuntuNginxLog {
    param([psobject]$Range, [int]$MaxEvents)

    $configuration = '/etc/nginx/nginx.conf'
    $prefix = '/usr/share/nginx'
    $nginx = Get-Command nginx -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($nginx) {
        $PSNativeCommandUseErrorActionPreference = $false
        $build = (& $nginx.Source '-V' 2>&1 | ForEach-Object ToString) -join ' '
        if ($LASTEXITCODE -eq 0) {
            if ($build -match '--conf-path=(/[^\s'']+)') { $configuration = $Matches[1] }
            if ($build -match '--prefix=(/[^\s'']+)') { $prefix = $Matches[1] }
        }
    }
    $masters = @(if ($nginx) {
        & /usr/bin/ps -C nginx -o args= 2>$null | Where-Object { $_ -match '^nginx:\s+master process\s' }
    })
    if (-not $masters.Count) { $masters = @('') }
    $paths = @(foreach ($master in $masters) {
        $currentPrefix = $prefix
        if ($master -match '(?:^|\s)-p\s+(?<path>"[^"]+"|''[^'']+''|\S+)') {
            $value = $Matches.path.Trim([char]34,[char]39)
            if ([IO.Path]::IsPathFullyQualified($value)) { $currentPrefix = $value }
        }
        $currentConfig = $configuration
        if ($master -match '(?:^|\s)-c\s+(?<path>"[^"]+"|''[^'']+''|\S+)') {
            $currentConfig = [IO.Path]::GetFullPath($Matches.path.Trim([char]34,[char]39), $currentPrefix)
        }
        if (Get-ForensicPathAttributes $currentConfig) {
            Get-UbuntuNginxLogPath -Configuration $currentConfig -Prefix $currentPrefix
        }
        elseif ($master) { Write-Warning "Configuração indicada pelo processo Nginx não localizada: '$currentConfig'." }
    })
    $paths = @($paths | Select-Object -Unique)
    $rows = @(Get-UbuntuObservedLogFiles 'Nginx' $paths $Range -Nginx)
    Limit-UbuntuObservedLog $rows $MaxEvents
}

function Get-UbuntuVpnLog {
    param([ValidateSet('OpenVPN','WireGuard','IPsec')][string]$Service, [psobject]$Range, [int]$MaxEvents)

    $name = $Service.ToLowerInvariant()
    $paths = @("/var/log/$name.log")
    $paths += @(Get-UbuntuCoverageFile "/var/log/$name" '*.log*' | ForEach-Object {
        if ($_.Name -match '^(?<name>.+\.log)(?:\.\d+(?:\.gz)?)?$') { Join-Path $_.DirectoryName $Matches.name }
    } | Select-Object -Unique)
    $units = switch ($Service) {
        'OpenVPN' { '--unit=openvpn*.service' }
        'WireGuard' { '--unit=wg-quick@*.service' }
        'IPsec' {
            '--unit=strongswan*.service'; '--unit=ipsec.service'; '--unit=libreswan.service'
            $paths += '/var/log/strongswan.log','/var/log/charon.log'
        }
    }
    $rows = @(
        Get-UbuntuServiceJournal $Service $units $Range $MaxEvents
        if ($Service -eq 'WireGuard') {
            Get-UbuntuServiceJournal $Service @('_TRANSPORT=kernel','--grep=^wireguard:') $Range $MaxEvents
        }
        Get-UbuntuObservedLogFiles $Service $paths $Range
    )
    Limit-UbuntuObservedLog $rows $MaxEvents
}

function Get-UbuntuForensicCollector {
    <#
    .SYNOPSIS
    Retorna inventários do Ubuntu em ordem de volatilidade.
    .EXAMPLE
    Get-UbuntuForensicCollector
    #>
    [CmdletBinding()]
    param()

    @{ Key = 'conexoes'; Profiles = @('Access','Persistence'); Read = { Get-UbuntuSocket } }
    @{ Key = 'rede'; Profiles = @('Access','Persistence'); Read = { Get-UbuntuNetworkInterface } }
    @{ Key = 'processos'; Profiles = @('Persistence'); Read = {
        Invoke-UbuntuInventory 'ps' @('-eo','user,pid,ppid,lstart,comm','--forest')
    } }
    @{ Key = 'sessoes'; Profiles = @('Access'); Read = { Invoke-UbuntuInventory 'who' @('-a') } }
    @{ Key = 'neighbors'; Profiles = @('Access'); TriageOnly = $true; Read = { Invoke-UbuntuInventory 'ip' @('neigh','show') } }
    @{ Key = 'routes'; Profiles = @('Access'); TriageOnly = $true; Read = { Invoke-UbuntuInventory 'ip' @('route','show','table','all') } }
    @{ Key = 'servicos'; Profiles = @('Persistence'); Read = {
        Invoke-UbuntuInventory 'systemctl' @('list-units','--type=service','--all','--no-pager')
    } }
    @{ Key = 'timers'; Profiles = @('Persistence'); Read = {
        Invoke-UbuntuInventory 'systemctl' @('list-timers','--all','--no-pager')
    } }
    @{ Key = 'unidades-habilitadas'; Profiles = @('Persistence'); Read = {
        Invoke-UbuntuInventory 'systemctl' @('list-unit-files','--state=enabled','--no-pager')
    } }
    @{ Key = 'crontabs'; Profiles = @('Persistence'); Read = {
        foreach ($path in '/etc/crontab','/etc/cron.d','/var/spool/cron/crontabs') {
            try {
                if (Test-Path -LiteralPath $path -PathType Leaf) {
                    [pscustomobject]@{ Path = $path; Lines = @(Get-Content -LiteralPath $path) }
                }
                elseif (Test-Path -LiteralPath $path -PathType Container) {
                    foreach ($file in Get-ChildItem -LiteralPath $path -File) {
                        if (-not ($file.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
                            try { [pscustomobject]@{ Path = $file.FullName; Lines = @(Get-Content -LiteralPath $file.FullName) } }
                            catch [System.Management.Automation.PipelineStoppedException] { throw }
                            catch { Write-Warning "Crontab indisponível em '$($file.FullName)'. $($_.Exception.Message)" }
                        }
                    }
                }
            }
            catch [System.Management.Automation.PipelineStoppedException] { throw }
            catch { Write-Warning "Crontabs indisponíveis em '$path'. $($_.Exception.Message)" }
        }
    } }
    @{ Key = 'usuarios'; Profiles = @('Access'); Read = {
        Get-Content -LiteralPath '/etc/passwd' | ForEach-Object {
            $fields = $_.Split(':')
            if ($fields.Count -ge 7) {
                [pscustomobject]@{ Name = $fields[0]; Uid = $fields[2]; Gid = $fields[3]; Home = $fields[5]; Shell = $fields[6] }
            }
        }
    } }
    @{ Key = 'grupos'; Profiles = @('Access'); Read = {
        $byGid = @{}
        Get-Content -LiteralPath '/etc/passwd' | ForEach-Object {
            $fields = $_.Split(':')
            if ($fields.Count -ge 7) {
                if (-not $byGid.ContainsKey($fields[3])) { $byGid[$fields[3]] = [Collections.Generic.List[string]]::new() }
                $byGid[$fields[3]].Add($fields[0])
            }
        }
        Get-Content -LiteralPath '/etc/group' | ForEach-Object {
            $fields = $_.Split(':')
            if ($fields.Count -ge 4) {
                $primary = if ($byGid.ContainsKey($fields[2])) { $byGid[$fields[2]].ToArray() }
                [pscustomobject]@{ Name = $fields[0]; Gid = $fields[2]; Members = $fields[3]; PrimaryMembers = @($primary | Where-Object { $_ }) }
            }
        }
    } }
    @{ Key = 'ssh-fingerprints'; Profiles = @('Access'); Read = {
        Get-Content -LiteralPath '/etc/passwd' | ForEach-Object {
            $fields = $_.Split(':')
            if ($fields.Count -ge 7 -and ($fields[5] -eq '/root' -or $fields[5] -like '/home/*')) {
                $file = Join-Path $fields[5] '.ssh/authorized_keys'
                try {
                    if (Test-Path -LiteralPath $file -PathType Leaf) {
                        $item = Get-Item -LiteralPath $file
                        if (-not ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
                            Get-UbuntuSshFingerprint -Path $item.FullName
                        }
                    }
                }
                catch [System.Management.Automation.PipelineStoppedException] { throw }
                catch { Write-Warning "Impressões digitais SSH indisponíveis em '$file'. $($_.Exception.Message)" }
            }
        }
    } }
    @{ Key = 'sistema'; Profiles = @(); Read = {
        $release = @(Get-Content -LiteralPath '/etc/os-release')
        $fields = @{}
        foreach ($line in $release) {
            if ($line -match '^(PRETTY_NAME|NAME|VERSION_ID|ID)=(.*)$') {
                $fields[$Matches[1]] = $Matches[2].Trim().Trim([char]34,[char]39)
            }
        }
        $caption = if ($fields['PRETTY_NAME']) { $fields['PRETTY_NAME'] } else { $fields['NAME'] }
        [pscustomobject]@{ Caption = $caption; Version = $fields['VERSION_ID']; Distribution = $fields['ID']; Release = $release }
    } }
    @{ Key = 'armazenamento'; Profiles = @(); Read = { Get-UbuntuMountedVolume } }
    @{ Key = 'discos-presentes'; Profiles = @(); Read = { Get-UbuntuBlockDevice -Type disk } }
    @{ Key = 'particoes'; Profiles = @(); Read = { Get-UbuntuBlockDevice -Type part } }
    @{ Key = 'historico-armazenamento'; Profiles = @(); Read = {
        param($Range,$MaxEvents)
        Get-UbuntuRemovableStorageHistory -Range $Range -MaxEvents $MaxEvents
    } }
    @{ Key = 'clock'; Profiles = @(); Read = { Invoke-UbuntuInventory 'timedatectl' @('status','--no-pager') } }
    @{ Key = 'kernel-modules'; Profiles = @('Persistence'); Read = {
        Get-Content -LiteralPath '/proc/modules' -ErrorAction Stop
    } }
    @{ Key = 'shadow-metadata'; Profiles = @('Access'); Read = {
        Invoke-UbuntuInventory 'stat' @('--format=%n %a %u %g %s %y %z','/etc/shadow')
    } }
    @{ Key = 'softwares'; Profiles = @('Persistence'); Read = { Get-UbuntuInstalledSoftware } }
    @{ Key = 'package-integrity'; Profiles = @('Persistence'); ReportsProgress = $true; Read = {
        param($Range,$MaxEvents,[scriptblock]$OnProgress)
        Get-UbuntuPackageIntegrity -OnProgress $OnProgress
    } }
    @{ Key = 'user-rc'; Profiles = @('Persistence'); EmptyDetail = 'Nenhum arquivo *rc localizado nos perfis acessíveis.'; Read = { Get-UbuntuUserRc } }
    @{ Key = 'sysv-startup'; Profiles = @('Persistence'); EmptyDetail = 'Nenhum script ou link SysV localizado.'; Read = { Get-UbuntuSysVStartup } }
    @{ Key = 'hosts'; Profiles = @('Access'); EmptyDetail = 'Nenhum arquivo /etc/hosts* localizado.'; Read = { Get-UbuntuHosts } }
    @{ Key = 'bitdefender-best'; Profiles = @('Access'); EmptyDetail = 'Instalação do BEST ou logs do agente não encontrados.'; Read = {
        param($Range,$MaxEvents)
        Get-UbuntuBestLog $Range $MaxEvents
    } }
    @{ Key = 'firewall-iptables-nat'; Profiles = @('Access'); EmptyDetail = 'iptables indisponível ou sem regras NAT na tabela consultada.'; Read = {
        if (Get-Command iptables -CommandType Application -ErrorAction SilentlyContinue) {
            Invoke-UbuntuInventory 'iptables' @('-t','nat','-S') | ForEach-Object {
                $_ -replace ' --comment (?:"(?:[^"\\]|\\.)*"|\S+)', ' --comment "[omitido]"'
            }
        }
    } }
    @{ Key = 'apt-sources'; Profiles = @('Persistence'); EmptyDetail = 'Nenhuma lista APT encontrada nos caminhos previstos.'; Read = { Get-UbuntuAptSources } }
    @{ Key = 'nginx-configured-logs'; Profiles = @('Access'); EmptyDetail = 'Configuração do Nginx ou logs locais não encontrados.'; Read = {
        param($Range,$MaxEvents)
        Get-UbuntuNginxLog $Range $MaxEvents
    } }
    @{ Key = 'vpn-openvpn'; Profiles = @('Access'); EmptyDetail = 'Sem logs OpenVPN nos arquivos e no journal acessíveis.'; Read = {
        param($Range,$MaxEvents)
        Get-UbuntuVpnLog OpenVPN $Range $MaxEvents
    } }
    @{ Key = 'vpn-wireguard'; Profiles = @('Access'); EmptyDetail = 'Sem logs WireGuard nos arquivos e no journal acessíveis.'; Read = {
        param($Range,$MaxEvents)
        Get-UbuntuVpnLog WireGuard $Range $MaxEvents
    } }
    @{ Key = 'vpn-ipsec'; Profiles = @('Access'); EmptyDetail = 'Sem logs IPsec nos arquivos e no journal acessíveis.'; Read = {
        param($Range,$MaxEvents)
        Get-UbuntuVpnLog IPsec $Range $MaxEvents
    } }
    foreach ($firewall in 'ufw','iptables','nft') {
        if (-not (Get-Command $firewall -CommandType Application -ErrorAction SilentlyContinue)) { continue }
        $arguments = switch ($firewall) { 'ufw' { 'status','verbose' }; 'iptables' { '-S' }; 'nft' { 'list','ruleset' } }
        $invokeInventory = Get-Command Invoke-UbuntuInventory -CommandType Function
        $readFirewall = { & $invokeInventory $firewall $arguments }.GetNewClosure()
        @{ Key = "firewall-$firewall"; Profiles = @('Access'); Read = $readFirewall }
    }
    if ((Get-Command docker -CommandType Application -ErrorAction SilentlyContinue) -and
        (Test-Path -LiteralPath '/var/run/docker.sock')) {
        @{ Key = 'containers'; Profiles = @('Persistence'); Read = {
            Invoke-UbuntuInventory 'docker' @('--host','unix:///var/run/docker.sock','ps','-a','--no-trunc','--format','{{json .}}')
        } }
        @{ Key = 'container-logs'; Profiles = @('Persistence'); Read = {
            param($Range, [int]$MaxEvents)
            $connection = @('--host','unix:///var/run/docker.sock')
            $ids = @(Invoke-UbuntuInventory 'docker' ($connection + @('ps','-aq','--no-trunc')))
            $start = $Range.Start.ToUniversalTime().ToString('o')
            $end = $Range.End.ToUniversalTime().ToString('o')
            $limit = @()
            if ($MaxEvents -gt 0) { $limit = @('--tail',[string]$MaxEvents) }
            foreach ($id in $ids) {
                if ($id -notmatch '^[a-f0-9]{64}$') { continue }
                try {
                    $lines = @(Invoke-UbuntuInventory 'docker' ($connection + @('logs','--timestamps','--since',$start,'--until',$end) + $limit + $id))
                    [pscustomobject]@{ ContainerId = $id; Lines = [string[]]$lines }
                }
                catch [System.Management.Automation.PipelineStoppedException] { throw }
                catch { Write-Warning "Logs do contêiner $id indisponíveis. $($_.Exception.Message)" }
            }
        } }
    }
    @{ Key = 'temporary-files'; Profiles = @('Persistence'); Read = {
        param($Range)
        $start = $Range.Start.ToUniversalTime()
        $end = $Range.End.ToUniversalTime()
        foreach ($path in '/tmp','/var/tmp','/dev/shm') {
            if (-not (Test-Path -LiteralPath $path -PathType Container)) { continue }
            Get-ChildItem -LiteralPath $path -Recurse -Depth 2 -File -Force -ErrorAction SilentlyContinue -ErrorVariable scanErrors |
                Where-Object { -not ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) -and
                    $_.LastWriteTimeUtc -ge $start -and $_.LastWriteTimeUtc -le $end } |
                Select-Object FullName,Length,CreationTimeUtc,LastWriteTimeUtc,UnixFileMode
            foreach ($scanError in $scanErrors) { Write-Warning $scanError.ToString() }
        }
    } }
    @{ Key = 'suid-sgid'; Profiles = @('Persistence'); Read = {
        foreach ($path in '/usr/bin','/usr/sbin','/usr/local/bin','/usr/local/sbin') {
            if (Test-Path -LiteralPath $path -PathType Container) {
                Invoke-UbuntuInventory 'find' @($path,'-xdev','-type','f','-perm','/6000','-printf','%m %u %g %p\n')
            }
        }
    } }
}

function Get-UbuntuLogFile {
    <#
    .SYNOPSIS
    Enumera o log atual e as rotações numéricas, sem seguir links.
    .PARAMETER Source
    Entrada de catálogo com caminhos relativos a /var/log.
    .EXAMPLE
    Get-UbuntuLogFile -Source $source
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][ValidateNotNullOrEmpty()][hashtable]$Source)

    foreach ($relative in $Source.Files) {
        if ($relative -notmatch '^[A-Za-z0-9_-]+(?:/[A-Za-z0-9_-]+)*(?:[.]log)?$') {
            throw "Caminho de log inválido no catálogo: '$relative'."
        }
        $path = Join-Path '/var/log' $relative
        $parent = Split-Path -Parent $path
        if (-not (Test-Path -LiteralPath $parent -PathType Container)) { continue }
        $base = Split-Path -Leaf $path
        $pattern = '^' + [regex]::Escape($base) + '(?:[.]\d+(?:[.]gz)?)?$'
        Get-ChildItem -LiteralPath $parent -Filter "$base*" -File | ForEach-Object {
            if ($_.Name -match $pattern -and -not ($_.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
                $_
            }
        }
    }
}

function Get-UbuntuFileEvent {
    <#
    .SYNOPSIS
    Lê logs de texto e rotações gzip linha a linha.
    .PARAMETER File
    Arquivo de log inventariado.
    .PARAMETER Range
    Intervalo validado para os registros.
    .EXAMPLE
    Get-UbuntuFileEvent -File $file -Range $range
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][IO.FileInfo]$File,
        [Parameter(Mandatory)][psobject]$Range,
        [switch]$Nginx
    )

    $stream = [IO.File]::Open($File.FullName,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::ReadWrite)
    $reader = $null
    try {
        $sourceStream = $stream
        if ($File.Extension -eq '.gz') { $sourceStream = [IO.Compression.GZipStream]::new($stream,[IO.Compression.CompressionMode]::Decompress) }
        $reader = [IO.StreamReader]::new($sourceStream)
        $invariant = [cultureinfo]::InvariantCulture
        $start = $Range.Start.ToUniversalTime()
        $end = $Range.End.ToUniversalTime()
        $anchor = $File.LastWriteTime
        $lineNumber = 0L
        while ($null -ne ($line = $reader.ReadLine())) {
            $lineNumber++
            $date = [datetimeoffset]::MinValue
            $message = $line
            $eventId = $null
            $level = ''
            if ($Nginx -and $line -match '^\S+\s+\S+\s+\S+\s+\[(?<stamp>\d{1,2}/[A-Za-z]{3}/\d{4}:\d\d:\d\d:\d\d [+-]\d{4})\]\s+"(?:[^"\\]|\\.)*"\s+(?<code>[1-5]\d\d)(?:\s|$)') {
                $stamp = $Matches.stamp -replace '([+-]\d{2})(\d{2})$','$1:$2'
                if (-not [datetimeoffset]::TryParseExact($stamp,'d/MMM/yyyy:HH:mm:ss zzz',$invariant,[Globalization.DateTimeStyles]::None,[ref]$date)) { continue }
                $eventId = [int]$Matches.code
            }
            elseif ($Nginx -and $line -match '^(?<stamp>\d{4}/\d\d/\d\d \d\d:\d\d:\d\d) \[(?<level>emerg|alert|crit|error|warn|notice|info|debug)\]') {
                if (-not [datetimeoffset]::TryParseExact($Matches.stamp,'yyyy/MM/dd HH:mm:ss',$invariant,[Globalization.DateTimeStyles]::AssumeLocal,[ref]$date)) { continue }
                $level = $Matches.level
            }
            elseif ($line -match '^(?:Start-Date:\s+)?(?<stamp>\d{4}-\d\d-\d\d(?:T|\s+)\d\d:\d\d:\d\d(?:[.]\d+)?(?:Z|[-+]\d\d:\d\d)?)\s*(?<body>.*)$') {
                $stamp = $Matches.stamp -replace '\s+', ' '
                $body = $Matches.body
                if (-not [datetimeoffset]::TryParse($stamp,$invariant,[Globalization.DateTimeStyles]::AssumeLocal,[ref]$date)) { continue }
                if ($body) { $message = $body }
            }
            elseif ($line -match '^(?<stamp>[A-Z][a-z]{2}\s+\d{1,2}\s+\d\d:\d\d:\d\d)\s+(?<body>.*)$') {
                $stamp = $Matches.stamp -replace '\s+', ' '
                $message = $Matches.body
                $distance = [double]::PositiveInfinity
                foreach ($year in ($anchor.Year - 1),$anchor.Year,($anchor.Year + 1)) {
                    $candidate = [datetimeoffset]::MinValue
                    if ([datetimeoffset]::TryParseExact("$year $stamp",'yyyy MMM d HH:mm:ss',$invariant,[Globalization.DateTimeStyles]::AssumeLocal,[ref]$candidate)) {
                        $gap = [math]::Abs(($candidate.LocalDateTime - $anchor).TotalSeconds)
                        if ($gap -lt $distance) { $distance = $gap; $date = $candidate }
                    }
                }
            }
            elseif ($line -match '\bmsg=audit\((\d+)(?:\.(\d{1,6}))?:') {
                $date = [datetimeoffset]::FromUnixTimeSeconds([long]$Matches[1])
                if ($Matches.ContainsKey(2)) { $date = $date.AddTicks([long]($Matches[2].PadRight(7,'0'))) }
            }
            if ($date -eq [datetimeoffset]::MinValue -or $date.UtcDateTime -lt $start -or $date.UtcDateTime -gt $end) { continue }
            [pscustomobject]@{ TimeCreated = $date.UtcDateTime; LogName = $File.FullName; Id = $eventId; RecordId = $lineNumber; Level = $level; ProviderName = ''; MachineName = [Environment]::MachineName; UserId = ''; Message = $message }
        }
    }
    finally {
        try { if ($null -ne $reader) { $reader.Dispose() } }
        finally { $stream.Dispose() }
    }
}

function Get-UbuntuForensicEvent {
    <#
    .SYNOPSIS
    Consulta o journal e complementa com arquivos quando necessário.
    .PARAMETER Source
    Fonte do plano com filtros e arquivos.
    .PARAMETER Range
    Intervalo validado.
    .PARAMETER MaxEvents
    Limite solicitado ao journal, com zero para consulta completa.
    .EXAMPLE
    Get-UbuntuForensicEvent -Source $source -Range $range
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][ValidateNotNullOrEmpty()][hashtable]$Source,
        [Parameter(Mandatory)][psobject]$Range,
        [ValidateRange(0,2147483647)][int]$MaxEvents
    )

    $journal = Get-Command journalctl -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    $PSNativeCommandUseErrorActionPreference = $false
    $count = 0
    $warnings = [Collections.Generic.List[string]]::new()
    if ($journal) {
        $utcFormat = "yyyy-MM-dd HH:mm:ss.ffffff 'UTC'"
        $argument = @('--system','--no-pager','--output=json',"--since=$($Range.Start.ToUniversalTime().ToString($utcFormat))","--until=$($Range.End.ToUniversalTime().ToString($utcFormat))")
        if ($MaxEvents -gt 0) { $argument += "--lines=$MaxEvents" }
        $argument += $Source.Matches
        $levels = @('Emergência','Alerta','Crítico','Erro','Aviso','Notificação','Informação','Depuração')
        & $journal.Source @argument 2>&1 | ForEach-Object {
            if ($_ -is [System.Management.Automation.ErrorRecord]) {
                $warnings.Add($_.ToString())
            }
            else {
                try {
                    $row = ConvertFrom-Json -InputObject $_ -AsHashtable
                    $micros = [long]$row['__REALTIME_TIMESTAMP']
                    if ($micros -le 0) { throw 'Timestamp ausente.' }
                    $priority = 0
                    $level = ''
                    if ([int]::TryParse([string]$row['PRIORITY'],[ref]$priority) -and $priority -ge 0 -and $priority -le 7) { $level = $levels[$priority] }
                    $provider = $row['SYSLOG_IDENTIFIER']
                    $log = $row['_SYSTEMD_UNIT']
                    if (-not $log) { $log = 'journal' }
                    $message = $row['MESSAGE']
                    if ($message -is [array]) { $message = [Text.Encoding]::UTF8.GetString([byte[]]$message) }
                    $count++
                    [pscustomobject]@{
                        TimeCreated = [datetimeoffset]::FromUnixTimeMilliseconds(0).AddTicks($micros * 10).UtcDateTime
                        LogName = $log; Id = $null; RecordId = $row['__CURSOR']; Level = $level; ProviderName = $provider
                        MachineName = $row['_HOSTNAME']; UserId = $row['_UID']; Message = $message; BootId = $row['_BOOT_ID']
                    }
                }
                catch [System.Management.Automation.PipelineStoppedException] { throw }
                catch { if ($warnings.Count -lt 10) { $warnings.Add("Linha do journal descartada. $($_.Exception.Message)") } }
            }
        }
        if ($LASTEXITCODE -ne 0) { $warnings.Add("journalctl retornou $LASTEXITCODE.") }
        foreach ($warning in $warnings) { Write-Warning "Journal: $warning" }
    }

    if (-not $journal -or $count -eq 0 -or -not (Test-Path -LiteralPath '/var/log/journal' -PathType Container)) {
        $files = @(Get-UbuntuLogFile -Source $Source)
        if ($files.Count -eq 0 -and -not $journal) { Write-Warning 'Journal e arquivos de fallback indisponíveis.' }
        foreach ($file in $files) {
            try { Get-UbuntuFileEvent -File $file -Range $Range }
            catch [System.Management.Automation.PipelineStoppedException] { throw }
            catch { Write-Warning "Falha ao ler '$($file.FullName)'. $($_.Exception.Message)" }
        }
    }
}

function Export-UbuntuForensicRaw {
    <#
    .SYNOPSIS
    Preserva o journal no formato export e copia os logs de texto originais.
    .PARAMETER Source
    Fonte com filtros do journal e caminhos de logs.
    .PARAMETER Range
    Intervalo aplicado ao journal.
    .PARAMETER Directory
    Diretório de evidências da fonte.
    .EXAMPLE
    Export-UbuntuForensicRaw -Source $source -Range $range -Directory $raw
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][ValidateNotNullOrEmpty()][hashtable]$Source,
        [Parameter(Mandatory)][psobject]$Range,
        [Parameter(Mandatory)][ValidateNotNullOrEmpty()][string]$Directory
    )

    $folder = Join-Path $Directory $Source.Key
    [void][IO.Directory]::CreateDirectory($folder)
    $journal = Get-Command journalctl -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($journal) {
        $utcFormat = "yyyy-MM-dd HH:mm:ss.ffffff 'UTC'"
        $info = [Diagnostics.ProcessStartInfo]::new()
        $info.FileName = $journal.Source
        $info.UseShellExecute = $false
        $info.RedirectStandardOutput = $true
        $info.RedirectStandardError = $true
        $arguments = @('--system','--no-pager','--output=export',"--since=$($Range.Start.ToUniversalTime().ToString($utcFormat))","--until=$($Range.End.ToUniversalTime().ToString($utcFormat))") + $Source.Matches
        foreach ($argument in $arguments) { $info.ArgumentList.Add($argument) }
        $temporary = Join-Path $folder '.journal.tmp'
        $process = $null
        try {
            $process = [Diagnostics.Process]::Start($info)
            $errors = $process.StandardError.ReadToEndAsync()
            $stream = [IO.File]::Create($temporary)
            try { $process.StandardOutput.BaseStream.CopyTo($stream) }
            finally { $stream.Dispose() }
            $process.WaitForExit()
            $detail = $errors.GetAwaiter().GetResult()
            if ($process.ExitCode -ne 0) { throw "journalctl retornou $($process.ExitCode). $detail" }
            if ([IO.FileInfo]::new($temporary).Length -gt 0) {
                $journalPath = Join-Path $folder 'journal.export'
                [IO.File]::Move($temporary,$journalPath)
                $journalPath
            }
            if ($detail.Trim()) { Write-Warning $detail.Trim() }
        }
        catch [System.Management.Automation.PipelineStoppedException] { throw }
        catch { Write-Warning "Falha ao exportar o journal bruto. $($_.Exception.Message)" }
        finally {
            if ($null -ne $process) {
                try { if (-not $process.HasExited) { $process.Kill() } }
                finally { $process.Dispose() }
            }
            if ([IO.File]::Exists($temporary)) { [IO.File]::Delete($temporary) }
        }
    }
    if ($Source.Key -eq 'Authentication') {
        $since = $Range.Start.ToString('yyyyMMddHHmmss',[cultureinfo]::InvariantCulture)
        $until = $Range.End.ToString('yyyyMMddHHmmss',[cultureinfo]::InvariantCulture)
        foreach ($name in 'last','lastb') {
            $path = Join-Path $folder "$name.txt"
            $temporary = "$path.tmp"
            try {
                $lines = @(Invoke-UbuntuInventory $name @('-F','-s',$since,'-t',$until))
                [IO.File]::WriteAllLines($temporary,[string[]]$lines,[Text.UTF8Encoding]::new($true))
                [IO.File]::Move($temporary,$path)
                $path
            }
            catch [System.Management.Automation.PipelineStoppedException] { throw }
            catch { Write-Warning "Falha ao coletar $name. $($_.Exception.Message)" }
            finally { if ([IO.File]::Exists($temporary)) { [IO.File]::Delete($temporary) } }
        }
    }
    foreach ($file in Get-UbuntuLogFile -Source $Source) {
        $dest = Join-Path $folder $file.Name
        $temporary = "$dest.tmp"
        try {
            [IO.File]::Copy($file.FullName,$temporary)
            [IO.File]::SetLastWriteTimeUtc($temporary,$file.LastWriteTimeUtc)
            [IO.File]::SetLastAccessTimeUtc($temporary,$file.LastAccessTimeUtc)
            [IO.File]::Move($temporary,$dest)
            $dest
        }
        catch [System.Management.Automation.PipelineStoppedException] { throw }
        catch { Write-Warning "Falha ao preservar '$($file.FullName)'. $($_.Exception.Message)" }
        finally { if ([IO.File]::Exists($temporary)) { [IO.File]::Delete($temporary) } }
    }
}

Export-ModuleMember -Function Get-UbuntuForensicCollector,Get-UbuntuForensicEvent,Export-UbuntuForensicRaw
