Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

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

function Get-UbuntuForensicCollector {
    <#
    .SYNOPSIS
    Retorna inventários do Ubuntu em ordem de volatilidade.
    .EXAMPLE
    Get-UbuntuForensicCollector
    #>
    [CmdletBinding()]
    param()

    @{ Key = 'conexoes'; Profiles = @('Access','Persistence'); Read = { Invoke-UbuntuInventory 'ss' @('-tulpn') } }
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
            if (Test-Path -LiteralPath $path -PathType Leaf) {
                [pscustomobject]@{ Path = $path; Lines = @(Get-Content -LiteralPath $path) }
            }
            elseif (Test-Path -LiteralPath $path -PathType Container) {
                Get-ChildItem -LiteralPath $path -File | ForEach-Object {
                    if (-not ($_.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
                        [pscustomobject]@{ Path = $_.FullName; Lines = @(Get-Content -LiteralPath $_.FullName) }
                    }
                }
            }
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
        Get-Content -LiteralPath '/etc/group' | ForEach-Object {
            $fields = $_.Split(':')
            if ($fields.Count -ge 4) {
                [pscustomobject]@{ Name = $fields[0]; Gid = $fields[2]; Members = $fields[3] }
            }
        }
    } }
    @{ Key = 'ssh-fingerprints'; Profiles = @('Access'); Read = {
        Get-Content -LiteralPath '/etc/passwd' | ForEach-Object {
            $fields = $_.Split(':')
            if ($fields.Count -ge 7 -and ($fields[5] -eq '/root' -or $fields[5] -like '/home/*')) {
                $file = Join-Path $fields[5] '.ssh/authorized_keys'
                if (Test-Path -LiteralPath $file -PathType Leaf) {
                    $item = Get-Item -LiteralPath $file
                    if (-not ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
                        Invoke-UbuntuInventory 'ssh-keygen' @('-l','-f',$item.FullName) | ForEach-Object {
                            if ($_ -match '^\d+\s+(SHA256:[A-Za-z0-9+/=]+)') {
                                [pscustomobject]@{ Path = $item.FullName; Fingerprint = $Matches[1] }
                            }
                        }
                    }
                }
            }
        }
    } }
    @{ Key = 'sistema'; Profiles = @(); Read = {
        Get-Content -LiteralPath '/etc/os-release'
    } }
    @{ Key = 'armazenamento'; Profiles = @(); Read = {
        Invoke-UbuntuInventory 'df' @('-P','-l')
    } }
    @{ Key = 'clock'; Profiles = @(); Read = { Invoke-UbuntuInventory 'timedatectl' @('status','--no-pager') } }
    @{ Key = 'kernel-modules'; Profiles = @('Persistence'); Read = {
        Get-Content -LiteralPath '/proc/modules' -ErrorAction Stop
    } }
    @{ Key = 'shadow-metadata'; Profiles = @('Access'); Read = {
        Invoke-UbuntuInventory 'stat' @('--format=%n %a %u %g %s %y %z','/etc/shadow')
    } }
    @{ Key = 'package-integrity'; Profiles = @('Persistence'); Read = {
        Invoke-UbuntuInventory 'dpkg' @('-V')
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
        [Parameter(Mandatory)][psobject]$Range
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
            if ($line -match '^(?:Start-Date:\s+)?(?<stamp>\d{4}-\d\d-\d\d(?:T|\s+)\d\d:\d\d:\d\d(?:[.]\d+)?(?:Z|[-+]\d\d:\d\d)?)\s*(?<body>.*)$') {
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
            [pscustomobject]@{ TimeCreated = $date.UtcDateTime; LogName = $File.FullName; Id = $null; RecordId = $lineNumber; Level = ''; ProviderName = ''; MachineName = [Environment]::MachineName; UserId = ''; Message = $message }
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
                        MachineName = $row['_HOSTNAME']; UserId = $row['_UID']; Message = $message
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
            if ((Get-Item -LiteralPath $temporary).Length -gt 0) {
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
