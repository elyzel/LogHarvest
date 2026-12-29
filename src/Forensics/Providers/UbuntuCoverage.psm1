Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

Import-Module (Join-Path $PSScriptRoot '../UserProfiles.psm1')

function Get-UbuntuCoverageFile {
    param([string]$Directory, [string]$Pattern)

    try {
        $attributes = Get-ForensicPathAttributes -Path $Directory
        if (-not ($attributes -band [IO.FileAttributes]::Directory)) { return }
        if ($attributes -band [IO.FileAttributes]::ReparsePoint) {
            Write-Warning "Diretório ignorado por ser um link: '$Directory'."
            return
        }
        Get-ChildItem -LiteralPath $Directory -Filter $Pattern -File -Force |
            Where-Object { $_.Name -clike $Pattern } | Sort-Object -Property Name -CaseSensitive
    }
    catch [System.Management.Automation.PipelineStoppedException] { throw }
    catch { Write-Warning "Não foi possível listar '$Directory'. $($_.Exception.Message)" }
}

function Get-UbuntuCoverageFileMetadata {
    param([Parameter(Mandatory,ValueFromPipeline)][IO.FileInfo]$File)

    process {
        [pscustomobject]@{
            Name = $File.Name
            Path = $File.FullName
            LinkTarget = $File.LinkTarget
            Length = $File.Length
            LastWriteUtc = $File.LastWriteTimeUtc.ToString('o')
        }
    }
}

function Get-UbuntuUserRc {
    foreach ($profile in Get-ForensicUserProfile -Platform Ubuntu -SkipLinks) {
        Get-UbuntuCoverageFile $profile.Home '*rc' | Get-UbuntuCoverageFileMetadata
    }
}

function Get-UbuntuSysVStartup {
    Get-UbuntuCoverageFile '/etc/init.d' '*' | Get-UbuntuCoverageFileMetadata
    foreach ($folder in Get-ChildItem -LiteralPath '/etc' -Directory -Filter 'rc*.d' | Sort-Object Name -CaseSensitive) {
        Get-UbuntuCoverageFile $folder.FullName '*' | Get-UbuntuCoverageFileMetadata
    }
}

function Get-UbuntuHosts {
    foreach ($file in Get-UbuntuCoverageFile '/etc' 'hosts*') {
        $entry = Get-UbuntuCoverageFileMetadata $file
        $mappings = @(if ($file.Name -ceq 'hosts' -and -not $entry.LinkTarget) {
            try {
                foreach ($line in [IO.File]::ReadLines($file.FullName)) {
                    $fields = @((($line -split '#', 2)[0].Trim() -split '\s+') | Where-Object { $_ })
                    if ($fields.Count -lt 2) { continue }
                    $address = $null
                    if (-not [Net.IPAddress]::TryParse($fields[0], [ref]$address)) { continue }
                    $aliases = @($fields[1..($fields.Count - 1)] | Where-Object { $_ -match '^[a-z0-9_][a-z0-9_.-]{0,253}$' })
                    if ($aliases.Count) { [pscustomobject]@{ Address = $address.ToString(); Names = $aliases } }
                }
            }
            catch [System.Management.Automation.PipelineStoppedException] { throw }
            catch { Write-Warning "Não foi possível ler os mapeamentos de '$($file.FullName)'. $($_.Exception.Message)" }
        })
        $entry | Add-Member -NotePropertyName Mappings -NotePropertyValue $mappings -PassThru
    }
}

function Get-UbuntuAptSources {
    $files = @(
        Get-UbuntuCoverageFile '/etc/apt' 'sources.list'
        Get-UbuntuCoverageFile '/etc/apt/sources.list.d' '*.list'
        Get-UbuntuCoverageFile '/etc/apt/sources.list.d' '*.sources'
    )
    foreach ($file in $files) {
        $entry = Get-UbuntuCoverageFileMetadata $file
        $repositories = @(if (-not $entry.LinkTarget) {
            try {
                $inUris = $false
                foreach ($line in [IO.File]::ReadLines($file.FullName)) {
                    $uris = ''
                    if ($file.Extension -eq '.sources') {
                        if ($line -match '^URIs:\s*(.*)$') { $inUris = $true; $uris = $Matches[1] }
                        elseif ($inUris -and $line -match '^\s+(\S.*)$') { $uris = $Matches[1] }
                        else { $inUris = $false }
                    }
                    elseif ($line -match '^\s*deb(?:-src)?\s+(?:\[[^\]]+\]\s+)?(\S+)') { $uris = $Matches[1] }
                    foreach ($value in ($uris -split '\s+')) {
                        $uri = $null
                        if ([uri]::TryCreate($value, [UriKind]::Absolute, [ref]$uri) -and $uri.Scheme -in 'http','https','ftp' -and $uri.Host) {
                            "$($uri.Scheme)://$($uri.Host)"
                        }
                    }
                }
            }
            catch [System.Management.Automation.PipelineStoppedException] { throw }
            catch { Write-Warning "Não foi possível ler a lista APT '$($file.FullName)'." }
        })
        $entry | Add-Member -NotePropertyName Repositories -NotePropertyValue @($repositories | Sort-Object -Unique) -PassThru
    }
}

function Get-UbuntuNginxLogPath {
    param([string]$Configuration = '/etc/nginx/nginx.conf', [string]$Prefix = '/usr/share/nginx')

    $configRoot = Split-Path -Parent $Configuration
    $pending = [Collections.Generic.Queue[string]]::new()
    $pending.Enqueue($Configuration)
    $seen = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    $logPaths = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    $lexer = @'
(?m)#[^\r\n]*|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|[{};]|(?:\\.|[^\s;{}#"'\\])+
'@
    while ($pending.Count) {
        if ($seen.Count -ge 256) { Write-Warning 'Limite de 256 arquivos de configuração do Nginx atingido.'; break }
        $path = $pending.Dequeue()
        try {
            $file = Get-Item -LiteralPath $path -Force
            if ($file.LinkTarget) { $file = $file.ResolveLinkTarget($true) }
            if ($file -isnot [IO.FileInfo] -or -not $seen.Add($file.FullName)) { continue }
            if ($file.Length -gt 4MB) { Write-Warning "Configuração do Nginx acima de 4 MiB: '$path'."; continue }
            if (-not (Test-UbuntuRegularFile $file.FullName)) { Write-Warning "Configuração do Nginx não é arquivo regular: '$path'."; continue }
            $tokens = [Collections.Generic.List[string]]::new()
            foreach ($match in [regex]::Matches([IO.File]::ReadAllText($file.FullName), $lexer)) {
                $token = $match.Value
                if ($token.StartsWith('#')) { continue }
                if ($token -notin ';','{','}') {
                    if ($token[0] -in [char]34,[char]39) { $token = $token.Substring(1, $token.Length - 2) }
                    $tokens.Add(($token -replace '\\([\\ "#'';])', '$1'))
                    continue
                }
                if ($token -eq ';' -and $tokens.Count -ge 2) {
                    $directive = $tokens[0]
                    $value = $tokens[1]
                    if ($directive -ceq 'include') {
                        $include = [IO.Path]::GetFullPath($value, $configRoot)
                        if ([WildcardPattern]::ContainsWildcardCharacters($include)) {
                            $includes = @(Get-Item -Path $include -ErrorAction SilentlyContinue -ErrorVariable includeErrors)
                            if ($includeErrors | Where-Object { $_.CategoryInfo.Category -ne 'ObjectNotFound' }) {
                                Write-Warning "Não foi possível listar todos os includes em '$path'."
                            }
                            foreach ($item in $includes | Sort-Object FullName -CaseSensitive) { $pending.Enqueue($item.FullName) }
                        }
                        else { $pending.Enqueue($include) }
                    }
                    elseif ($directive -cin 'access_log','error_log' -and $value -cnotin 'off','stderr' -and $value -notmatch '^(syslog:|memory:)') {
                        if ($value.Contains('$')) { Write-Warning "Destino de log do Nginx com variável em '$path'." }
                        else {
                            $logPath = [IO.Path]::GetFullPath($value, $Prefix)
                            if ($logPaths.Add($logPath)) { $logPath }
                        }
                    }
                }
                $tokens.Clear()
            }
        }
        catch [System.Management.Automation.PipelineStoppedException] { throw }
        catch { Write-Warning "Não foi possível ler a configuração do Nginx '$path'." }
    }
}

function Test-UbuntuRegularFile {
    param([string]$Path)

    $PSNativeCommandUseErrorActionPreference = $false
    $mode = & /usr/bin/stat -c '%f' -- $Path 2>$null
    if ($LASTEXITCODE -ne 0 -or $mode -notmatch '^[a-f0-9]+$') { return $false }
    ([Convert]::ToInt32($mode, 16) -band 0xf000) -eq 0x8000
}

function Get-UbuntuCoverageLogFile {
    param([string]$Path)

    $parent = Split-Path -Parent $Path
    $name = Split-Path -Leaf $Path
    if (-not $name -or [WildcardPattern]::ContainsWildcardCharacters($name) -or
        $Path -match '^/(?:dev|proc|sys|etc/(?:wireguard|openvpn|ipsec\.d))(?:/|$)' -or
        $name -match '\.(?:pem|key|p12|pfx|conf|ovpn|secrets)(?:\.|$)') {
        Write-Warning 'Destino de log ignorado por apontar para uma fonte especial ou potencialmente secreta.'
        return
    }
    $rotation = '^' + [regex]::Escape($name) + '(?:\.\d+(?:\.gz)?)?$'
    foreach ($file in Get-UbuntuCoverageFile $parent "$name*") {
        if ($file.Name -cnotmatch $rotation) { continue }
        if (-not (Test-UbuntuRegularFile $file.FullName)) {
            Write-Warning "Log ignorado por não ser um arquivo regular: '$($file.FullName)'."
            continue
        }
        $file
    }
}

function Get-UbuntuServiceEventKind {
    param([string]$Message)

    switch -Regex ($Message) {
        '\bAUTH_FAILED\b|authenticat(?:ion|e) (?:failed|failure)' { return 'AuthenticationFailure' }
        '\bhandshake\b' { return 'Handshake' }
        '\b(initialization sequence completed|established|connected)\b' { return 'Connected' }
        '\b(disconnected|closing|closed|terminated)\b' { return 'Disconnected' }
        '\b(detect(?:ed|ion)|quarantin(?:e|ed))\b' { return 'Detection' }
        '\b(update|updated|upgrade)\b' { return 'Update' }
        '\b(error|fatal|failed)\b' { return 'Error' }
        default { return 'LogEntry' }
    }
}

function Get-UbuntuServiceJournal {
    param([string]$Service, [string[]]$Filter, [psobject]$Range, [int]$MaxEvents)

    $journal = Get-Command journalctl -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if (-not $journal) { Write-Warning 'journalctl não está disponível.'; return }
    $PSNativeCommandUseErrorActionPreference = $false
    $format = "yyyy-MM-dd HH:mm:ss.ffffff 'UTC'"
    $arguments = @('--system','--no-pager','--output=json','--output-fields=PRIORITY,MESSAGE',
        "--since=$($Range.Start.ToUniversalTime().ToString($format))","--until=$($Range.End.ToUniversalTime().ToString($format))")
    if ($MaxEvents -gt 0) { $arguments += "--lines=$MaxEvents" }
    $diagnostics = [Collections.Generic.List[string]]::new()
    & /usr/bin/env LC_ALL=C $journal.Source @arguments @Filter 2>&1 | ForEach-Object {
        if ($_ -is [System.Management.Automation.ErrorRecord]) {
            $diagnostics.Add($_.ToString())
        }
        else {
            try {
                $item = ConvertFrom-Json -InputObject $_ -AsHashtable
                $micros = [long]$item['__REALTIME_TIMESTAMP']
                if ($micros -gt 0) {
                    [pscustomobject]@{
                        Name = $Service; Source = 'journal'
                        TimeCreatedUtc = [datetimeoffset]::UnixEpoch.AddTicks($micros * 10).ToString('o')
                        RecordId = $item['__CURSOR']; Priority = $item['PRIORITY']
                        EventKind = Get-UbuntuServiceEventKind ([string]$item['MESSAGE'])
                    }
                }
            }
            catch [System.Management.Automation.PipelineStoppedException] { throw }
            catch { Write-Warning "Registro do journal de $Service sem estrutura reconhecida." }
        }
    }
    $code = $LASTEXITCODE
    # O filtro de unidade sem correspondência e o grep sem resultados podem devolver 1.
    if ($code -eq 1 -and (
        ($diagnostics.Count -eq 1 -and $diagnostics[0] -eq 'Failed to add filter for units: No data available') -or
        ($diagnostics.Count -eq 0 -and ($Filter -like '--grep=*'))
    )) { return }
    foreach ($detail in $diagnostics) { Write-Warning "O journal de $Service não pôde ser lido integralmente. $detail" }
    if ($code -ne 0) { Write-Warning "journalctl ($Service) retornou $code." }
}

Export-ModuleMember -Function Get-UbuntuUserRc, Get-UbuntuSysVStartup, Get-UbuntuHosts, Get-UbuntuAptSources,
    Get-UbuntuNginxLogPath, Get-UbuntuCoverageFile, Get-UbuntuCoverageLogFile, Get-UbuntuServiceEventKind, Get-UbuntuServiceJournal
