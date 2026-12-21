Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot '../UserProfiles.psm1')

function Read-WindowsSetupFormatting {
    param([string]$Path)
    $lineNumber = 0
    foreach ($line in [IO.File]::ReadLines($Path)) {
        $lineNumber++
        if ($line -match '\b(?:failed|failure|not|error|não|falhou|falha|erro)\b') { continue }
        if ($line -notmatch '^\s*(?<date>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}),\s*Info\b.*?\b(?:successfully formatted|formata(?:do|da) com êxito)\s+(?:(?:the|o|a)\s+)?(?<target>(?:disk|disco)\s+\d+(?:\s*[,/]?\s*(?:partition|partição)\s+\d+)?|(?:volume|partition|partição)\s+(?:[a-z]:|\d+))\s*\.?\s*$') { continue }
        $time = $Matches['date']
        $target = $Matches['target']
        $disk = if ($target -match '^(?:disk|disco)\s+\d+') { $Matches[0] }
        [pscustomobject]@{
            Status = 'Confirmado'; ObservedUtc = $null; ReportedTime = $time
            Disk = $disk; Target = $target; User = $null; UserSource = $null
            Source = 'Windows Setup'; SourcePath = $Path; SourceLine = $lineNumber
            Detail = 'O log informa que o alvo foi formatado. Horário conforme registrado na fonte.'
        }
    }
}

function Read-WindowsTranscriptFormatting {
    param([string]$Path)
    $user = $null
    $recordedTime = $null
    $disk = $null
    $target = $null
    $active = $false
    $lineNumber = 0
    foreach ($line in [IO.File]::ReadLines($Path)) {
        $lineNumber++
        if ($line -match '^\s*(?:Start time|End time|Hora de início|Hora de término)\s*:\s*\d{14}\s*$') {
            $user = $recordedTime = $disk = $target = $null
            $active = $false
        }
        elseif ($line -match '^\s*(?:RunAs User|Usuário RunAs|Executar como usuário)\s*:\s*(?<value>[^\s]+)\s*$') {
            $user = $Matches['value']
        }
        elseif ($line -match '^\s*(?:Command start time|Hora de início do comando)\s*:\s*(?<stamp>\d{14})\s*$') {
            $instant = [datetime]::MinValue
            if ([datetime]::TryParseExact($Matches['stamp'], 'yyyyMMddHHmmss', [cultureinfo]::InvariantCulture, [Globalization.DateTimeStyles]::None, [ref]$instant)) {
                $recordedTime = $instant.ToString('yyyy-MM-dd HH:mm:ss', [cultureinfo]::InvariantCulture)
            }
        }
        elseif ($line -match '^\s*DISKPART>\s*(?<command>.*)$') {
            $command = $Matches['command']
            $active = $command -match '^format(?:\s|$)'
            if ($command -match '^(?:select|clean|rescan|create|delete|exit)\b') { $target = $null }
            if ($command -match '^select\s+(?:disk|volume|vdisk)\b|^(?:exit|rescan)\b') { $disk = $null }
        }
        elseif ($line -match '^\s*(?:Disk (?<disk>\d+) is now the selected disk\.|O disco (?<disk>\d+) é o disco selecionado\.)\s*$') {
            $disk = $Matches['disk']
            $target = $null
        }
        elseif ($line -match '^\s*(?:(?<type>Partition|Volume) (?<number>\d+) is (?:now )?the selected (?:partition|volume)\.|(?:A |O )(?<type>partição|volume) (?<number>\d+) (?:é|está) .+selecionad[oa]\.)\s*$') {
            $target = "$($Matches['type']) $($Matches['number'])"
        }
        elseif ($active -and $line -match '^\s*(?:DiskPart successfully formatted the volume\.|O DiskPart formatou o volume com êxito\.)\s*$') {
            $confirmedDisk = if ($disk -and $target -match '^(partition|partição) ') { "Disco $disk" }
            $userSource = if ($user) { 'Conta de execução da transcrição' }
            [pscustomobject]@{
                Status = 'Confirmado'; ObservedUtc = $null; ReportedTime = $null; CommandStartTime = $recordedTime
                Disk = $confirmedDisk; Target = $target; User = $user; UserSource = $userSource
                Source = 'Transcrição do DiskPart'; SourcePath = $Path; SourceLine = $lineNumber
                Detail = 'O DiskPart registrou a conclusão da formatação. A conta, quando disponível, é a de execução da sessão.'
            }
            $active = $false
            $recordedTime = $null
        }
    }
}

function Read-WindowsFormatProcesses {
    param($Range)
    $start = $Range.Start.ToUniversalTime().ToString('o')
    $end = $Range.End.ToUniversalTime().ToString('o')
    $paths = @(foreach ($directory in 'System32','SysWOW64') {
        $path = Join-Path $env:SystemRoot "$directory\format.com"
        "Data[@Name='NewProcessName']='$path'"
    })
    $query = "*[System[EventID=4688 and TimeCreated[@SystemTime >= '$start' and @SystemTime <= '$end']] and EventData[$($paths -join ' or ')]]"
    try {
        Get-WinEvent -LogName Security -FilterXPath $query -ErrorAction Stop | ForEach-Object {
            $event = $_
            try {
                $fields = @{}
                $xml = [xml]$event.ToXml()
                foreach ($field in $xml.SelectNodes('//*[local-name()="EventData"]/*[local-name()="Data"]')) {
                    $fields[$field.GetAttribute('Name')] = $field.InnerText
                }
                $target = if ($fields['CommandLine'] -match '(?i)^\s*(?:"[^"]*format\.com"|\S*format\.com)\s+(?<drive>[a-z]:)(?:\s|$)') {
                    $Matches['drive'].ToUpperInvariant()
                }
                $account = if ($fields['TargetUserName'] -and $fields['TargetUserName'] -ne '-') {
                    @($fields['TargetDomainName'],$fields['TargetUserName']) -join '\'
                }
                elseif ($fields['SubjectUserName'] -and $fields['SubjectUserName'] -ne '-') {
                    @($fields['SubjectDomainName'],$fields['SubjectUserName']) -join '\'
                }
                $userSource = if ($account) { 'Conta registrada na criação do processo' }
                [pscustomobject]@{
                    Status = 'Inconclusivo'; ObservedUtc = $event.TimeCreated.ToUniversalTime().ToString('o')
                    ReportedTime = $null; Disk = $null; Target = $target
                    User = $account; UserSource = $userSource
                    Source = 'Security/4688'; SourceHost = $event.MachineName; RecordId = [string]$event.RecordId
                    Detail = 'O Windows registrou a criação do processo format.com. O resultado da operação não consta neste evento.'
                }
            }
            finally { $event.Dispose() }
        }
    }
    catch [System.Management.Automation.PipelineStoppedException] { throw }
    catch {
        if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') {
            Write-Warning "Eventos Security/4688 indisponíveis para a verificação de formatação. $($_.Exception.Message)"
        }
    }
}

function Get-WindowsFormattingEvidence {
    param($Range)
    $results = @(Read-WindowsFormatProcesses -Range $Range)
    $sources = @(
        foreach ($relative in 'Panther/setupact.log','Panther/UnattendGC/setupact.log','System32/LogFiles/setupcln/setupact.log','System32/Sysprep/Panther/setupact.log') {
            $path = Join-Path $env:SystemRoot $relative
            @{ Path = $path; Setup = $true }
        }
        foreach ($profile in Get-ForensicUserProfile -Platform Windows -SkipLinks) {
            $directory = Join-Path $profile.Home 'Documents'
            try {
                if (-not (Test-Path -LiteralPath $directory -PathType Container -ErrorAction Stop)) { continue }
                foreach ($file in Get-ChildItem -LiteralPath $directory -Filter 'PowerShell_transcript*.txt' -File -ErrorAction Stop) {
                    if ($file.LastWriteTimeUtc -ge $Range.Start.ToUniversalTime()) { @{ Path = $file.FullName; Setup = $false } }
                }
            }
            catch [System.Management.Automation.PipelineStoppedException] { throw }
            catch { Write-Warning "Não foi possível listar transcrições em '$directory'. $($_.Exception.Message)" }
        }
    )
    $results += @(foreach ($source in $sources) {
        try {
            $attributes = Get-ForensicPathAttributes $source.Path
            if ($null -eq $attributes) { continue }
            if ($attributes -band ([IO.FileAttributes]::ReparsePoint -bor [IO.FileAttributes]::Directory)) {
                Write-Warning "Fonte de formatação ignorada por tipo ou redirecionamento. $($source.Path)"
                continue
            }
            if ($source.Setup) { Read-WindowsSetupFormatting -Path $source.Path }
            else { Read-WindowsTranscriptFormatting -Path $source.Path }
        }
        catch [System.Management.Automation.PipelineStoppedException] { throw }
        catch { Write-Warning "Fonte de formatação ilegível em '$($source.Path)'. $($_.Exception.Message)" }
    })
    if (-not $results.Count) {
        [pscustomobject]@{
            Status = 'Inconclusivo'; ObservedUtc = $null; ReportedTime = $null; Disk = $null; Target = $null
            User = $null; UserSource = $null; Source = 'Verificação de formatação'
            Detail = 'Nenhum registro de conclusão de formatação foi localizado nas fontes consultadas.'
        }
    }
    else { $results }
}

Export-ModuleMember -Function Get-WindowsFormattingEvidence
