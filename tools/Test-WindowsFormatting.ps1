$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$module = Import-Module (Join-Path $PSScriptRoot '../src/Forensics/Providers/WindowsFormatting.psm1') -Force -PassThru
$root = Join-Path ([IO.Path]::GetTempPath()) ('logharvest-formatting-test-' + [guid]::NewGuid().ToString('N'))
[void][IO.Directory]::CreateDirectory($root)
$setup = Join-Path $root 'setupact.log'
$transcript = Join-Path $root 'PowerShell_transcript.test.txt'
try {
    [IO.File]::WriteAllLines($setup, @(
        '2026-12-21 08:00:00, Info SP Will format disk 2.'
        '2026-12-21 08:01:00, Error SP Format failed on disk 2.'
        '2026-12-21 08:02:00, Info SP Did not successfully format disk 2.'
        '2026-12-21 08:03:00, Info SP Successfully formatted disk 2, partition 1.'
    ))
    [IO.File]::WriteAllLines($transcript, @(
        'Start time: 20261221080100'
        'RunAs User: LAB\operator'
        'Command start time: 20261221080200'
        'DISKPART> select disk 7'
        'Disk 7 is now the selected disk.'
        'DISKPART> select partition 3'
        'Partition 3 is now the selected partition.'
        'DISKPART> format fs=ntfs quick'
        'DiskPart successfully formatted the volume.'
        'End time: 20261221080500'
        'DiskPart successfully formatted the volume.'
    ))
    $result = & $module {
        param($Setup, $Transcript)
        @{
            Setup = @(Read-WindowsSetupFormatting -Path $Setup)
            Transcript = @(Read-WindowsTranscriptFormatting -Path $Transcript)
        }
    } $setup $transcript
    if ($result.Setup.Count -ne 1 -or $result.Setup[0].Status -ne 'Confirmado' -or $result.Setup[0].Disk -ne 'disk 2' -or
        $result.Setup[0].SourceLine -ne 4 -or $result.Setup[0].ReportedTime -ne '2026-12-21 08:03:00' -or $result.Setup[0].User) {
        throw 'Unexpected Setup attribution, time or format classification.'
    }
    if ($result.Transcript.Count -ne 1 -or $result.Transcript[0].Status -ne 'Confirmado' -or $result.Transcript[0].Disk -ne 'Disco 7' -or
        $result.Transcript[0].Target -ne 'Partition 3' -or $result.Transcript[0].User -ne 'LAB\operator' -or
        $result.Transcript[0].ReportedTime -or $result.Transcript[0].CommandStartTime -ne '2026-12-21 08:02:00') {
        throw 'Unexpected DiskPart evidence or inferred operation timestamp.'
    }

    $process = @(& $module {
        function Get-WinEvent {
            param($LogName, $FilterXPath)
            $event = [pscustomobject]@{ TimeCreated = [datetime]'2026-12-21T12:00:00Z'; MachineName = 'PC-DEMO'; RecordId = 23 }
            $event | Add-Member ScriptMethod Dispose {}
            $event | Add-Member ScriptMethod ToXml {
                '<Event><EventData><Data Name="SubjectUserName">operador</Data><Data Name="SubjectDomainName">LAB</Data><Data Name="CommandLine">C:\Windows\System32\format.com F:</Data></EventData></Event>'
            }
            $event
        }
        $now = Get-Date
        Read-WindowsFormatProcesses -Range ([pscustomobject]@{ Start = $now.AddHours(-1); End = $now })
    })
    if ($process.Count -ne 1 -or $process[0].Status -ne 'Inconclusivo' -or $process[0].RecordId -ne '23' -or
        $process[0].Target -ne 'F:' -or $process[0].User -ne 'LAB\operador' -or $process[0].Disk) {
        throw 'A process-creation record confirmed a format or lost its observed fields.'
    }
    "Formatting evidence passed on PowerShell $($PSVersionTable.PSVersion)"
}
finally {
    Remove-Module -ModuleInfo $module
    foreach ($file in $setup,$transcript) { [IO.File]::Delete($file) }
    [IO.Directory]::Delete($root)
}
