[CmdletBinding()]
param(
    [ValidateRange(10,900)][int]$Segundos = 120,
    [switch]$SemNavegador,
    [switch]$NaoAbrirNavegador,
    [switch]$SemTarefa
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) { throw 'Este teste requer Windows.' }

$id = [guid]::NewGuid().ToString('N')
$started = [datetime]::UtcNow.ToString('o')
$base = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '../output/testes-seguranca'))
$root = Join-Path $base $id
[void][IO.Directory]::CreateDirectory($root)
$taskName = "LogHarvest-Evidencia-$id"
$marker = "LogHarvest teste de seguranca $id"
$downloadName = "LogHarvest-download-$id.txt"
$downloadBytes = [Text.Encoding]::UTF8.GetBytes($marker)
$downloadPath = Join-Path $root $downloadName
[IO.File]::WriteAllBytes($downloadPath,$downloadBytes)
$manifest = [ordered]@{
    Id = $id; InicioUtc = $started; Computador = [Environment]::MachineName
    Tarefa = 'Nao solicitada'; NomeTarefa = $taskName; Download = $downloadName
    Sha256Download = (Get-FileHash -LiteralPath $downloadPath).Hash
    Navegacao = 'Nao solicitada'; DownloadServido = $false
}
$manifestPath = Join-Path $root 'teste.json'

try {
    $scriptPath = Join-Path $root 'marcador.ps1'
    [IO.File]::WriteAllText($scriptPath, "Write-Output '$marker'")
    & (Get-Process -Id $PID).Path -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $scriptPath
    if ($LASTEXITCODE -ne 0) { throw 'O processo PowerShell do teste falhou.' }

    if (-not $SemTarefa) {
        try {
            $action = New-ScheduledTaskAction -Execute (Join-Path $env:SystemRoot 'System32/cmd.exe') -Argument '/d /c exit 0'
            $settings = New-ScheduledTaskSettingsSet -Disable
            $task = New-ScheduledTask -Action $action -Settings $settings -Description $marker
            Register-ScheduledTask -TaskPath '\' -TaskName $taskName -InputObject $task -ErrorAction Stop | Out-Null
            $manifest.Tarefa = 'Registrada desabilitada, sem gatilhos'
        }
        catch {
            $manifest.Tarefa = $_.Exception.Message
            Write-Warning "Registro da tarefa indisponivel. $($manifest.Tarefa)"
        }
    }
    Write-Host "ID e inicio UTC: $id / $started"
    Write-Host 'Para gerar registros adicionais, bloqueie e desbloqueie a sessao ou conecte e ejete uma unidade USB de teste.'

    if (-not $SemNavegador) {
        $server = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback,0)
        $server.Start()
        try {
            $url = "http://127.0.0.1:$($server.LocalEndpoint.Port)/$id/"
            $manifest.Navegacao = $url
            $page = [Text.Encoding]::UTF8.GetBytes("<!doctype html><meta charset=utf-8><title>Teste LogHarvest</title><h1>Teste LogHarvest</h1><p>$id</p><a href='download'>Baixar arquivo de teste</a>")
            Write-Host "Abra $url e clique em Baixar arquivo de teste em ate $Segundos segundos."
            if (-not $NaoAbrirNavegador) {
                try { Start-Process $url -ErrorAction Stop }
                catch { Write-Warning 'Nao foi possivel abrir o navegador automaticamente. Use o endereco mostrado.' }
            }
            $timer = [Diagnostics.Stopwatch]::StartNew()
            while ($timer.Elapsed.TotalSeconds -lt $Segundos -and -not $manifest.DownloadServido) {
                if (-not $server.Pending()) { Start-Sleep -Milliseconds 100; continue }
                $client = $server.AcceptTcpClient()
                try {
                    $client.ReceiveTimeout = 1000
                    $client.SendTimeout = 1000
                    $stream = $client.GetStream()
                    $buffer = [byte[]]::new(4096)
                    $count = 0
                    do {
                        $read = $stream.Read($buffer,$count,$buffer.Length - $count)
                        $count += $read
                        $request = [Text.Encoding]::ASCII.GetString($buffer,0,$count)
                    } while ($read -gt 0 -and $count -lt $buffer.Length -and $request -notmatch "\r\n\r\n")
                    $status = '404 Not Found'
                    $type = 'text/plain'
                    $body = [byte[]]@()
                    $attachment = ''
                    if ($request.StartsWith("GET /$id/ HTTP/")) {
                        $status = '200 OK'; $type = 'text/html; charset=utf-8'; $body = $page
                    }
                    elseif ($request.StartsWith("GET /$id/download HTTP/")) {
                        $status = '200 OK'; $body = $downloadBytes
                        $attachment = "Content-Disposition: attachment; filename=$downloadName`r`n"
                    }
                    $headers = [Text.Encoding]::ASCII.GetBytes("HTTP/1.1 $status`r`nContent-Type: $type`r`nContent-Length: $($body.Length)`r`n${attachment}Connection: close`r`n`r`n")
                    $stream.Write($headers,0,$headers.Length)
                    $stream.Write($body,0,$body.Length)
                    if ($attachment) { $manifest.DownloadServido = $true }
                }
                catch [IO.IOException] { Write-Verbose $_.Exception.Message }
                finally { $client.Dispose() }
            }
        }
        finally { $server.Stop() }
        if (-not $manifest.DownloadServido) { Write-Warning 'Nenhum download solicitado ao servidor local.' }
    }
}
finally {
    $manifest.FimUtc = [datetime]::UtcNow.ToString('o')
    $manifest | ConvertTo-Json | Set-Content -LiteralPath $manifestPath -Encoding UTF8
    Write-Host "Registro do teste: $manifestPath"
    Write-Host 'Colete a Ultima hora na Analise Forense com perfil Completo antes da limpeza.'
}
