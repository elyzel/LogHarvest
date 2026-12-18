[CmdletBinding()]
param(
    [ValidateRange(10,900)][int]$Segundos = 120,
    [switch]$SemNavegador,
    [switch]$NaoAbrirNavegador,
    [switch]$SemTarefa,
    [switch]$TestarSenhaAntiga,
    [switch]$CenarioCompleto,
    [switch]$SemUsb
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) { throw 'Este teste requer Windows.' }

function Add-ResultadoTeste {
    param([Collections.IDictionary]$Resultados, [string]$Etapa, [string]$Estado, [string]$Detalhe)
    $Resultados[$Etapa] = [pscustomobject]@{ Etapa = $Etapa; Estado = $Estado; Detalhe = $Detalhe }
    Write-Host "[$Estado] $Etapa - $Detalhe"
}

function Invoke-TesteSenhaAntiga {
    param([hashtable]$Resultado, [string]$Descricao)

    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    try {
        $principal = [Security.Principal.WindowsPrincipal]::new($identity)
        if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
            throw 'Execute o cenario de senha antiga como administrador na maquina de teste.'
        }
    }
    finally { $identity.Dispose() }

    $null = Get-Command New-LocalUser, Set-LocalUser, Remove-LocalUser -ErrorAction Stop
    $null = Get-WinEvent -ListLog Security
    if (-not ('LogHarvestLab.Logon' -as [type])) {
        Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
using System.Security;

namespace LogHarvestLab {
    public static class Logon {
        [DllImport("advapi32.dll", ExactSpelling = true, CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern bool LogonUserW(string user, string domain, IntPtr password,
            int type, int provider, out IntPtr token);

        [DllImport("kernel32.dll", ExactSpelling = true)]
        private static extern bool CloseHandle(IntPtr handle);

        public static int TryLocalNetworkLogon(string user, SecureString password) {
            const int networkLogon = 3;
            const int defaultProvider = 0;
            IntPtr passwordBuffer = Marshal.SecureStringToGlobalAllocUnicode(password);
            try {
                IntPtr token;
                if (!LogonUserW(user, ".", passwordBuffer, networkLogon, defaultProvider, out token)) {
                    return Marshal.GetLastWin32Error();
                }
                CloseHandle(token);
                return 0;
            } finally {
                Marshal.ZeroFreeGlobalAllocUnicode(passwordBuffer);
            }
        }
    }
}
'@
    }

    $inicio = Get-Date
    $antiga = $null
    $nova = $null
    $conta = $null
    try {
        $antiga = ConvertTo-SecureString ('Az7!' + [guid]::NewGuid().ToString('N')) -AsPlainText -Force
        $nova = ConvertTo-SecureString ('Az7!' + [guid]::NewGuid().ToString('N')) -AsPlainText -Force
        $conta = New-LocalUser -Name $Resultado.Conta -Password $antiga -Description $Descricao -AccountExpires (Get-Date).AddHours(1)
        Set-LocalUser -SID $conta.SID -Password $nova
        $Resultado.CodigoWin32 = [LogHarvestLab.Logon]::TryLocalNetworkLogon($conta.Name, $antiga)
        if ($Resultado.CodigoWin32 -eq 0) { throw 'O Windows aceitou a senha antiga; este teste nao gerou uma falha.' }

        $xpath = "*[System[(EventID=4625 or EventID=4724) and TimeCreated[timediff(@SystemTime) <= 120000]] and EventData[Data[@Name='TargetUserName']='$($conta.Name)']]"
        $auditSuccess = [long][Diagnostics.Eventing.Reader.StandardEventKeywords]::AuditSuccess
        for ($tentativa = 0; $tentativa -lt 5; $tentativa++) {
            $registros = @()
            try { $registros = @(Get-WinEvent -LogName Security -FilterXPath $xpath -ErrorAction Stop) }
            catch { if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') { throw } }
            $Resultado.Eventos = @(foreach ($evento in $registros) {
                try {
                    if ($evento.TimeCreated -lt $inicio) { continue }
                    $campos = @{}
                    foreach ($campo in ([xml]$evento.ToXml()).Event.EventData.Data) { $campos[$campo.Name] = $campo.InnerText }
                    [pscustomobject]@{
                        Id = $evento.Id; RecordId = [string]$evento.RecordId; Canal = $evento.LogName
                        Host = $evento.MachineName; HoraUtc = $evento.TimeCreated.ToUniversalTime().ToString('o')
                        Status = $campos['Status']; SubStatus = $campos['SubStatus']; TipoLogon = $campos['LogonType']
                        Estacao = $campos['WorkstationName']; Endereco = $campos['IpAddress']; Processo = $campos['ProcessName']
                        Sucesso = ($evento.Keywords -band $auditSuccess) -ne 0
                    }
                }
                finally { $evento.Dispose() }
            })
            $falha = @($Resultado.Eventos | Where-Object {
                $_.Id -eq 4625 -and $_.TipoLogon -eq '3' -and '0xC000006A' -in @($_.Status,$_.SubStatus)
            })
            $redefinicao = @($Resultado.Eventos | Where-Object { $_.Id -eq 4724 -and $_.Sucesso })
            if ($falha.Count -and $redefinicao.Count) { break }
            Start-Sleep -Milliseconds 400
        }
        $Resultado.Estado = if ($falha.Count -and $redefinicao.Count) {
            'Eventos esperados observados'
        }
        else { 'Inconclusivo: confira os eventos disponiveis e a politica de auditoria.' }
    }
    finally {
        if ($antiga) { $antiga.Dispose() }
        if ($nova) { $nova.Dispose() }
        if ($conta) {
            Remove-LocalUser -SID $conta.SID -Confirm:$false
            $Resultado.ContaRemovida = $true
        }
    }
}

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
    Navegacao = 'Nao solicitada'; VisitaServida = $false; DownloadServido = $false
    Resultados = [ordered]@{}
}
$manifestPath = Join-Path $root 'teste.json'
$resultados = $manifest.Resultados

try {
    Write-Host "Teste $id - inicio UTC $started"
    try {
        $scriptPath = Join-Path $root 'marcador.ps1'
        [IO.File]::WriteAllText($scriptPath, "Write-Output '$marker'")
        $saida = & (Get-Process -Id $PID).Path -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $scriptPath
        if ($LASTEXITCODE -ne 0 -or $marker -cnotin @($saida)) { throw 'O processo filho nao retornou o marcador esperado.' }
        Add-ResultadoTeste $resultados 'PowerShell' 'OK' 'O processo filho retornou o marcador.'
    }
    catch { Add-ResultadoTeste $resultados 'PowerShell' 'FALHOU' $_.Exception.Message }

    if ($SemTarefa) { Add-ResultadoTeste $resultados 'Tarefa agendada' 'PULADO' 'Etapa desativada por parametro.' }
    else {
        try {
            $action = New-ScheduledTaskAction -Execute (Join-Path $env:SystemRoot 'System32/cmd.exe') -Argument '/d /c exit 0'
            $settings = New-ScheduledTaskSettingsSet -Disable
            $task = New-ScheduledTask -Action $action -Settings $settings -Description $marker
            Register-ScheduledTask -TaskPath '\' -TaskName $taskName -InputObject $task -ErrorAction Stop | Out-Null
            $manifest.Tarefa = 'Registrada desabilitada, sem gatilhos'
            Add-ResultadoTeste $resultados 'Tarefa agendada' 'OK' $manifest.Tarefa
        }
        catch {
            $manifest.Tarefa = $_.Exception.Message
            Add-ResultadoTeste $resultados 'Tarefa agendada' 'FALHOU' $manifest.Tarefa
        }
    }
    if ($TestarSenhaAntiga -or $CenarioCompleto) {
        $accountMarker = "LogHarvest-lab:$id"
        $manifest.SenhaAntiga = @{
            Conta = 'lh-old-' + $id.Substring(0,12); Estado = 'Iniciado'
            CodigoWin32 = $null; Eventos = @(); ContaRemovida = $false
        }
        try {
            Invoke-TesteSenhaAntiga -Resultado $manifest.SenhaAntiga -Descricao $accountMarker
            if ($manifest.SenhaAntiga.Estado -eq 'Eventos esperados observados') {
                $refs = ($manifest.SenhaAntiga.Eventos | ForEach-Object { "$($_.Id) / registro $($_.RecordId)" }) -join ', '
                Add-ResultadoTeste $resultados 'Senha antiga' 'OK' $refs
            }
            else { Add-ResultadoTeste $resultados 'Senha antiga' 'INCONCLUSIVO' $manifest.SenhaAntiga.Estado }
        }
        catch {
            $manifest.SenhaAntiga.Estado = 'Falhou'
            $manifest.SenhaAntiga.Detalhe = $_.Exception.Message
            Add-ResultadoTeste $resultados 'Senha antiga' 'FALHOU' $manifest.SenhaAntiga.Detalhe
        }
    }
    else { Add-ResultadoTeste $resultados 'Senha antiga' 'PULADO' 'Etapa nao solicitada.' }

    if ($SemNavegador) {
        Add-ResultadoTeste $resultados 'Navegacao' 'PULADO' 'Etapa desativada por parametro.'
        Add-ResultadoTeste $resultados 'Download' 'PULADO' 'Etapa desativada por parametro.'
    }
    else {
        $server = $null
        $erroNavegacao = $null
        try {
            $server = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback,0)
            $server.Start()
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
                    if ($status -eq '200 OK' -and -not $attachment) { $manifest.VisitaServida = $true }
                    if ($attachment) { $manifest.DownloadServido = $true }
                }
                catch [IO.IOException] { Write-Verbose $_.Exception.Message }
                finally { $client.Dispose() }
            }
        }
        catch { $erroNavegacao = $_.Exception.Message }
        finally { if ($server) { $server.Stop() } }

        if ($manifest.VisitaServida) { Add-ResultadoTeste $resultados 'Navegacao' 'OK' 'A pagina foi servida.' }
        else { Add-ResultadoTeste $resultados 'Navegacao' 'FALHOU' $(if ($erroNavegacao) { $erroNavegacao } else { 'A pagina nao foi solicitada no prazo.' }) }
        if ($manifest.DownloadServido) { Add-ResultadoTeste $resultados 'Download' 'OK' 'O arquivo foi servido pelo servidor local.' }
        else { Add-ResultadoTeste $resultados 'Download' 'FALHOU' $(if ($erroNavegacao) { $erroNavegacao } else { 'O link de download nao foi acionado no prazo.' }) }
    }

    if ($CenarioCompleto -and -not $SemUsb) {
        $manifest.Usb = @{ InicioUtc = [datetime]::UtcNow.ToString('o'); FimUtc = $null }
        Write-Host ''
        Write-Host 'Etapa manual USB. Conecte um pendrive de teste, aguarde o Windows reconhecer a unidade e ejete pelo Windows.'
        try {
            $resposta = Read-Host 'Digite S se concluiu, N se tentou e falhou, ou Enter para pular'
            switch ($resposta.Trim()) {
                'S' { Add-ResultadoTeste $resultados 'USB' 'CONFIRMADO' 'Conexao e ejecao informadas pelo operador. A coleta permite conferir a evidencia.' }
                'N' { Add-ResultadoTeste $resultados 'USB' 'FALHOU' 'O operador informou que nao conseguiu concluir.' }
                '' { Add-ResultadoTeste $resultados 'USB' 'PULADO' 'Etapa manual pulada.' }
                default { Add-ResultadoTeste $resultados 'USB' 'INCONCLUSIVO' 'Resposta manual nao reconhecida.' }
            }
        }
        catch { Add-ResultadoTeste $resultados 'USB' 'INCONCLUSIVO' 'Nao foi possivel obter a confirmacao manual.' }
        finally { $manifest.Usb.FimUtc = [datetime]::UtcNow.ToString('o') }
    }
    else { Add-ResultadoTeste $resultados 'USB' 'PULADO' 'Etapa manual nao solicitada.' }
}
finally {
    $manifest.FimUtc = [datetime]::UtcNow.ToString('o')
    $manifest | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $manifestPath -Encoding UTF8
    Write-Host ''
    Write-Host 'Resumo das simulacoes'
    $resultados.Values | Format-Table Etapa,Estado,Detalhe -Wrap -AutoSize | Out-Host
    Write-Host "Registro do teste: $manifestPath"
    Write-Host 'Colete a Ultima hora na Analise Forense com perfil Completo antes da limpeza.'
}
