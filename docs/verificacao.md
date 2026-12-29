# Verificação local

## Cenário com evidências reais no Windows

```powershell
.\tools\Testar-LogHarvest.bat
.\tools\Limpar-TesteLogHarvest.ps1 -Id <ID-do-teste> -WhatIf
```

Execute o BAT como administrador na máquina de teste. Ele executa um PowerShell com marcador único, tenta registrar uma tarefa desabilitada e sem gatilhos, roda o cenário de senha antiga e abre uma página servida apenas em `127.0.0.1`. Clique no link de download em uma janela normal de Chrome ou Edge. Ao final, conecte e ejete um pendrive de teste e informe no terminal se concluiu, se falhou ou se deseja pular. Use `-SemUsb` para dispensar a confirmação manual.

O terminal mostra o resultado de cada etapa e repete os resultados no resumo final. O arquivo `output/testes-seguranca/<ID>/teste.json` guarda a janela UTC, os resultados e a confirmação manual do USB. Execute a Análise Forense com perfil **Completo** e período **Última hora** para verificar quais evidências entraram no pacote antes da limpeza. Remova `-WhatIf` para efetivar a limpeza. Use `-PastaDownloads` quando o download estiver em outra pasta. A limpeza preserva o histórico do navegador, os logs do Windows e os pacotes exportados. Os scripts de regressão individuais continuam em `tools`.

### Senha antiga de uma conta descartável

Execute em um terminal de 64 bits aberto como administrador na máquina Windows de teste.

```powershell
.\tools\Testar-LogHarvest.bat -SemNavegador -SemTarefa -SemUsb
```

O cenário cria uma conta local temporária, redefine sua senha e faz uma única tentativa de autenticação local do tipo Rede (3) com a senha anterior. As duas senhas são geradas em memória. A conta é removida ao final. Se a execução for interrompida, use o script de limpeza com o ID daquele teste.

O bloco `SenhaAntiga` de `teste.json` lista os `RecordId` dos eventos observados. Procure o evento **4724** de redefinição bem-sucedida e o **4625** de senha incorreta (`0xC000006A`). Faça a Análise Forense **Completa**, com perfil **Acesso e autenticação** e período **Última hora**, e compare esses números com **Achados → Possível reuso de credencial antiga** no Traceback. A prioridade depende do vínculo, da origem e dos indicadores de repositório observados. A auditoria existente determina quais eventos são registrados. [Evento 4724](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4724) · [Evento 4625](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4625)

## Extração no Windows

1. **Menu ponta a ponta** — Execute `.\WinLogExtractor.ps1`, pressione Enter, escolha Extração Específica e marque Sistema e Aplicação. Na tela de período, use **B** e confira que os canais continuam marcados. Escolha Últimas 24 horas e CSV, confirme e confira a quantidade de eventos e o destino. Na pergunta de retorno ao menu, use **B** para rever a pergunta sobre abrir a pasta. Responda **S** para voltar ao menu e, no menu de modos, digite `S` para sair.
2. **Modo automático** — Execute `.\WinLogExtractor.ps1 -LogType System -Period Last24Hours -Format csv -NoMenu`. Confira o arquivo em `output` e o código `$LASTEXITCODE`.
3. **Período vazio** — Execute `.\WinLogExtractor.ps1 -LogType System -Start ([datetime]'2000-01-01T00:00:00') -End ([datetime]'2000-01-01T00:01:00') -NoMenu`. Em uma máquina sem registros desse intervalo, espere a mensagem de consulta vazia e código `0`.
4. **Entradas inválidas** — Digite `X` no menu. Selecione Extração Específica e confirme sem marcar um log. Marque um canal disponível e escolha o período Personalizado e informe uma data malformada. Em seguida, informe duas datas passadas com o fim anterior ao início. Em cada caso, o programa deve informar o problema e permitir a correção.
5. **CSV no Excel** — Exporte um evento que contenha acentos. Abra o arquivo no Excel e confira as colunas e os caracteres. Se precisar selecionar o delimitador na importação, use ponto e vírgula.
6. **PowerShell 5.1 e 7+** — Abra cada edição, confira `$PSVersionTable.PSVersion` e repita os testes 1 e 2. Para conferir EVTX, exporte Sistema com `-Format evtx -MaxEvents 3` e leia o arquivo com `Get-WinEvent -Path`. Com pelo menos três eventos no intervalo, o arquivo deve conter exatamente três registros.
7. **Catálogo dinâmico** — Adicione a entrada de exemplo ao catálogo. Abra a lista de Extração Específica e confira que o item apareceu na posição esperada. Você também pode selecioná-lo com `-LogType SystemWarningsTest`. Remova a entrada de teste ao terminar.

## Extração rápida

```powershell
.\WinLogExtractor.ps1 -ListLogs
.\WinLogExtractor.ps1 -LogType System,Application -Quick -MaxEvents 3 -NoMenu
.\WinLogExtractor.ps1 -LogType All -Period Last24Hours -Quick -MaxEvents 3 -NoMenu
```

Confira se a primeira extração gera um CSV por canal com eventos e se a segunda gera um único CSV com até três linhas de eventos. Verifique as colunas `RecordId` e `LogName`, a data em ISO 8601 e o SID em `UserId` quando o Windows o fornecer. Para comparar desempenho, faça três execuções de cada modo com os mesmos `-Start`, `-End`, `-LogType`, `-Format csv` e `-MaxEvents`. Compare as medianas com `Measure-Command` e o tamanho dos arquivos.

### Regressão de consultas vazias e cobertura parcial

Execute os scripts nos dois PowerShells do Windows. O primeiro usa fontes controladas para conferir continuidade, limite, ordenação, erro de acesso e cancelamento. O segundo consulta os logs locais em leitura, usa a consulta do commit-base e a consulta atual e reporta somente tempos, estados e contagens. Escolha um período fixo retido no canal System ao definir `-SystemStart` e `-SystemEnd`.

```powershell
.\tools\Test-EventQuery.ps1
.\tools\Test-EventQuery.ps1 -Native
.\tools\Measure-EventQuery.ps1
```

`-Native` consulta o log System, verifica a publicação de TXT e EVTX numa pasta temporária em `output` e exercita `All` com uma janela histórica vazia. Os resultados e os cenários pendentes estão em [Diagnóstico técnico](diagnostico.md).

### Linha de base operacional

Use os mesmos instantes e o mesmo limite para todos os modos. O exemplo usa o intervalo de 29 de dezembro de 2026, de 12h55 a 13h20 UTC. O valor zero representa uma consulta sem teto e permite comparar com a extração comum no Ubuntu, que só oferece esse comportamento. Os inventários forenses continuam retratando o momento da aquisição e os artefatos brutos seguem o critério próprio de cada fonte.

```powershell
$janela = @{
    Start = [datetimeoffset]::Parse('2026-12-29T12:55:00Z').UtcDateTime
    End = [datetimeoffset]::Parse('2026-12-29T13:20:00Z').UtcDateTime
    MaxEvents = 0
    Runs = 3
    Operational = $true
    OutputPath = './output/linha-de-base'
}
./tools/Measure-EventQuery.ps1 @janela
./tools/Measure-ForensicCollection.ps1 @janela -Depth Full
./tools/Measure-ForensicCollection.ps1 @janela -Depth Triage
```

A extração mede Rápida e Específica com Sistema e Aplicação no Windows e Completa com `All`. No Ubuntu, mede Específica com os quatro grupos do catálogo e Completa com `All`. A coleta forense usa o perfil Completo nos dois níveis e preserva todos os coletores do modo. Os comandos retornam relatórios JSON e deixam as saídas no destino informado. Use um destino local com acesso restrito para conservar os pacotes de teste.

Compare as medianas de três repetições por modo, mantendo a conta, a versão do PowerShell, os filtros, a unidade de destino e o intervalo. Os pontos de medição ficam nos scripts `Measure-*` e não fazem parte do fluxo normal de coleta. Os tempos de consulta incluem as fases internas mostradas no relatório, portanto não some tempo de consulta com descoberta, leitura de canais ou ordenação. No caso forense, as linhas de `Sources` vêm do histórico do pacote. Duração nula indica que o histórico não registrou tempo para aquela linha. As fases suplementares mostram tempos agregados para artefatos, navegador e fechamento. O pico de memória é acumulado no processo e deve ser comparado em processos novos sob a mesma sequência de execução.

## Coleta forense

Para verificar a cobertura de uma execução, compare o modo, o perfil e a plataforma com a [matriz de cobertura](matriz-de-cobertura.md). No Windows, execute `tools/Test-WindowsSecurityLogs.ps1` em Windows PowerShell 5.1 e PowerShell 7 para testar o parser do firewall e conferir a preservação de arquivos brutos por hash. Execute `tools/Test-WindowsSoftwareInventory.ps1` nos dois para testar softwares e mapeamentos SMB de um perfil offline sem alterar o hive de origem. Os testes usam dados sintéticos. A cobertura dos logs reais do BEST depende da instalação e configuração do agente na estação.

### Publicação, triagem e interrupção

Execute em Windows PowerShell 5.1 e PowerShell 7. Os dois primeiros testes usam dados controlados. O terceiro usa o canal System local em um intervalo fixo, exporta para um diretório temporário e publica apenas métricas e hashes de comparação.

```powershell
.\tools\Test-HarvestHistory.ps1
.\tools\Test-ForensicTriage.ps1
.\tools\Measure-ForensicCollection.ps1 -Depth Full
.\tools\Measure-ForensicCollection.ps1 -Depth Triage
```

O teste do histórico verifica a publicação atômica sob erro de I/O, o hash por artefato, um processo de teste encerrado após a primeira publicação e a tolerância a uma última linha truncada. O teste do orquestrador verifica o padrão Full, a ordem da triagem, o cancelamento cooperativo, as referências dos sinais e o esquema legado dos eventos. O benchmark checa os registros do EVTX, os hashes do ledger e do pacote e a equivalência dos totais do manifesto com os do terminal. Preserve o mesmo canal, intervalo e limite ao comparar os valores de `SelectionSha256`. [Linha de base e escopo](diagnostico.md)

Execute um perfil com `-MaxEvents 3`, confira os cinco diretórios do pacote e valide os hashes. Em um host sem acesso a todas as fontes, confira os detalhes das etapas parciais no manifesto. [Comandos e validação SHA-256](coleta-forense.md#conferir-os-hashes)

### Histórico final no terminal

Na coleta forense e na extração de eventos do Windows, confira a lista agrupada exibida ao final. **Completa** indica que a etapa terminou com sucesso. **Parcial** indica que a etapa preservou resultados e encontrou limitações. **Falhou** indica uma etapa que não pôde ser concluída. **Sem resultados** indica uma consulta que terminou sem itens no período. Compare os caminhos listados com os arquivos gravados e confira os motivos das falhas e dos resultados parciais. Na coleta forense, os caminhos são relativos à pasta do caso. A opção `-Silent` oculta a lista.

### Abertura da pasta no Ubuntu

Em uma sessão gráfica do Ubuntu 24.04, prepare uma pasta de teste com nome que inclua espaços. Execute uma extração curta com `sudo bash ./Iniciar-Ubuntu.sh --sem-instalar` e responda **S** à oferta de abrir o destino. Confira se o gerenciador de arquivos está na sessão do usuário e se o terminal ficou sem mensagens do aplicativo. Use **B** na pergunta sobre voltar ao menu para rever a oferta de abertura.

Teste também com root sem `SUDO_USER` ou sem sessão gráfica. Após **S**, confira se o terminal mostra o caminho absoluto. Para testar a confirmação de acesso, use um destino descartável de root com modo `0700` sob uma pasta acessível ao usuário. Pressione **Enter** e confira com `stat` se o proprietário continua sendo root. Repita com **S** e confira o proprietário do destino e de um arquivo dentro dele para verificar o alcance da alteração.

### Cobertura de serviços e configurações no Ubuntu

Na raiz do projeto, execute o teste com dados sintéticos e gere um pacote no Ubuntu 24.04. O teste verifica includes com links e ciclos no Nginx, filtragem de segredos nos logs, o teto de eventos e a leitura de origens APT. Para confirmar BEST, Nginx ou VPN em operação, execute a coleta em uma máquina em que o serviço já esteja instalado.

```bash
pwsh -NoProfile -File ./tools/Test-UbuntuCoverage.ps1
destino="$(mktemp -d)"
sudo bash ./Iniciar-Ubuntu.sh --sem-instalar -Depth Full -Profile Full \
  -CaseId VALIDACAO-UBUNTU -Examiner Validacao -Period Last24Hours \
  -MaxEvents 100 -OutputPath "$destino" -NoMenu
cd "$destino"/CASE-VALIDACAO-UBUNTU_*
sudo sha256sum -c 00_manifest/SHA256SUMS.txt
```

Confira os estados das fontes em `00_manifest/case.json` e os arquivos em `01_volatile`. Uma fonte sem registros, um arquivo inexistente e um erro de permissão devem ser avaliados junto das mensagens do manifesto. Para conferir a leitura pelo Traceback, compacte o conteúdo da pasta do caso em um ZIP e selecione **Importar do LogHarvest**. Veja **Cobertura** para os estados e **Inventário** para os dados disponíveis. [Fontes e perfis](coleta-forense.md#cobertura-adicional-no-ubuntu)

### Histórico de navegação

Em um perfil de navegador disponível para teste, use um intervalo que inclua uma visita conhecida e deixe outra de fora. Execute o perfil Acesso com `-Start` e `-End`. Confira `02_events/browser-history.csv`, `02_events/browser-history.json` e `BrowserVisitCount` no manifesto. Repita com `-MaxEvents 1` e verifique se cada perfil de navegador contribui com, no máximo, sua visita mais recente no intervalo. Confira os dois arquivos em `SHA256SUMS.txt`. [Cobertura e dependências](coleta-forense.md#histórico-de-navegação)

No Windows, execute `./tools/Test-BrowserSqliteFallback.ps1` nos dois PowerShells. O teste prepara uma base sintética, lê as visitas e os downloads de Chrome e Edge sem `sqlite3` no `PATH` e verifica o hash da base. Quando encontra o executável, também compara a saída dos dois leitores e verifica a recuperação de um valor confirmado no WAL sob bloqueio exclusivo.

Execute `./tools/Test-ActivityCacheSnapshot.ps1` para conferir que uma base estável e seus arquivos auxiliares são preservados juntos, e que um conjunto incompleto ou instável não é publicado.

### Downloads e arquivos forenses

Use downloads conhecidos dentro e fora do intervalo e compare `browser-downloads.csv`, `browser-downloads.json` e `BrowserDownloadCount`. Com `-MaxEvents 1`, cada perfil deve contribuir com até um download e uma visita. Se houver downloads da mesma URL no Firefox, confira que o destino do registro mais recente só aparece quando há anotação compatível. Abra `03_raw/artifacts/index.json` e confira o caminho de origem, o arquivo publicado e o critério temporal. Valide os hashes do pacote e os hashes de origem em `00_manifest/tool-info.json`.
