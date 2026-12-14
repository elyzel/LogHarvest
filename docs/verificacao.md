# Verificação local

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

## Coleta forense

Execute um perfil com `-MaxEvents 3`, confira os cinco diretórios do pacote e valide os hashes. Em um host sem acesso a todas as fontes, confira os detalhes das etapas parciais no manifesto. [Comandos e validação SHA-256](coleta-forense.md#conferir-os-hashes)

### Histórico final no terminal

Na coleta forense e na extração de eventos do Windows, confira a lista agrupada exibida ao final. **Completa** indica que a etapa terminou com sucesso. **Parcial** indica que a etapa preservou resultados e encontrou limitações. **Falhou** indica uma etapa que não pôde ser concluída. **Sem resultados** indica uma consulta que terminou sem itens no período. Compare os caminhos listados com os arquivos gravados e confira os motivos das falhas e dos resultados parciais. Na coleta forense, os caminhos são relativos à pasta do caso. A opção `-Silent` oculta a lista.

### Histórico de navegação

Em um perfil de navegador disponível para teste, use um intervalo que inclua uma visita conhecida e deixe outra de fora. Execute o perfil Acesso com `-Start` e `-End`. Confira `02_events/browser-history.csv`, `02_events/browser-history.json` e `BrowserVisitCount` no manifesto. Repita com `-MaxEvents 1` e verifique se cada perfil de navegador contribui com, no máximo, sua visita mais recente no intervalo. Confira os dois arquivos em `SHA256SUMS.txt` e o link no relatório HTML. [Cobertura e dependências](coleta-forense.md#histórico-de-navegação)

### Downloads e arquivos forenses

Use downloads conhecidos dentro e fora do intervalo e compare `browser-downloads.csv`, `browser-downloads.json` e `BrowserDownloadCount`. Com `-MaxEvents 1`, cada perfil deve contribuir com até um download e uma visita. Se houver downloads da mesma URL no Firefox, confira que o destino do registro mais recente só aparece quando há anotação compatível. Abra `03_raw/artifacts/index.json` e confira o caminho de origem, o arquivo publicado e o critério temporal. Valide os hashes do pacote e os hashes de origem em `00_manifest/tool-info.json`.
