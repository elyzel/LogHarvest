# WinLogExtractor

Consulta os logs de eventos do Windows local e exporta o resultado em CSV, JSON, TXT, HTML ou EVTX.

## Pré-requisitos

- Windows com o serviço **Log de Eventos do Windows** em execução.
- Windows PowerShell 5.1 (`powershell.exe`) ou PowerShell 7+ (`pwsh.exe`).
- Uma pasta local gravável. O destino padrão é `output` ao lado do script.
- Sessão elevada para consultar as entradas de Segurança. A disponibilidade dos outros canais depende da configuração e das permissões do computador.

## Modo interativo

Na pasta do projeto, execute:

```powershell
.\WinLogExtractor.ps1
```

Pressione **Enter** na abertura do LogHarvest. A tela exibe o host, o sistema operacional, a versão do PowerShell e o nível de privilégio da sessão. A abertura, os menus e o progresso se alargam conforme o terminal, até 118 colunas nas molduras.

- **Extração Específica** permite marcar um ou mais canais. Use **↑/↓** para navegar, **Espaço** para marcar, **A** para marcar todos os disponíveis, **N** para limpar, **Enter** para confirmar e **B** para voltar. Os canais sem acesso aparecem em cinza com o motivo. Em terminais sem leitura direta de teclas, use os números da lista para marcar e desmarcar.
- **Extração Completa** consulta os canais ativos e reúne os eventos em um arquivo, com o canal de origem na coluna `LogName`.
- **Análise Forense** reúne as evidências e gera o pacote do caso.

Os menus de modo, período, formato e perfil forense usam as mesmas setas e Enter. Em um terminal sem leitura de teclas, selecione pelo número exibido. Escolha o período e o formato. Nos três modos, digite o caminho completo onde quer exportar ou pressione **Enter** para salvar em `output`. Revise o resumo e confirme com **S**. No período personalizado, informe as datas e horas locais em `dd/MM/yyyy HH:mm`. A extração específica gera um arquivo por fonte. O painel mostra a contagem de eventos, o tempo decorrido e as fontes concluídas, em andamento ou aguardando. O percentual da fonte atual fica em aberto quando o Windows não informa o total de eventos da consulta.

## Modo automático

```powershell
.\WinLogExtractor.ps1 -LogType System -Period Last24Hours -Format csv -NoMenu

.\WinLogExtractor.ps1 -LogType Application -Period Last7Days -Level Error,Warning `
    -Format json -MaxEvents 100 -OutputPath '.\output\Aplicação' -NoMenu -Silent

.\WinLogExtractor.ps1 -LogType System -Start ([datetime]'2026-01-10T08:00:00') `
    -End ([datetime]'2026-01-10T12:00:00') -Format html -NoMenu

.\WinLogExtractor.ps1 -LogType ServiceInstall -Period Last30Days -Format evtx -MaxEvents 25 -NoMenu
```

| Parâmetro | Uso |
| --- | --- |
| `-LogType` | Chave do catálogo ou lista, como `System,Application`. Use `All` sozinho para a consulta agregada. |
| `-Period` | `LastHour`, `Last6Hours`, `Last24Hours`, `Today`, `Yesterday`, `Last7Days`, `Last30Days`, `Last90Days` ou `Custom`. |
| `-Start`, `-End` | Datas locais do intervalo personalizado. Informe ambas com `-NoMenu`. A data final deve ser posterior ao início e não pode estar no futuro. |
| `-Level` | Lista de níveis: `Critical`, `Error`, `Warning`, `Information`, `Verbose`. Se omitido, inclui todos os níveis. |
| `-Format` | `csv`, `json`, `txt`, `html` ou `evtx`. O padrão com `-NoMenu` é CSV. EVTX gera um arquivo por fonte individual selecionada e fica indisponível com `All`. |
| `-OutputPath` | Pasta local de destino. Caminhos relativos partem da pasta atual. |
| `-MaxEvents` | Limite por fonte selecionada. Para `All`, é o limite total do arquivo agregado. Zero exporta todos os registros encontrados. |
| `-NoMenu` | Exige log e período e executa sem perguntas. |
| `-Ascii` | Usa molduras e indicadores de teclado em ASCII. |
| `-Silent` | Suprime progresso, avisos e mensagens de conclusão. Erros e perguntas do modo interativo continuam visíveis. |

`Today` começa à meia-noite local. `Yesterday` cobre todo o dia anterior, até o final do segundo 23:59:59. O modo automático retorna código `0` quando conclui a consulta, inclusive se ela estiver vazia, e `1` quando há erro de execução ou de parâmetros.

## Arquivos gerados

O arquivo segue o padrão `<LogType>_<yyyyMMdd-HHmm>_<hostname>.<ext>`. Se já existir, um sufixo como `_02` preserva as exportações anteriores. Uma consulta vazia exibe uma mensagem e não cria arquivo de eventos.

O CSV usa UTF-8 com BOM e ponto e vírgula, separador de lista de português do Brasil. Se o Excel usar outro separador, importe por **Dados > De Texto/CSV** e selecione UTF-8 e ponto e vírgula. TXT e HTML preservam as quebras de linha das mensagens. Os formatos de texto exibem datas em `dd/MM/yyyy HH:mm`. O EVTX mantém os registros nativos e pode ser aberto no Visualizador de Eventos ou lido com `Get-WinEvent -Path`.

O diagnóstico interno é gravado em `output\WinLogExtractor.log` junto ao script, mesmo quando as exportações vão para outra pasta. A resolução de SID usa as contas locais. Quando um SID não é resolvido, o valor original é exportado. A opção `All` pula canais vazios, desabilitados ou inacessíveis e inclui o nome do canal em `LogName`.

## Como adicionar um log

Adicione uma entrada à lista `Logs` em [config/LogCatalog.psd1](config/LogCatalog.psd1). A posição na lista define a ordem do menu.

```powershell
@{
    Key         = 'SystemWarningsTest'
    Nome        = 'Eventos 41 do Sistema'
    Descricao   = 'Eventos de reinicialização inesperada'
    LogName     = 'System'
    Ids         = @(41)
    RequerAdmin = $false
}
```

Use uma chave única em `Key` para chamar a entrada com `-LogType`. Use o nome completo do canal em `LogName`. `Ids` é opcional e restringe a consulta a esses IDs. Defina `RequerAdmin = $true` se o canal exigir elevação. Canais desabilitados ou inexistentes ficam em cinza no menu.

## Solução de problemas

- **ExecutionPolicy** — O iniciador `Abrir-WinLogExtractor.bat` aplica `-ExecutionPolicy Bypass` somente ao PowerShell que ele inicia. A mesma opção vale para o processo relançado como administrador. Políticas da organização têm precedência. Confira as políticas com `Get-ExecutionPolicy -List`.
- **Acesso negado** — Para selecionar Segurança na lista ou consultá-la com `-NoMenu`, abra o PowerShell como administrador. Outros canais podem ter permissões próprias.
- **Canal indisponível** — Confira se o canal existe e está habilitado no Visualizador de Eventos. Canais operacionais variam conforme a edição e os componentes instalados.
- **Nenhum evento** — Confira o intervalo e amplie-o ou ajuste o filtro de nível. A presença do canal no menu indica que está habilitado, ainda que esteja vazio.
- **Pasta sem permissão** — Informe uma pasta local gravável com `-OutputPath`. A ferramenta testa a gravação antes de ler os eventos.
- **EVTX incompleto** — Se o log mudou durante a operação e os registros divergem, o arquivo temporário é descartado. Execute a consulta outra vez.

O filtro nativo do EVTX segue a sintaxe XPath do Windows Event Log. [Microsoft Learn — Consumindo eventos](https://learn.microsoft.com/pt-br/windows/win32/wes/consuming-events)

## Como testar os critérios de aceite

1. **Menu ponta a ponta** — Execute `.\WinLogExtractor.ps1`, pressione Enter, escolha Extração Específica e marque Sistema e Aplicação. Confirme a seleção com Enter e escolha Últimas 24 horas e CSV. Confirme e confira a quantidade de eventos e a pasta de destino. Se o canal estiver sem atividade recente, amplie o período. Aceite voltar ao menu e digite `S` para sair.
2. **Modo automático** — Execute `.\WinLogExtractor.ps1 -LogType System -Period Last24Hours -Format csv -NoMenu`. Confira o arquivo em `output` e o código `$LASTEXITCODE`.
3. **Período vazio** — Execute `.\WinLogExtractor.ps1 -LogType System -Start ([datetime]'2000-01-01T00:00:00') -End ([datetime]'2000-01-01T00:01:00') -NoMenu`. Em uma máquina sem registros desse intervalo, espere a mensagem de consulta vazia e código `0`.
4. **Entradas inválidas** — Digite `X` no menu. Selecione Extração Específica e confirme sem marcar um log. Marque um canal disponível e escolha o período Personalizado e informe uma data malformada. Em seguida, informe duas datas passadas com o fim anterior ao início. Em cada caso, o programa deve informar o problema e permitir a correção.
5. **CSV no Excel** — Exporte um evento que contenha acentos. Abra o arquivo no Excel e confira as colunas e os caracteres. Se precisar selecionar o delimitador na importação, use ponto e vírgula.
6. **PowerShell 5.1 e 7+** — Abra cada edição, confira `$PSVersionTable.PSVersion` e repita os testes 1 e 2. Para conferir EVTX, exporte Sistema com `-Format evtx -MaxEvents 3` e leia o arquivo com `Get-WinEvent -Path`. Com pelo menos três eventos no intervalo, o arquivo deve conter exatamente três registros.
7. **Catálogo dinâmico** — Adicione a entrada de exemplo ao catálogo. Abra a lista de Extração Específica e confira que o item apareceu na posição esperada. Você também pode selecioná-lo com `-LogType SystemWarningsTest`. Remova a entrada de teste ao terminar.

## Análise Forense

No Windows, abra `Abrir-WinLogExtractor.bat` e pressione Enter e selecione **Análise Forense** no menu de modos. No Ubuntu, abra um terminal na pasta do projeto com PowerShell 7 instalado e execute `pwsh -NoProfile -File ./LogHarvest.ps1`. A coleta ocorre no computador onde o processo é executado.

Escolha o perfil, informe um nome como **Caso 123**, o examinador, o período e o caminho completo de exportação. Pressione Enter no destino para usar `output`. O manifesto e o relatório mantêm o nome original, e o nome da pasta usa uma versão adequada ao sistema de arquivos. **Completo** combina os perfis. **Acesso e autenticação** prioriza sessões, contas e logs de acesso. **Persistência e execução** prioriza processos, serviços, tarefas, registros de execução e mecanismos de inicialização. Se o sistema restringir alguma fonte, o manifesto registra a coleta como parcial e indica o que faltou.

```powershell
.\LogHarvest.ps1 -Platform Windows -Mode Forensic -Profile Access -CaseName 'Caso 123' -Examiner 'Ana' -Period Last7Days -NoMenu
```

```bash
pwsh -NoProfile -File ./LogHarvest.ps1 -Platform Ubuntu -Mode Forensic -Profile Persistence -CaseId INC-002 -Examiner Ana -Period Last7Days -OutputPath ./output -NoMenu
```

No Windows, use um terminal elevado quando precisar incluir Segurança. No Ubuntu, as permissões de leitura de `journalctl`, `/var/log`, crontabs e `lastb` variam. Rode com uma conta autorizada a ler as evidências. `-MaxEvents` limita os eventos normalizados **por fonte** e os EVTX correspondentes. O journal bruto usa o período inteiro e as rotinas do Ubuntu preservam arquivos de texto e rotações inteiros, que podem conter registros fora do período. O inventário do sistema retrata o momento da coleta.

| Diretório do caso | Conteúdo |
| --- | --- |
| `00_manifest` | `case.json`, `tool-info.json`, `collection.log` e `SHA256SUMS.txt`. |
| `01_volatile` | Inventários locais, com horário UTC de captura. |
| `02_events` | Eventos normalizados em CSV e JSON, com horários UTC e local. |
| `03_raw` | EVTX por fonte no Windows. Journal export, logs de texto e registros `last`/`lastb` quando disponíveis no Ubuntu. |
| `04_report` | Linha do tempo ordenada por UTC e relatório HTML com sinais para revisão humana. |

O plano usa como referência os inventários e as fontes dos scripts de coleta de incidente de Windows 10/11 e Ubuntu 24.04. Os catálogos ficam em `config/Forensic.Windows.psd1` e `config/Forensic.Ubuntu.psd1`. A coleta preserva impressões digitais de chaves SSH quando disponíveis. O pacote pode conter dados pessoais e conteúdo sensível dos próprios logs. Guarde-o em um destino com acesso restrito, de preferência em um volume dedicado ao caso.

A ferramenta apoia investigações. A coleta em um sistema em execução não substitui uma imagem ou ferramenta forense certificada, e os hashes não garantem validade legal.

### Conferir os hashes

No Windows, abra o PowerShell dentro da pasta do caso e execute:

```powershell
Get-Content -LiteralPath './00_manifest/SHA256SUMS.txt' -Encoding UTF8 | ForEach-Object {
    $expected, $file = $_ -split '  ', 2
    $actual = (Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash
    if ($actual -ne $expected) { throw "Hash divergente para $file" }
    "$file OK"
}
```

No Ubuntu, dentro da pasta do caso, execute:

```bash
sha256sum -c 00_manifest/SHA256SUMS.txt
```

Para testar o modo forense com pouco volume, use um período recente e acrescente `-MaxEvents 3` ao exemplo automático. Confira as cinco pastas, as ocorrências registradas em `case.json`, a ordem UTC na linha do tempo e os hashes. No Windows, abra um EVTX gerado com `Get-WinEvent -Path`. No Ubuntu, repita numa máquina com logs de texto rotacionados para conferir a coleta de fallback.
