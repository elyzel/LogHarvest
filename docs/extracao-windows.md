# Extração de logs do Windows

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
- **Extração Rápida** usa o mesmo seletor de canais e prepara um CSV de metadados da última hora por fonte. Confirme o destino e execute.
- **Extração Completa** consulta os canais ativos e reúne os eventos em um arquivo, com o canal de origem na coluna `LogName`.
- **Análise Forense** reúne as evidências e gera o pacote do caso.
- **Triagem Forense** gera um pacote com inventários voláteis e eventos prioritários. Consulte o escopo de cada opção. [Matriz de cobertura](matriz-de-cobertura.md)

Os menus de modo, período, formato e perfil forense usam as mesmas setas e Enter. Em um terminal sem leitura de teclas, selecione pelo número exibido. Digite o caminho de exportação ou pressione **Enter** para usar `output`. Revise o resumo e confirme com **S**. No período personalizado, informe as datas e horas locais em `dd/MM/yyyy HH:mm`. O painel acompanha a contagem, o tempo e as fontes processadas.

Use **[B] Voltar** para revisar a etapa anterior. No período personalizado, a data final volta para a inicial, e a inicial volta para a escolha do período. Durante a extração em um console interativo, **B** interrompe a operação no próximo ponto seguro, preserva os arquivos publicados e retorna à confirmação.

Após o resultado, o programa oferece abrir a pasta quando há arquivos e pergunta **Voltar ao menu inicial?**. Responda **S** para escolher outro modo, **N** para encerrar ou **B** para voltar à pergunta anterior. Em `-NoMenu`, a execução termina ao concluir a exportação.

## Modo automático

```powershell
.\WinLogExtractor.ps1 -ListLogs

.\WinLogExtractor.ps1 -LogType System,Application -Quick -MaxEvents 1000 -NoMenu

.\WinLogExtractor.ps1 -LogType System -Period Last24Hours -Format csv -NoMenu

.\WinLogExtractor.ps1 -LogType Application -Period Last7Days -Level Error,Warning `
    -Format json -MaxEvents 100 -OutputPath '.\output\Aplicação' -NoMenu -Silent

.\WinLogExtractor.ps1 -LogType System -Start ([datetime]'2026-01-10T08:00:00') `
    -End ([datetime]'2026-01-10T12:00:00') -Format txt -NoMenu

.\WinLogExtractor.ps1 -LogType ServiceInstall -Period Last30Days -Format evtx -MaxEvents 25 -NoMenu
```

| Parâmetro | Uso |
| --- | --- |
| `-LogType` | Chave do catálogo ou lista, como `System,Application`. Use `All` sozinho para a consulta agregada. |
| `-Period` | `LastHour`, `Last6Hours`, `Last24Hours`, `Today`, `Yesterday`, `Last7Days`, `Last30Days`, `Last90Days` ou `Custom`. |
| `-Start`, `-End` | Datas locais do intervalo personalizado. Informe ambas com `-NoMenu`. A data final deve ser posterior ao início e não pode estar no futuro. |
| `-Level` | Lista de níveis: `Critical`, `Error`, `Warning`, `Information`, `Verbose`. Se omitido, inclui todos os níveis. |
| `-Format` | `csv`, `json`, `txt` ou `evtx`. O padrão com `-NoMenu` é CSV. EVTX gera um arquivo por fonte individual selecionada e fica indisponível com `All`. |
| `-OutputPath` | Pasta local de destino. Caminhos relativos partem da pasta atual. |
| `-MaxEvents` | Limite por fonte selecionada. Para `All`, é o limite total do arquivo agregado. Zero exporta todos os registros encontrados. |
| `-Quick` | Exporta metadados em CSV, JSON ou TXT. Usa `LastHour` quando o período é omitido. |
| `-ListLogs` | Lista as chaves, os canais e a indicação de privilégio do catálogo. |
| `-NoMenu` | Executa sem perguntas. Exige `-LogType` e período, com a exceção do período padrão de `-Quick`. |
| `-Ascii` | Usa molduras e indicadores de teclado em ASCII. |
| `-Silent` | Suprime progresso, avisos e mensagens de conclusão. Erros e perguntas do modo interativo continuam visíveis. |

`Today` começa à meia-noite local. `Yesterday` cobre todo o dia anterior, até o final do segundo 23:59:59. O modo automático retorna código `0` quando conclui a consulta, inclusive se ela estiver vazia, e `1` quando há erro de execução ou de parâmetros.

## Escolha do formato e volume

A saída rápida contém `TimeCreated`, `Id`, `Level`, `ProviderName`, `LogName`, `MachineName`, `UserId` e `RecordId`. A data usa ISO 8601 e `UserId` contém o SID retornado pelo Windows. Para obter a descrição renderizada e o nome de exibição do nível, use a exportação detalhada. Para preservar o registro original, exporte uma fonte individual em EVTX.

Selecione os canais e o intervalo da investigação. Para obter uma amostra, defina `-MaxEvents`. O Windows aplica o filtro de data, nível e ID na leitura. Consultas com `All` percorrem os canais disponíveis para determinar o resultado agregado.

## Arquivos gerados

O arquivo segue o padrão `<LogType>_<yyyyMMdd-HHmm>_<hostname>.<ext>`. A extração rápida acrescenta `_metadados` ao nome. Se o arquivo já existir, um sufixo como `_02` preserva as exportações anteriores. Uma consulta vazia exibe uma mensagem e não cria arquivo de eventos.

O CSV usa UTF-8 com BOM e ponto e vírgula, separador de lista de português do Brasil. Se o Excel usar outro separador, importe por **Dados > De Texto/CSV** e selecione UTF-8 e ponto e vírgula. TXT preserva as quebras de linha das mensagens. A exportação detalhada em texto usa datas em `dd/MM/yyyy HH:mm`. O EVTX mantém os registros nativos e pode ser aberto no Visualizador de Eventos ou lido com `Get-WinEvent -Path`.

O diagnóstico interno é gravado em `output\WinLogExtractor.log` junto ao script, mesmo quando as exportações vão para outra pasta. A resolução de SID usa as contas locais. Quando um SID não é resolvido, o valor original é exportado. A opção `All` pula canais vazios, desabilitados ou inacessíveis e inclui o nome do canal em `LogName`.

Um canal sem eventos no período permite que `All` continue nos demais. Se houver uma restrição e pelo menos um canal tiver sido consultado, o resultado agregado pode ser **Parcial** mesmo quando nenhuma linha foi publicada. Consulte os avisos para saber quais canais ficaram indisponíveis.

## Como adicionar um log

Adicione uma entrada à lista `Logs` em [config/LogCatalog.psd1](../config/LogCatalog.psd1). A posição na lista define a ordem do menu.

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

- **ExecutionPolicy** — O iniciador `Iniciar.bat` aplica `-ExecutionPolicy Bypass` somente ao PowerShell que ele inicia. A mesma opção vale para o processo relançado como administrador. Políticas da organização têm precedência. Confira as políticas com `Get-ExecutionPolicy -List`.
- **Acesso negado** — Para selecionar Segurança na lista ou consultá-la com `-NoMenu`, abra o PowerShell como administrador. Outros canais podem ter permissões próprias.
- **Canal indisponível** — Confira se o canal existe e está habilitado no Visualizador de Eventos. Canais operacionais variam conforme a edição e os componentes instalados.
- **Nenhum evento** — Confira o intervalo e amplie-o ou ajuste o filtro de nível. A presença do canal no menu indica que está habilitado, ainda que esteja vazio.
- **Pasta sem permissão** — Informe uma pasta local gravável com `-OutputPath`. A ferramenta testa a gravação antes de ler os eventos.
- **EVTX incompleto** — Se o log mudou durante a operação e os registros divergem, o arquivo temporário é descartado. Execute a consulta outra vez.

O filtro nativo do EVTX segue a sintaxe XPath do Windows Event Log. [Microsoft Learn — Consumindo eventos](https://learn.microsoft.com/pt-br/windows/win32/wes/consuming-events)
