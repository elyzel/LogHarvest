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

Selecione o log, o período e o formato pelos números exibidos. Digite `S` para sair de um menu. Revise o resumo e confirme com `S`. Após a extração, você pode abrir a pasta de destino e iniciar uma nova consulta. Para o período personalizado, informe as datas e horas locais em `dd/MM/yyyy HH:mm`.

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
| `-LogType` | Chave do catálogo. Exemplos: `System`, `Application`, `Security`, `PowerShell` e `All`. |
| `-Period` | `LastHour`, `Last6Hours`, `Last24Hours`, `Today`, `Yesterday`, `Last7Days`, `Last30Days`, `Last90Days` ou `Custom`. |
| `-Start`, `-End` | Datas locais do intervalo personalizado. Informe ambas com `-NoMenu`. A data final deve ser posterior ao início e não pode estar no futuro. |
| `-Level` | Lista de níveis: `Critical`, `Error`, `Warning`, `Information`, `Verbose`. Se omitido, inclui todos os níveis. |
| `-Format` | `csv`, `json`, `txt`, `html` ou `evtx`. O padrão com `-NoMenu` é CSV. EVTX exige um único canal. |
| `-OutputPath` | Pasta local de destino. Caminhos relativos partem da pasta atual. |
| `-MaxEvents` | Limite total de eventos, inclusive para `All`. Zero exporta todos os registros encontrados. |
| `-NoMenu` | Exige log e período e executa sem perguntas. |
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

- **ExecutionPolicy** — Em um terminal autorizado a rodar scripts locais, use `Set-ExecutionPolicy -Scope Process RemoteSigned` para a sessão atual. Políticas da organização têm precedência. Confira as políticas com `Get-ExecutionPolicy -List`.
- **Acesso negado** — Para Segurança, aceite a oferta de elevação no menu ou, com `-NoMenu`, rode o comando em um PowerShell aberto como administrador. Outros canais podem ter permissões próprias.
- **Canal indisponível** — Confira se o canal existe e está habilitado no Visualizador de Eventos. Canais operacionais variam conforme a edição e os componentes instalados.
- **Nenhum evento** — Confira o intervalo e amplie-o ou ajuste o filtro de nível. A presença do canal no menu indica que está habilitado, ainda que esteja vazio.
- **Pasta sem permissão** — Informe uma pasta local gravável com `-OutputPath`. A ferramenta testa a gravação antes de ler os eventos.
- **EVTX incompleto** — Se o log mudou durante a operação e os registros divergem, o arquivo temporário é descartado. Execute a consulta outra vez.

O filtro nativo do EVTX segue a sintaxe XPath do Windows Event Log. [Microsoft Learn — Consumindo eventos](https://learn.microsoft.com/pt-br/windows/win32/wes/consuming-events)

## Como testar os critérios de aceite

1. **Menu ponta a ponta** — Execute `.\WinLogExtractor.ps1`, escolha Sistema, Últimas 24 horas e CSV. Confirme e confira a quantidade de eventos e a pasta de destino. Se o canal estiver sem atividade recente, amplie o período. Aceite voltar ao menu e digite `S` para sair.
2. **Modo automático** — Execute `.\WinLogExtractor.ps1 -LogType System -Period Last24Hours -Format csv -NoMenu`. Confira o arquivo em `output` e o código `$LASTEXITCODE`.
3. **Período vazio** — Execute `.\WinLogExtractor.ps1 -LogType System -Start ([datetime]'2000-01-01T00:00:00') -End ([datetime]'2000-01-01T00:01:00') -NoMenu`. Em uma máquina sem registros desse intervalo, espere a mensagem de consulta vazia e código `0`.
4. **Entradas inválidas** — Digite `X` no menu. Escolha o período Personalizado e informe uma data malformada. Em seguida, informe duas datas passadas com o fim anterior ao início. Em cada caso, o programa deve informar o problema e permitir a correção.
5. **CSV no Excel** — Exporte um evento que contenha acentos. Abra o arquivo no Excel e confira as colunas e os caracteres. Se precisar selecionar o delimitador na importação, use ponto e vírgula.
6. **PowerShell 5.1 e 7+** — Abra cada edição, confira `$PSVersionTable.PSVersion` e repita os testes 1 e 2. Para conferir EVTX, exporte Sistema com `-Format evtx -MaxEvents 3` e leia o arquivo com `Get-WinEvent -Path`. Com pelo menos três eventos no intervalo, o arquivo deve conter exatamente três registros.
7. **Catálogo dinâmico** — Adicione a entrada de exemplo ao catálogo. Abra o menu e confira que o item apareceu na posição esperada. Você também pode selecioná-lo com `-LogType SystemWarningsTest`. Remova a entrada de teste ao terminar.
