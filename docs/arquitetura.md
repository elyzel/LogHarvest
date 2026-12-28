# Arquitetura do LogHarvest

## Mapa do repositório

| Caminho | Responsabilidade |
| --- | --- |
| `Iniciar.bat` | Abre a interface do Windows com o PowerShell 5.1. |
| `WinLogExtractor.ps1` | Valida a linha de comando, conduz o menu e decide quais fontes serão extraídas. |
| `LogHarvest.ps1` | Valida a plataforma e recebe os parâmetros do caso forense. |
| `config/` | Catálogo de canais do Windows e planos forenses por plataforma. |
| `src/Common/` | Intervalos de tempo, permissões, destinos locais e diagnóstico. |
| `src/Terminal/` | Entrada, confirmação, apresentação e progresso dos menus. |
| `src/Windows/` | Carrega o catálogo, consulta os canais, normaliza eventos e produz os arquivos. |
| `src/Forensics/` | Orquestra as etapas do caso e escreve o manifesto, os dados normalizados e o relatório. |
| `src/Forensics/Providers/` | Coletores e formatos brutos específicos de Windows e Ubuntu. |
| `output/` | Destino padrão para exportações, pacotes e diagnósticos. Fica fora do controle de versão. |

## Extração de eventos

1. O ponto de entrada carrega o catálogo, deduplica as chaves solicitadas e reusa a verificação de disponibilidade de cada canal individual durante a operação.
2. `Extraction.psm1` coordena cada fonte e reúne os caminhos de saída e as falhas. `EventQuery.psm1` usa filtros nativos do Windows para intervalo, IDs e níveis. Canais analíticos e de depuração exigem leitura do mais antigo para o mais recente.
3. O resultado é ordenado por data e ID de registro em ordem decrescente. Em `All`, o limite é aplicado ao resultado agregado. Nas seleções individuais, o limite é aplicado por fonte.
4. `EventExport.psm1` publica arquivos completos usando um temporário no mesmo diretório e reserva um nome disponível na publicação. CSV e TXT recebem as linhas formatadas à medida que são escritas. A consulta mantém os registros normalizados em memória para ordenar, e o JSON serializa o conjunto como uma lista.
5. Para EVTX, a exportação usa `wevtutil` e confere os IDs dos registros no arquivo resultante antes de publicar.

A consulta do Windows captura os erros de leitura por canal e classifica pelo identificador nativo. `NoMatchingEventsFound` encerra apenas a leitura vazia daquele canal. A extração agregada preserva os registros de outros canais quando há erros reais e guarda o estado de cada canal consultado em `ExportHistory[].Channels` no resultado da função. Os avisos continuam no diagnóstico operacional. [Diagnóstico e evolução](diagnostico.md) · [Microsoft Learn — Get-WinEvent](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.diagnostics/get-winevent?view=powershell-5.1)

`-Quick` usa os mesmos filtros e a mesma ordenação. Durante a leitura, pula a renderização das descrições e do nome de exibição do nível, assim como a consulta às contas locais. O exportador inclui o identificador nativo do registro e usa a data em ISO 8601.

## Coleta forense e extensões

`Collection.psm1` carrega o plano e o provedor da plataforma. O plano seleciona inventários e fontes por perfil. O provedor coleta os eventos e preserva os artefatos brutos disponíveis. No Windows, ele reutiliza a consulta e a exportação nativas de `src/Windows/`. `CaseArtifacts.psm1` escreve os dados do caso e aplica as regras de triagem usadas no relatório. O manifesto acompanha o resultado de cada etapa e o fechamento inclui os hashes SHA-256.

No Windows, `WindowsSecurityLogs.psm1` descobre os provedores de endpoint e os arquivos de firewall. `FileArtifacts.psm1` preserva os arquivos disponíveis e registra seus caminhos no índice. O provedor Windows reutiliza `WindowsRegistrySnapshot.cs` para consultar cópias dos hives dos perfis desconectados, tanto para softwares instalados como para mapeamentos SMB. Os inventários estruturados entram em `01_volatile`; o Traceback usa o nome e os campos desses arquivos para classificar os itens. [Matriz de cobertura](matriz-de-cobertura.md)

Em `-Depth Triage`, os provedores oferecem inventários leves e o catálogo define a ordem das fontes. O orquestrador publica a saída bruta de cada fonte antes de consultar a próxima. `HarvestHistory.psm1` registra em JSONL apenas o resultado da unidade processada. Uma conclusão com arquivos é anexada após a publicação e a verificação. O fechamento relê o histórico para compor os totais do manifesto, do relatório e do terminal. Entre uma publicação e seu registro durável há uma janela curta. Se o processo cair nesse ponto, um arquivo pode estar presente sem confirmação no histórico. [Histórico incremental e verificação](coleta-forense.md#histórico-incremental-do-caso)

`BrowserHistory.psm1` usa `config/Forensic.Browsers.psd1` para localizar bases SQLite em perfis de navegador. Cada consulta aplica o intervalo UTC e o limite diretamente ao registro de visitas, usando as épocas de Chromium e Firefox. Os resultados seguem para o exportador de artefatos do caso e as falhas de cada base aparecem no manifesto. [Época do Chromium](https://chromium.googlesource.com/chromium/src/+/HEAD/base/time/time.h) · [Esquema Places do Firefox](https://wiki.mozilla.org/images/d/d5/Places.sqlite.schema3.pdf)

Para adicionar uma fonte ao menu do Windows, altere `config/LogCatalog.psd1`. Para ajustar um perfil forense, consulte o plano de `config/Forensic.Windows.psd1` ou `config/Forensic.Ubuntu.psd1` e o provedor correspondente. Para modificar filtros, ordenação ou formatos, verifique os exemplos de regressão. [Catálogo e formatos](extracao-windows.md#como-adicionar-um-log) · [Verificação local](verificacao.md)
