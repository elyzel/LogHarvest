# Análise forense

No Windows, abra `Iniciar-Windows.bat`. No Ubuntu, execute `bash ./Iniciar-Ubuntu.sh` na pasta do projeto. Nos dois menus, selecione **Análise Forense** para abrir a coleta de evidências. A coleta ocorre no ambiente em que o processo é executado.

Use a matriz para distinguir o que muda entre plataforma, modo e perfil, e para localizar os resultados no Traceback. [Matriz de cobertura](matriz-de-cobertura.md)

Escolha o perfil, informe um nome como **Caso 123**, o examinador, o período e o caminho completo de exportação. Pressione Enter no destino para usar `output`. O manifesto e o relatório mantêm o nome original, e o nome da pasta usa uma versão adequada ao sistema de arquivos. **Completo** combina os perfis. **Acesso e autenticação** prioriza sessões, contas e logs de acesso. **Persistência e execução** prioriza processos, serviços, tarefas, registros de execução e mecanismos de inicialização. Se o sistema restringir alguma fonte, o manifesto registra a coleta como parcial e indica o que faltou.

Use **[B] Voltar** nos campos, nas escolhas e na confirmação. Em um console interativo, **B** durante a coleta retorna à confirmação no próximo ponto seguro. O caso interrompido fica no destino, com estado `Cancelado` e os hashes dos arquivos gravados. Após concluir, o programa oferece abrir a pasta do caso e pergunta se deseja voltar ao menu inicial. A resposta **S** volta ao menu de modos quando a coleta foi iniciada por `Iniciar.bat`, ou ao menu de perfis quando foi iniciada diretamente com `LogHarvest.ps1`.

No Ubuntu, ao concluir uma extração ou um caso como root, o programa tenta abrir o destino na sessão gráfica da conta que chamou `sudo`. Se a sessão estiver indisponível ou a abertura falhar, o terminal mostra o caminho completo. Quando a conta pode atravessar a pasta pai, mas a leitura do destino exige ser dono de uma pasta de root, o programa pode oferecer transferir a propriedade apenas dessa pasta. Pressionar **Enter** mantém a propriedade. A transferência depende de **S** e se aplica apenas ao diretório de destino, sem efeito recursivo.

```powershell
.\LogHarvest.ps1 -Platform Windows -Mode Forensic -Profile Access -CaseName 'Caso 123' -Examiner 'Ana' -Period Last7Days -NoMenu
```

```bash
bash ./Iniciar-Ubuntu.sh -Profile Persistence -CaseId INC-002 -Examiner Ana -Period Last7Days -OutputPath ./output -NoMenu
```

No Windows, os três perfis incluem fontes do canal Segurança. Use um terminal elevado quando o canal estiver restrito. No Ubuntu, as permissões de leitura de `journalctl`, `/var/log`, crontabs e `lastb` variam. Rode com uma conta autorizada a ler as evidências. `-MaxEvents` limita os eventos normalizados **por fonte**, os EVTX correspondentes e as visitas **por perfil de navegador**. O journal bruto usa o período inteiro e as rotinas do Ubuntu preservam arquivos de texto e rotações inteiros, que podem conter registros fora do período. O inventário do sistema retrata o momento da coleta.

Quando o CIM falha, o coletor do Windows tenta APIs locais alternativas para conexões TCP, rede, serviços, usuários e grupos locais e informações do sistema. O inventário JSON registra `Method` e `PrimaryError` quando usa uma alternativa. Se algum dado continuar inacessível, o manifesto registra a falha ou a limitação. O estado `Vazio` indica que a leitura ocorreu e retornou zero resultados. `Ignorado` identifica um canal opcional ausente, como o Sysmon quando seu canal não existe, ou um EVTX que depende de uma consulta que falhou.

Na coleta completa do Windows com o perfil Completo ou Acesso, `01_volatile/grupos-locais.json` inclui os membros diretos de cada grupo local com nome, SID, tipo e origem quando disponíveis. O estado da leitura de membros fica em `MembershipStatus`. Uma falha em um grupo permite continuar a coleta dos demais.

No Windows, a consulta vazia de um canal habilitado é registrada como `Vazio`, e o EVTX correspondente fica sem registros para exportação. Canais opcionais desabilitados ou ausentes aparecem como `Ignorado`. Falhas de acesso e indisponibilidade de canais obrigatórios continuam registradas como falhas.

| Diretório do caso | Conteúdo |
| --- | --- |
| `00_manifest` | `case.json`, `tool-info.json`, `collection.log` e `SHA256SUMS.txt`. No Windows, inclui `log-coverage.json` com estado e retenção dos canais consultados. |
| `01_volatile` | Inventários locais, com horário UTC de captura. |
| `02_events` | Eventos normalizados em CSV e JSON. Completo e Acesso incluem arquivos `browser-history` e `browser-downloads` nos dois formatos, além de `browser-context.json`. |
| `03_raw` | EVTX no Windows. Journal, logs de texto e registros `last`/`lastb` no Ubuntu. O subdiretório `artifacts` guarda arquivos adicionais e `index.json` com origem e critério temporal. |
| `04_report` | Linha do tempo ordenada por UTC em CSV e indicadores para revisão humana em JSON. |

O plano usa como referência os inventários e as fontes dos scripts de coleta de incidente de Windows 10/11 e Ubuntu 24.04. Os catálogos ficam em `config/Forensic.Windows.psd1` e `config/Forensic.Ubuntu.psd1`. A coleta preserva impressões digitais de chaves SSH quando disponíveis. O pacote pode conter dados pessoais e conteúdo sensível dos próprios logs. Guarde-o em um destino com acesso restrito, de preferência em um volume dedicado ao caso.

A ferramenta apoia investigações. A coleta em um sistema em execução não substitui uma imagem ou ferramenta forense certificada, e os hashes não garantem validade legal.

## Triagem por prioridade

`-Depth Full` é o padrão e mantém a seleção anterior de fontes. Use `-Depth Triage` na linha de comando ou **Triagem Forense** no menu Windows para capturar inventários voláteis e fontes prioritárias. O parâmetro `-Profile` ainda determina o escopo de interesse. O intervalo e `-MaxEvents` continuam respeitando o contrato de cada formato.

```powershell
.\LogHarvest.ps1 -Depth Triage -Profile Full -CaseId INC-001 -Examiner Ana -Period Last6Hours -NoMenu
```

| Camada | Conteúdo |
| --- | --- |
| **0**, inventário | Conexões, processos, sessões, rede, serviços e tarefas presentes no plano da plataforma. Na triagem Windows, o inventário de processos preserva os campos disponíveis de PID, criação, caminho e linha de comando. Módulos, assinaturas e hashes de executáveis ficam no inventário completo. |
| **1**, eventos prioritários | O catálogo ordena fontes por prioridade. A triagem consulta cada fonte e publica seus arquivos brutos antes de consultar a seguinte. No Windows, aplica filtros nativos e evita renderizar descrições. Arquivos EVTX continuam validados pelo conjunto de IDs. No Ubuntu, inclui o journal estruturado e preserva os arquivos de login configurados quando disponíveis. |
| **2**, coleta completa | A profundidade Full usa o comportamento anterior de seleção, enriquecimento, navegação e artefatos forenses. |

Os novos IDs e canais de triagem são exclusivos dessa profundidade. A disponibilidade depende dos canais habilitados, da auditoria e do acesso. O catálogo guarda camada, prioridade e motivo. [Catálogo Windows](../config/Forensic.Windows.psd1) · [Catálogo Ubuntu](../config/Forensic.Ubuntu.psd1)

`02_events/triage-signals.json` separa os sinais dos eventos originais. As referências usam canal, ID e `RecordId` do Windows. No Ubuntu, usam o cursor do journal ou o número da linha de um arquivo de fallback. Os sinais incluem limpeza de logs, criação de serviços e tarefas, alterações de grupo, marcadores em `ScriptBlock`, autenticação RDP e mudanças na proteção do Defender. A correlação de falhas seguidas de êxito cita os registros associados. São observações para revisão humana. Classificar uma origem de RDP ou WinRM como incomum depende de uma linha de base que a ferramenta ainda não calcula. [Microsoft Learn — eventos do Defender](https://learn.microsoft.com/defender-endpoint/troubleshoot-microsoft-defender-antivirus)

## Histórico incremental do caso

`00_manifest/harvest-history.jsonl` é gravado por um único escritor. Cada linha tem sequência monotônica, ID da execução, UTC, fase, fonte, estado, motivo sanitizado, código aplicável, método, critério temporal, janela, contagem, duração medida, validação, limites e a lista de caminhos relativos, tamanhos e hashes SHA-256. Campos podem ficar vazios quando a etapa não fornece a informação. Os totais do terminal e do manifesto vêm desse histórico. O `collection.log` continua guardando os detalhes das fontes.

| Estado | Significado no histórico |
| --- | --- |
| `Completa` | A saída foi publicada e recebeu a validação aplicável. Para EVTX, os IDs foram conferidos antes da publicação. |
| `Vazio` | A consulta terminou sem registros. Arquivos de esquema vazios podem aparecer nesse estado. |
| `Ignorado` | Fonte ou etapa dependente indisponível, com motivo. |
| `Parcial` | A etapa tem cobertura incompleta, inclusive quando uma exportação vazia reflete falha de aquisição. |
| `Falhou` | A fonte ou etapa não pôde ser concluída. |
| `Cancelado` | Cancelamento cooperativo registrado. |

Cada linha é anexada e descarregada imediatamente. O cancelamento cooperativo fecha o pacote e permite conferir os hashes. Após uma queda abrupta, trate o caso como **não finalizado** e confira apenas as linhas completas e seus artefatos. Uma última linha sem terminador é descartada pelo leitor do LogHarvest e sinalizada em `Truncated`. Um JSON inválido anterior ou uma sequência irregular resultam em erro. O manifesto, o próprio histórico e os indicadores em JSON são abrangidos pelo SHA-256 do fechamento. Não há assinatura ou encadeamento de linhas.

```powershell
Import-Module ./src/Forensics/HarvestHistory.psm1
$history = Read-HarvestHistory ./output/CASE-EXEMPLO/00_manifest/harvest-history.jsonl
$history.Truncated
$history.Records | Where-Object status -eq 'Completa' | Select-Object seq, sourceKey, outputFiles
```

```bash
while IFS= read -r line; do printf '%s\n' "$line"; done < 00_manifest/harvest-history.jsonl |
  jq 'select(.status == "Completa") | {seq, sourceKey, outputFiles}'
```

## Histórico de navegação

O histórico integra os perfis **Completo** e **Acesso e autenticação**. A coleta usa o executável local `sqlite3` quando está no `PATH`, com suporte às opções `-readonly`, `-json` e `-safe`. No Windows, se o executável estiver ausente, Chrome, Edge e os demais navegadores Chromium do catálogo usam a biblioteca `winsqlite3.dll` do próprio sistema em modo somente leitura. Esse caminho funciona no Windows 10 versão 1803 ou posterior e no Windows 11, sem instalar um executável ou editar o `PATH`. No Ubuntu e para o Firefox, a coleta continua usando `sqlite3`. O manifesto registra bases encontradas que não puderam ser lidas. [Microsoft — APIs SQLite do Windows](https://learn.microsoft.com/en-us/uwp/win32-and-com/win32-extension-apis#apis-from-winsqlite3dll)

| Plataforma | Navegadores e locais pesquisados |
| --- | --- |
| Windows | Chrome, Edge, Firefox, Chromium, Brave, Vivaldi, Opera e Opera GX em diretórios padrão de `AppData`. A busca usa a lista de perfis do Windows e as pastas da conta atual. |
| Ubuntu | Chrome, Edge, Firefox, Chromium, Brave, Vivaldi e Opera em diretórios padrão dos usuários locais. Inclui os caminhos listados de Firefox e Chromium em Snap e Flatpak, além de `XDG_CONFIG_HOME` da conta atual quando definido. |

A lista de caminhos fica em [config/Forensic.Browsers.psd1](../config/Forensic.Browsers.psd1). A busca cobre bases acessíveis nos diretórios do catálogo, incluindo perfis adicionais sob esses diretórios. Instalações portáteis, caminhos personalizados fora do catálogo e navegadores com outros formatos ficam fora da cobertura. [Localização dos perfis Chromium](https://chromium.googlesource.com/chromium/src/+/HEAD/docs/user_data_dir.md)

Cada linha representa uma visita persistida e contém data em UTC, navegador, diretório do usuário, perfil, caminho da base, ID da visita, URL e título armazenado. O SQLite aplica o início e o fim inclusivos ao horário da visita. Se `-MaxEvents` for positivo, ficam as visitas mais recentes de cada base no intervalo. Os arquivos são ordenados por horário UTC e incluídos em `SHA256SUMS.txt`. O relatório e o manifesto mostram a contagem de visitas separada da contagem dos eventos do sistema.

As visitas e os downloads podem incluir registros visíveis no WAL quando o SQLite consegue ler a base aberta. Os resultados dependem do histórico que o perfil ainda conserva, inclusive dados sincronizados quando gravados localmente. URLs, termos e caminhos podem conter dados pessoais. [SQLite em modo WAL](https://www.sqlite.org/wal.html)

### Downloads e contexto do navegador

No Windows, quando o SQLite retorna bloqueio, o coletor tenta ler uma cópia temporária da base com o WAL ou journal presente. A cópia só é consultada se os hashes dos arquivos coincidirem com os da origem antes e depois da transferência. O histórico da coleta registra o uso da cópia. Se a base continuar indisponível, os arquivos de exportação podem conter zero linhas com estado **Parcial** e o detalhe da cobertura. [SQLite — WAL](https://sqlite.org/wal.html)

- **Chromium, Chrome, Edge, Brave, Vivaldi, Opera e Opera GX**. Registra início, término disponível, URL inicial e final da cadeia de redirecionamentos, destino, estado nativo e tamanhos disponíveis. [Esquema de downloads do Chromium](https://chromium.googlesource.com/chromium/src/+/refs/heads/main/components/history/core/browser/download_database.cc)
- **Firefox**. Registra as visitas de download do Places. Usa as anotações de destino e metadados quando compatíveis com o registro mais recente da URL. Os campos ficam vazios para registros anteriores ou sem anotação atribuível. [Implementação do histórico de downloads do Firefox](https://raw.githubusercontent.com/mozilla/gecko-dev/master/toolkit/components/downloads/DownloadHistory.sys.mjs)
- **Período e limite**. O início do download deve estar no intervalo inclusivo, em UTC. O término é um campo descritivo e pode cair depois do fim selecionado. `-MaxEvents` limita separadamente os downloads e as visitas mais recentes por base.
- **Contexto**. Favoritos do Chromium e Firefox são selecionados pela data de criação. Termos do Chromium têm como referência a última visita associada no intervalo. Arquivos de sessões e abas são inventariados pela última gravação, com nome, caminho e tamanho. Extensões são um inventário atual. No Chromium, a presença de uma versão na pasta do perfil indica que ela foi encontrada. No Firefox, o inventário inclui o estado ativo informado pelo navegador.

## Como interpretar o progresso

**Parcial** indica que uma ou mais fontes ficaram indisponíveis. As fontes acessíveis continuam sendo coletadas e os detalhes das restrições ficam em `00_manifest/collection.log`. **Sem resultados** indica que a etapa terminou sem encontrar itens elegíveis. **Falhou** indica que a etapa encontrou um erro impeditivo ou que todas as consultas da etapa falharam.

## Inventário de armazenamento de credenciais

Os perfis **Completo** e **Acesso e autenticação** incluem `01_volatile/credential-storage.json`. O coletor observa a presença dos repositórios padrão nos perfis de navegadores do catálogo e nos locais conhecidos do Git, do Gerenciador de Credenciais do Windows e do GNOME Keyring no Ubuntu. No Windows, registra separadamente as políticas locais de Chrome, Edge e Firefox na máquina e na conta que executou a coleta. São observações do estado atual, independentes do período de eventos. [Política do Chrome](https://chromeenterprise.google/intl/en_ca/policies/password-manager-enabled/) · [Política do Edge](https://learn.microsoft.com/en-us/deployedge/microsoft-edge-policies/passwordmanagerenabled) · [Política do Firefox](https://mozilla.github.io/policy-templates/#offertosavelogins)

| Campo ou estado | Interpretação |
| --- | --- |
| `PresentIndicators` | Quantidade de repositórios ou diretórios encontrados, que também podem estar vazios. |
| `Unavailable`, `SkippedLink`, `UnexpectedType` | Verificação inconclusiva por acesso, link ou tipo de objeto inesperado. |
| `NotFound` | O caminho padrão do Git ou do gerenciador do sistema estava ausente. O inventário de navegadores lista indicadores encontrados ou inconclusivos. |
| `WindowsPolicies` | Valores de política local classificados como habilitado, desabilitado, ausente ou inconclusivo. A configuração efetiva pode depender de outras políticas. |

O inventário usa metadados de arquivos e diretórios e lê apenas valores conhecidos de política no Registro. O JSON contém rótulos de armazenamento, perfis e estados. Senhas, tokens, blobs criptografados, chaves e cópias dos repositórios ficam fora deste inventário. Para confirmar itens existentes, use a interface autenticada do gerenciador correspondente. Ao ampliar a cobertura, mantenha uma lista explícita de aplicativos e campos permitidos. Use gerenciadores aprovados para substituir o armazenamento em texto simples do Git. [Gerenciador de Credenciais do Windows](https://support.microsoft.com/en-us/windows/security/credential-manager-in-windows) · [Git credential-store](https://git-scm.com/docs/git-credential-store) · [GNOME Keyring](https://github.com/GNOME/gnome-keyring/blob/main/README)

### Falhas após troca de senha no Windows

Nos perfis **Completo** e **Acesso e autenticação**, `02_events/password-change-auth-failures.json` lista falhas **4625** com código de senha incorreta `0xC000006A` nos logons de rede (3), em lote (4) ou de serviço (5). O relatório associa cada falha à última troca ou redefinição bem-sucedida **4723/4724** anterior observada no período, pelo SID ou, quando o SID da falha estiver ausente, pelo domínio e pela conta. Ele registra a estação, o IP e o processo conforme disponíveis no evento. Falhas sem troca anterior observada aparecem com os campos de troca vazios. [Falha de logon](https://learn.microsoft.com/windows/security/threat-protection/auditing/event-4625) · [Auditoria de gerenciamento de contas](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/audit-user-account-management)

É um indício para investigar credenciais desatualizadas em serviços, tarefas e clientes de rede. Um logon de rede também pode partir de uma ação manual. A cobertura depende da auditoria, do acesso ao canal Segurança, do intervalo e do limite de eventos por fonte. Para contas de domínio, o registro da troca pode estar no controlador de domínio. Para logins de sites e aplicações, a evidência pode estar nos logs do serviço autenticador ou provedor de identidade.

### Correlação de senha entre controlador de domínio e estação

Use o mesmo **ID de caso** nas coletas e escolha um período que cubra a troca no controlador e a falha na estação. No controlador Windows, o LogHarvest identifica a função do computador e gera `02_events/domain-password-changes.json` a partir dos eventos **4723/4724 bem-sucedidos** do canal Segurança. Na estação, a coleta de **Acesso e autenticação** ou **Completo** preserva os eventos **4625** pertinentes e o contexto de repositórios da máquina.

No Traceback, importe **os dois ZIPs juntos**. A correlação entre pacotes exige SHA-256 verificado e o mesmo ID de caso. Ela prefere o SID e, quando a falha não informa esse identificador, aceita domínio e conta exatos sem ambiguidade entre SIDs. Em **Achados**, uma troca vinculada cita o controlador, o RecordId e o arquivo de origem. **Alta** também exige indicadores de repositório na estação atribuída como origem. Falhas atribuíveis sem troca vinculada continuam **Média**.

Para gerar a correlação já no JSON e no HTML da coleta da estação, forneça o JSON do controlador pelo caminho local.

```powershell
.\LogHarvest.ps1 -Profile Access -CaseId INC-01 -Examiner 'Equipe TI' -Period Last24Hours -NoMenu -DomainControllerAudit 'C:\Evidencias\domain-password-changes.json'
```

O arquivo do controlador deve ter sido gerado pelo LogHarvest para o mesmo caso. A coleta na estação registra o nome e o SHA-256 de cada JSON recebido. O vínculo é um indício cronológico para investigação e pode depender da janela de retenção e da sincronização dos relógios.

### Escopo de usuários no Windows

O inventário `01_volatile/sistema.json` registra, quando disponível, a data de instalação reportada pelo Windows e a fonte desse dado. O Traceback a apresenta em **Inventário → Sistemas operacionais**. A data indica a instalação reportada pelo sistema em execução. Para investigar formatação, confronte esse dado com evidências de implantação ou manutenção do disco e com os logs de instalação disponíveis.

As fontes de eventos são consultadas no computador por canal e intervalo. O usuário que executa a coleta determina as permissões de leitura. A navegação consulta os perfis encontrados no Windows, conforme o acesso às bases. O inventário de softwares dos perfis **Completo**, **Acesso e autenticação** e **Persistência e execução** reúne instalações da máquina e por usuário. O Traceback associa as instalações por usuário ao SID do perfil.

Para um perfil desconectado, o LogHarvest lê as entradas de desinstalação de 32 e 64 bits em uma cópia temporária de `NTUSER.DAT` ou `NTUSER.MAN`, com os arquivos de transação disponíveis. Geralmente, a leitura usa um hive privado do processo. Quando o Windows recusa a abertura como hive privado, a biblioteca de Registro offline pode ler uma cópia válida que dispense recuperação por log de transações. A cópia é removida ao concluir, e o pacote contém somente as entradas de software. `Scope` distingue a instalação da máquina da instalação por usuário, `UserSid` identifica o perfil e `RegistrySource` indica Registro ativo (`Live`) ou perfil desconectado (`Offline`). Perfis inacessíveis, ausentes ou ilegíveis são sinalizados como cobertura parcial. [Microsoft Learn — RegLoadAppKeyW](https://learn.microsoft.com/en-us/windows/win32/api/winreg/nf-winreg-regloadappkeyw) · [Microsoft Learn — OROpenHive](https://learn.microsoft.com/en-us/windows/win32/devnotes/oropenhive)

### Possível reuso de credencial antiga

Quando o inventário de armazenamento de credenciais e a auditoria de troca de senha estão disponíveis, o LogHarvest gera `02_events/credential-reuse-signals.json` e `04_report/credential-reuse.html`. O histórico da coleta registra o total de grupos por prioridade. Se uma fonte faltar, a etapa aparece como **Ignorado**. Na triagem, o inventário de credenciais fica fora do escopo.

**Esquemas verificados**

- O inventário traz `PresentIndicators` numérico, `Stores` com um estado por entrada e `WindowsPolicies` com aplicação, escopo, política e estado. A referência de repositório no novo relatório é a posição da entrada em `Stores`, começando em 1.
- A auditoria traz `Failures` com `LogonType` numérico, `Status`/`SubStatus`, estação, IP, processo, `FailureRecordId` e `RecordedOn`. Os campos `PasswordChange*` documentam a troca já vinculada. `MatchBasis` indica `SID` ou `DomainAndAccount`. O arquivo exportado contém o critério de vínculo, com o SID usado internamente na auditoria.
- As visitas e o contexto do navegador identificam o diretório do usuário e o perfil do navegador. A ligação desses perfis com a conta do evento de autenticação fica indeterminada. O novo relatório usa os dois artefatos anteriores e preserva o esquema de `triage-signals.json`.

| Prioridade | Evidência observada |
| --- | --- |
| Alta | Falha com troca anterior vinculada e indicadores de repositórios na máquina de origem identificada. |
| Média | Falha com conta e origem identificadas, sem troca vinculada no período coletado. |
| Baixa | Falha com troca vinculada, sem indicadores de repositórios na origem observada ou sem inventário dessa origem. |
| Inconclusivo | Conta ou origem sem identificação, ou troca vinculada com inventário inconclusivo na origem. |

No Traceback, abra **Achados → Possível reuso de credencial antiga** e use a conta, a origem e os registros do canal Segurança para investigar. Os totais representam grupos e falhas observadas no pacote. Os repositórios descrevem a máquina na hora da coleta. A atribuição de uma falha a um serviço, site ou senha salva requer verificação manual.

## Unidades de armazenamento no Windows

Na Análise Forense Completa, `01_volatile/evidencias-formatacao.json` registra a verificação de formatação. O Traceback apresenta os itens em **Inventário → Evidências de formatação**. As fontes incluem os logs de texto do Windows Setup, transcrições do DiskPart encontradas nos perfis e a criação do processo `format.com` no evento 4688 do canal Segurança, quando disponível no período. O relatório conserva a fonte e a linha ou o RecordId. [Microsoft Learn — logs de instalação](https://learn.microsoft.com/en-us/windows-hardware/manufacture/desktop/windows-setup-log-files-and-event-logs?view=windows-11) · [Microsoft Learn — evento 4688](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4688)

Uma conclusão explícita na fonte permite marcar a operação como **Confirmado**. A criação de um processo ou a data de instalação do Windows permanecem **Inconclusivo** para confirmar formatação. Disco, conta e horário são avaliados separadamente. A conta registrada pode ser de execução do processo ou da sessão, e a origem pode informar um horário sem fuso. O número de disco vem da evidência e não é deduzido pela letra atual do volume.

Para saber quando o Windows em execução foi instalado, consulte **Inventário → Sistemas operacionais**. Use **Evidências de formatação** quando precisar investigar se um disco ou volume foi formatado. Uma reinstalação pode preservar partições existentes, e um pendrive ou volume de dados pode ser formatado sem alterar a data de instalação do Windows.

Na Análise Forense, `01_volatile/armazenamento.json` registra os volumes locais montados e identifica volumes removíveis. `01_volatile/discos-presentes.json` registra os discos físicos visíveis, com identificação, barramento, tamanho e número de série quando disponíveis.

`01_volatile/historico-armazenamento.json` reúne a primeira instalação, a última chegada e a última remoção que o Windows mantém nas propriedades PnP dos discos USB e SD/MMC identificados. As entradas conhecidas pelo Registro USBSTOR podem aparecer sem data. No intervalo do caso, a coleta também consulta o evento Segurança 6416 para discos reconhecidos, quando a auditoria e o acesso ao canal permitem. Esses registros têm fonte, horário e ID do registro quando disponíveis. As propriedades PnP representam marcos mantidos pelo Windows, com cobertura sujeita ao dispositivo e independente da janela de eventos.

No NexusLog, o relatório apresenta os tipos **Unidades presentes** e **Histórico de armazenamento** na seção **Inventário**.

## Proteção de endpoint, tráfego do firewall e SMB no Windows

Na Análise Forense, os três perfis incluem estes inventários. Os arquivos de eventos e alterações de política do firewall continuam seguindo as seleções do catálogo.

| Evidência | Arquivos e interpretação |
| --- | --- |
| Proteção de endpoint | `01_volatile/protecao-endpoint.json` registra eventos dos provedores reconhecidos no Windows, com horário UTC, canal, ID, `RecordId` e XML. A busca inclui BEST, Defender, Sophos, ESET, Trend Micro, Symantec, McAfee/Trellix, CrowdStrike, SentinelOne e Kaspersky quando seus provedores são reconhecidos. Arquivos do BEST são buscados nos diretórios previstos e em até quatro níveis de subpastas. O critério `FileWindow` seleciona arquivos criados até o fim da janela e modificados a partir do início. Arquivos selecionados são copiados inteiros e podem conter registros fora do período. Os logs preservados do BEST e do Sophos vão para `03_raw/artifacts/endpoint-logs/`. As referências aparecem em `01_volatile/protecao-endpoint-arquivos.json`. Caminhos inacessíveis são registrados em **Cobertura**. |
| Tráfego do firewall | `01_volatile/trafego-firewall.json` registra as linhas interpretadas de `pfirewall.log` e dos caminhos locais configurados nos perfis, incluindo rotações `.old` disponíveis. A cópia inteira fica em `03_raw/artifacts/firewall-traffic/`. O inventário da janela usa o horário UTC indicado na fonte ou converte o horário local da estação. O coletor avisa quando o registro de conexões permitidas ou bloqueadas está desabilitado em um perfil e ainda consulta os arquivos existentes. A consulta usa o ActiveStore com fallback de leitura pelo `netsh`. |
| Compartilhamentos SMB mapeados | `01_volatile/smb-saida-perfis.json` registra unidades salvas em `HKEY_USERS\<SID>\Network` e em cópias temporárias do Registro de perfis desconectados. O SID identifica o perfil e `RegistrySource` indica a forma de leitura. Mapeamento salvo não comprova conexão ativa. Perfil inacessível fica registrado nas etapas do caso. |

## Cobertura dos artefatos complementares

O Windows Activity Cache é preservado em uma pasta por base, com os nomes originais de `ActivitiesCache.db` e dos arquivos auxiliares disponíveis. Se algum membro mudar durante a verificação, a ferramenta tenta copiar o conjunto uma segunda vez. Se o conjunto continuar instável, registra a limitação e segue com as demais fontes.

| Fonte | Cobertura e período |
| --- | --- |
| Windows, atividade de usuário | LNK Recent, Jump Lists, Prefetch, metadados `$I` da lixeira do volume do sistema e transcripts nos diretórios padrão são selecionados pela última gravação do arquivo. PSReadLine e `setupapi.dev.log*` são copiados inteiros. |
| Windows, bancos e Registro | Amcache, SRUM e arquivos `ActivitiesCache.db*` são cópias de arquivos disponíveis no momento da coleta. ShimCache, BAM/DAM, UserAssist, RunMRU, OpenSavePidlMRU, ShellBags e USB usam leitura seletiva do Registro. Os hives de usuário precisam estar carregados. A profundidade das chaves está definida nos coletores. |
| Windows, persistência e rede | Inclui caminhos de serviço, Run/RunOnce, assinaturas WMI, Winlogon, IFEO, AppInit, pastas Startup, registros COM do usuário atual, BITS do usuário atual, XML de tarefas, ARP, rotas, firewall, hosts, SMB, unidades mapeadas, perfis Wi-Fi sem chaves e proxy. São inventários atuais. |
| Windows, processos e contexto operacional | Registra linha de comando e PID pai quando disponíveis via CIM, módulos acessíveis, SHA-256 e estado da assinatura do executável local. Também inclui lista de shadow copies, política de auditoria e estado do serviço de hora. O arquivo de cobertura registra tamanho e evento mais antigo por canal quando possível. Um evento mais antigo posterior ao início é informação de retenção. |
| Windows, eventos adicionais | DriverFrameworks, Kernel-PnP, Firewall, WinRM, SMB, DNS Client, BITS, AppLocker, Code Integrity e Application Experience entram no catálogo como canais opcionais. As consultas usam o período do caso. |
| Ubuntu, atividade e configuração | Históricos bash/zsh/vim/less, `authorized_keys`, `known_hosts`, configurações SSH/sudo, `passwd`, `group`, cron, at, rc.local, systemd e `ld.so.preload`. O conteúdo é copiado inteiro nos caminhos previstos. De `shadow`, entram apenas metadados do arquivo. |
| Ubuntu, aplicações e sistema | Journal selecionado pelo período. Logs conhecidos de aplicações, auditoria e rotações são preservados inteiros. O inventário inclui firewall, módulos do kernel, hora do sistema e resultado de `dpkg -V`. O perfil Persistência consulta o Docker pelo socket local padrão, inclui o inventário e solicita os logs de cada contêiner no intervalo, quando o driver permite leitura. [Opções de tempo do Docker](https://docs.docker.com/reference/cli/docker/container/logs/) |
| Ubuntu, arquivos e área de trabalho | Metadados de arquivos modificados em `/tmp`, `/var/tmp` e `/dev/shm`, com profundidade limitada. SUID/SGID em diretórios de binários, favoritos recentes da área de trabalho em XBEL e metadados da lixeira gráfica. |
| Proveniência | O manifesto indica a conta da aquisição. `tool-info.json` registra os hashes dos scripts, módulos e configurações, e `SHA256SUMS.txt` cobre os arquivos do caso. |

Os critérios `LastWriteUtc`, `WholeFile` e `Snapshot` ficam registrados no índice. A última gravação é um filtro de arquivo. Ela pode divergir da data da atividade registrada dentro dele. Cópias de bases em uso dependem das permissões e do estado dos arquivos. Arquivos que mudam durante a cópia são descartados e sinalizados. Uma cópia de Amcache, SRUM ou ActivitiesCache pode precisar de aquisição offline para análise consistente.

A cobertura pendente inclui aquisição offline de hives completos, `$MFT`, `$UsnJrnl`, `$LogFile`, conteúdo excluído da lixeira, RAM, pagefile e hiberfil. Também permanecem pendentes a interpretação temporal interna de Amcache, SRUM, ActivitiesCache e das entradas binárias do Registro, conteúdo de sessões e abas restauráveis, metadados de logins e cache de navegadores, varredura do volume inteiro, medição independente do desvio do relógio, linha de comando exata da aquisição e assinatura do manifesto. Cookies, senhas, chaves privadas e chaves Wi-Fi ficam fora da coleta.

No Ubuntu, `package-integrity` mostra o tempo decorrido de `dpkg -V`. A etapa tem limite de 10 minutos. Se exceder o limite, a coleta registra cobertura parcial, preserva a saída disponível e continua com as demais fontes. Em um terminal interativo, **B** pode cancelar durante a verificação.

No Ubuntu, o inventário de rede registra os endereços das interfaces e os pontos local e remoto dos sockets. O histórico de armazenamento USB usa o journal do kernel no período selecionado. A remoção é associada à conexão quando o journal conserva uma identificação de armazenamento na mesma porta USB e na mesma inicialização. Conexões fora do período e dispositivos sem mensagem identificável podem ficar sem histórico.

### Cobertura adicional no Ubuntu

Os inventários abaixo são publicados em `01_volatile/<fonte>.json`, constam no manifesto e entram nos hashes SHA-256 do pacote. O perfil **Completo** inclui todas as linhas. A Triagem conserva o inventário de sockets que já fazia parte dela.

| Fonte | Perfil além de Completo | Dados preservados |
| --- | --- | --- |
| `user-rc` | Persistência | Metadados de arquivos terminados em `rc` no nível inicial dos perfis locais, inclusive nomes ocultos. |
| `sysv-startup` | Persistência | Metadados de scripts em `/etc/init.d` e entradas de `/etc/rc*.d`, com o destino dos links sem segui-los. |
| `hosts` | Acesso | Metadados de `/etc/hosts*` e pares de endereço e nomes interpretados de `/etc/hosts`. Comentários ficam fora da exportação. |
| `conexoes` | Acesso e Persistência | Sockets TCP e UDP, com o campo `Process` quando o `ss -p` tem acesso ao dono. |
| `bitdefender-best` | Acesso | Registros categorizados do agente `bdsecd` no journal e de logs em `/opt/bitdefender-security-tools/var/log` quando esse diretório existe. A presença da instalação é verificada em `/opt/bitdefender-security-tools`. [Raiz da instalação BEST](https://www.bitdefender.com/business/support/en/77212-90394-use-the-support-tool-log.html) · [Diretório documentado para Security Containers](https://www.bitdefender.com/business/support/en/77211-157517-security-containers.html) |
| `firewall-iptables-nat` | Acesso | Regras de `iptables -t nat -S`, com comentários omitidos. A leitura depende do binário e dos privilégios locais. |
| `apt-sources` | Persistência | Metadados de `/etc/apt/sources.list` e arquivos `.list` e `.sources` em `sources.list.d`. Exporta esquema e host dos repositórios HTTP, HTTPS e FTP. |
| `nginx-configured-logs` | Acesso | Destinos locais de `access_log` e `error_log`, inclusive arquivos alcançados por `include`. Exporta metadados dos arquivos, horário, severidade ou código HTTP dos formatos reconhecidos. [Diretivas do Nginx](https://nginx.org/en/docs/ngx_core_module.html) · [Logs de acesso](https://nginx.org/en/docs/http/ngx_http_log_module.html) |
| `vpn-openvpn`, `vpn-wireguard` e `vpn-ipsec` | Acesso | Journal das unidades de serviço, mensagens do kernel para WireGuard e logs em caminhos convencionais de `/var/log`. Exporta horário, referência e categoria do evento. |

Arquivos `*rc`, scripts SysV, listas APT e mensagens de serviços podem conter senhas, tokens ou outros segredos. Os coletores novos exportam os campos descritos na tabela. As origens APT perdem usuário, senha, caminho e consulta da URL. Configurações de VPN, chaves privadas, conteúdo do Support Tool do BEST e texto livre de logs ficam fora das fontes novas. As fontes de logs preexistentes ainda podem preservar texto integral conforme o critério já documentado.

A descoberta do Nginx usa o arquivo e o prefixo da compilação, com os padrões do Ubuntu quando necessário. Também considera `-c` e o prefixo absoluto de `-p` quando aparecem no título do processo mestre. Ela lê os `include` sem executar `nginx -T`. Destinos com variáveis, syslog e stderr ficam fora da leitura direta de arquivos. Uma instância com argumentos de inicialização não visíveis à coleta pode exigir verificação manual. Logs com formato de data desconhecido aparecem apenas pelos metadados dos arquivos disponíveis. Nas fontes novas de logs, o teto de eventos é aplicado por inventário, preservando os metadados dos arquivos.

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
