# Matriz de cobertura do LogHarvest

Use esta matriz para escolher a coleta e localizar o resultado no Traceback. **Extração** exporta eventos. **Análise Forense** e **Triagem Forense** geram um pacote de caso com manifesto, relatório e hashes. A seleção do modo define o que entra no plano. A disponibilidade de cada fonte depende da máquina, do período e das permissões.

## Modos de extração

| Modo | Windows | Ubuntu | Onde consultar |
| --- | --- | --- | --- |
| Extração Rápida | Canais selecionados, com metadados da última hora no menu. O CSV padrão registra campos como hora, canal, ID e nível. | Sem opção equivalente no menu. | Importe o CSV como arquivo avulso. Os campos disponíveis limitam a interpretação na **Linha do tempo** e em **Achados**. |
| Extração Específica | Um ou mais canais selecionados, com período e filtros escolhidos. CSV, JSON, TXT ou EVTX por canal, conforme o formato selecionado. | Grupos escolhidos entre autenticação, execução e sistema, aplicações e contêineres. CSV ou JSON por grupo com resultados. | Importe os arquivos como logs avulsos. A **Linha do tempo** mostra os eventos interpretados. |
| Extração Completa | Canais ativos acessíveis, no intervalo, reunidos em CSV, JSON ou TXT. Para EVTX use a Extração Específica. | Journal acessível no intervalo, com fallback para os logs de texto previstos no catálogo. CSV ou JSON agregado. | Importe o arquivo agregado. A **Cobertura** considera as fontes observadas no material recebido. |
| Análise Forense | Inventários, eventos do catálogo, EVTX correspondentes, artefatos complementares e relatório do caso. | Inventários, fontes do catálogo, journal e arquivos de log preservados conforme o perfil, artefatos complementares e relatório. | Importe o ZIP para habilitar as abas conforme as evidências presentes. |
| Triagem Forense | Inventários voláteis e eventos prioritários, com EVTX e sinais de triagem. | Inventários voláteis, eventos prioritários e registros de login disponíveis, como `wtmp`, `btmp` e `lastlog`. | Importe o ZIP. Consulte **Cobertura**, **Linha do tempo**, **Inventário** e os indícios sustentados pelos dados. |

Os modos **Extração Rápida**, **Específica** e **Completa** não incluem inventários, histórico de navegador nem os artefatos complementares do pacote forense. Os IDs de interesse da Triagem podem diferir dos da Análise Forense. Consulte os catálogos para os critérios exatos. [Windows](../config/Forensic.Windows.psd1) · [Ubuntu](../config/Forensic.Ubuntu.psd1)

## Evidências forenses por plataforma

As colunas indicam a cobertura com o perfil **Completo** (`-Profile Full`). Na coluna **Perfil**, **A** significa **Acesso e autenticação**, **P** significa **Persistência e execução**, e **Todos** inclui A, P e Completo. O perfil também restringe a Triagem. **Parcial** na coluna **Triagem** indica escopo reduzido por projeto. O estado **Parcial** da exportação indica uma limitação durante a leitura.

O parâmetro `-Depth` escolhe entre `Full` (Análise Forense) e `Triage`. O parâmetro `-Profile` escolhe o assunto da coleta: `Full`, `Access` ou `Persistence`.

### Windows

| Evidência | Análise | Triagem | Perfil | Onde aparece e por que pode faltar |
| --- | --- | --- | --- | --- |
| Autenticação, administração de contas, RDP, WinRM, SMB e DNS | Sim | Sim, com seleção própria de canais e IDs | A | **Linha do tempo**, **Entidades** e **Achados** quando houver evidência. Auditoria desabilitada, canal ausente, acesso ao canal Segurança e retenção podem limitar os registros. |
| Processos, PowerShell, tarefas, serviços, sistema, Sysmon, Defender e WMI | Sim | Parcial, com IDs prioritários e fontes exclusivas da triagem | P | **Linha do tempo** e **Achados**. Sysmon, BITS, AppLocker, Code Integrity e Application Experience dependem da disponibilidade dos canais. |
| Eventos de configuração de dispositivos e do framework de drivers | Sim | Fora do escopo | A | **Linha do tempo** quando interpretados. Depende dos canais Kernel-PnP e DriverFrameworks disponíveis. |
| Conexões TCP, sessões, cache DNS, vizinhos ARP e rotas | Sim | Sim | TCP A/P. Demais A | **Inventário**, incluindo **Conexões de rede** ou **Outros snapshots**. Retratam o instante da coleta e algumas fontes exigem cmdlets ou acesso local. |
| Interfaces, regras de firewall, Wi-Fi sem chaves, proxy, compartilhamentos e sessões SMB do servidor | Sim | Fora do escopo | A | **Inventário → Interfaces de rede** ou **Outros snapshots**. Dependem dos serviços e dados da máquina. |
| Processos, serviços e tarefas configuradas | Sim, com enriquecimento disponível | Sim, com inventário de processos reduzido | P | **Inventário**. Processos protegidos podem omitir linha de comando, módulos, assinatura ou hash. |
| Usuários e grupos locais, membros e datas de criação encontradas | Sim | Fora do escopo | A | **Inventário** e **Entidades**. O evento 4720 depende da auditoria e da retenção. Membros podem ficar incompletos por restrição de leitura ou de resolução. |
| Perfis registrados e conta local ou de domínio associada | Sim | Fora do escopo | Todos | **Entidades → Usuários** e registros de perfil no **Inventário**. Um SID pode ficar sem nome. A data do AD depende de conta resolvida e diretório acessível com `whenCreated`. |
| Softwares e versões da máquina e dos perfis, inclusive desconectados | Sim | Fora do escopo | A/P | **Inventário → Softwares instalados**. Usa chaves de desinstalação. Aplicativos portáteis sem registro e hives inacessíveis podem faltar. |
| Run/RunOnce, serviços, Winlogon, IFEO, AppInit, COM, BITS, WMI, XML de tarefas e caches de execução/usuário | Sim, conforme a fonte | Fora do escopo para estas evidências complementares | P para execução e persistência. A/P para chaves de atividade do usuário. A para USB no Registro | **Inventário** ou **Outros snapshots**. Algumas fontes se limitam ao usuário atual ou a hives carregados. |
| Sistema em execução, outras instalações Windows detectáveis e evidências de formatação | Sim | Fora do escopo | Todos | **Inventário → Sistemas operacionais** ou **Evidências de formatação**. Volumes inacessíveis podem faltar. Formatação fica inconclusiva quando os registros apenas sugerem a operação. |
| Volumes, discos, partições e histórico de armazenamento | Sim | Fora do escopo | Todos | **Armazenamento**. O histórico depende do Registro, de propriedades de dispositivos e de eventos disponíveis. Uma entrada registrada pode não indicar a hora de conexão. |
| Proteção de endpoint, incluindo BEST e outros agentes | Sim | Fora do escopo para este inventário. Eventos prioritários do Defender entram na triagem P | A/P | **Inventário → Proteção de endpoint**. Eventos precisam estar publicados no Windows e no período. Para o BEST, a coleta verifica as subpastas dos componentes e as datas do arquivo. Caminhos inacessíveis aparecem em **Cobertura**. |
| Tráfego de `pfirewall.log` e dos logs configurados por perfil | Sim | Fora do escopo. Eventos de política do firewall podem aparecer na triagem A | A/P | **Inventário → Tráfego do firewall**. O arquivo precisa existir e estar acessível. Linhas sem formato ou horário interpretável ficam fora do inventário. **Cobertura** informa quando o registro de tráfego está desabilitado por perfil. |
| Compartilhamentos SMB salvos por perfil | Sim | Fora do escopo | A/P | **Inventário → Compartilhamentos SMB mapeados**. Lê registros carregados e cópias dos hives de perfis desconectados. Mapeamentos temporários e hives indisponíveis podem faltar. Uma entrada salva não confirma sessão ativa. |
| Visitas, downloads e contexto de navegador | Sim | Fora do escopo | A | **Navegação** e contexto no **Inventário**. A base local precisa existir e estar legível. Exclusão de histórico, navegação privada, bloqueio e falta de SQLite podem reduzir a cobertura. |
| Indicadores de armazenamento de credenciais e possível reuso | Sim, com fontes disponíveis | Fora do escopo para os artefatos de correlação próprios | A | Presença de repositórios em **Inventário**. Possível reuso em **Achados** quando os dados sustentam a regra. Para correlação com AD, consulte os requisitos de eventos do controlador e da estação. [Correlação](coleta-forense.md#correlação-de-senha-entre-controlador-de-domínio-e-estação) |
| Prefetch, Amcache, SRUM, Startup, Recent LNK, Jump Lists, transcrições e histórico PowerShell, ActivitiesCache, metadados da lixeira, `hosts` e SetupAPI | Sim, conforme o perfil e a fonte | Fora do escopo para cópias complementares | A para atividade do usuário, `hosts` e SetupAPI. P para Startup, Prefetch, Amcache e SRUM | **Cobertura** e cópias em `03_raw/artifacts`. Arquivos ausentes, bloqueados ou alterados durante a cópia podem faltar. Entradas brutas podem exigir leitura externa. |

### Ubuntu

| Evidência | Análise | Triagem | Perfil | Onde aparece e por que pode faltar |
| --- | --- | --- | --- | --- |
| Autenticação, SSH, `sudo`, `su`, sessões e auditoria | Sim | Sim, com fontes prioritárias e arquivos de login disponíveis | A | **Linha do tempo**, **Entidades** e **Achados** quando interpretados. `journalctl`, `auth.log`, `audit.log` e registros de login dependem de auditoria, retenção e permissões. |
| Execução, cron, kernel e alterações de pacotes | Sim | Sim, com fontes prioritárias | P | **Linha do tempo**. Depende do journal ou de arquivos como `syslog`, `kern.log`, `dpkg.log` e `apt/history.log`. |
| Logs de aplicações e serviços como Apache, Nginx, correio, Fail2ban, UFW, AppArmor e cloud-init | Sim, quando disponíveis | Fora do escopo para o grupo `Applications` | A | **Linha do tempo** para os dados normalizados. Logs de texto preservados em `03_raw` ou `03_raw/artifacts` podem exigir leitura externa. |
| Processos, serviços, timers, crontabs, unidades habilitadas e módulos do kernel | Sim | Parcial, sem o inventário de unidades habilitadas | P | **Inventário**. Crontabs de outros usuários podem exigir permissões adicionais. |
| Sockets e conexões, sessões e estado do firewall | Sim, por fonte | Sim, por fonte. Inclui vizinhos e rotas na triagem | Sockets A/P. Sessões, vizinhos, rotas e firewall A | **Inventário**. `ss -p` identifica o dono do socket conforme as permissões. Os demais inventários dependem de `ip`, `who`, `ufw`, `iptables` ou `nft`. |
| Metadados de `*rc`, SysV e origens APT | Sim | Fora do escopo | P | **Inventário**. Arquivos `user-rc.json`, `sysv-startup.json` e `apt-sources.json`. |
| `/etc/hosts*`, NAT, BEST, logs configurados do Nginx e logs VPN | Sim, por fonte | Fora do escopo | A | **Inventário** e **Cobertura**. Os coletores suplementares publicam metadados ou campos selecionados. [Cobertura adicional no Ubuntu](coleta-forense.md#cobertura-adicional-no-ubuntu) |
| Interfaces, IPs e endereços MAC | Sim | Fora do escopo para o inventário de interfaces. Os sockets podem conter IPs | A/P | **Inventário → Interfaces de rede**. Depende de `ip` e da visibilidade da rede no ambiente da coleta. |
| Usuários e grupos locais, membros e grupos primários | Sim | Fora do escopo | A | **Inventário** e **Entidades**. Usa `/etc/passwd` e `/etc/group`. Contas servidas por diretórios externos podem não constar nesses arquivos. |
| Pacotes e versões instalados, verificação `dpkg -V` | Sim | Fora do escopo | P | **Inventário → Softwares instalados** para `dpkg` e Snap quando disponível. A integridade aparece como snapshot. `dpkg -V` tem limite de 10 minutos e pode deixar resultado parcial. |
| Sistema ativo, volumes, discos, partições e histórico USB | Sim | Fora do escopo para esses snapshots. Eventos de kernel da triagem P podem conter mensagens USB | Todos | **Inventário → Sistemas operacionais** para a distribuição ativa e **Armazenamento** para dispositivos. Usa `/etc/os-release`, `lsblk`, montagens locais e journal. Uma remoção só é associada quando a fonte permite ligar porta, dispositivo e inicialização. |
| Contêineres e logs | Sim | Sim para eventos de serviços e inventários opcionais | P | Eventos dos serviços em **Linha do tempo**. Inventário e logs consultados no Docker local como snapshots. Dependem de Docker, socket autorizado e driver de logs legível. |
| Visitas, downloads e contexto de navegador | Sim | Fora do escopo | A | **Navegação** e contexto no **Inventário**. Depende de `sqlite3`, perfis disponíveis, permissões e registros locais. |
| Impressões digitais SSH, metadados de `shadow` e indicadores de armazenamento de credenciais | Sim | Fora do escopo | A | **Inventário** ou **Outros snapshots**. Arquivos SSH vazios ou sem chaves válidas podem retornar zero. Repositórios restritos podem ficar inconclusivos. |
| Históricos de shell, configuração SSH/sudo, cron, systemd, aplicações, metadados temporários, SUID/SGID e atividade gráfica | Sim, conforme o perfil e a fonte | Fora do escopo para essas cópias e snapshots complementares | A para configurações de acesso, históricos de shell, logs de aplicações preservados e atividade gráfica. P para configuração de execução e metadados temporários | **Cobertura**, **Inventário** e arquivos em `03_raw/artifacts`. Cópias dependem da presença dos caminhos previstos e das permissões. |
| BEST para Windows, `pfirewall.log`, Registro de mapeamentos SMB e evidências de formatação do Windows | Fora do escopo | Fora do escopo | — | Fontes específicas do Windows. No Ubuntu, consulte os eventos e snapshots locais correspondentes quando disponíveis. |

## Dependências e permissões

| Componente | Requisitos práticos |
| --- | --- |
| Coleta no Windows | Windows PowerShell 5.1 ou PowerShell 7, serviço Log de Eventos e destino gravável. Uma sessão elevada ajuda a acessar Segurança, logs protegidos e perfis de outros usuários. O acesso continua sujeito às permissões locais, à auditoria e à proteção do produto. |
| Navegadores no Windows | `sqlite3` no `PATH` ou, para Chromium, fallback `winsqlite3.dll` no Windows 10 1803 ou posterior e Windows 11. Firefox usa `sqlite3`. A ferramenta não instala SQLite no Windows. |
| Coleta no Ubuntu | PowerShell 7 (`pwsh`), utilitários do sistema e destino gravável. O inicializador usa Snap para `pwsh` e APT para `sqlite3`, `iproute2`, `procps`, `openssh-client`, `findutils` e `snapd` conforme a necessidade. Instalar requer acesso aos repositórios e `sudo` ou root. Use `--sem-instalar` para reaproveitar as dependências existentes sem instalar pacotes. |
| Fontes opcionais no Ubuntu | Journal, arquivos em `/var/log`, perfis, crontabs e socket do Docker dependem da conta que executa a coleta. Docker, UFW, iptables e nftables são fontes opcionais e o inicializador não instala esses serviços ou ferramentas. |
| Traceback | A análise ocorre no navegador. Para iniciar o repositório localmente, o guia do Traceback usa Node.js 24 e pnpm 10.26 ou superior. Um pacote importado não exige PowerShell nem SQLite no computador de análise. |

## Como investigar um item ausente

1. **Confirme o modo, o perfil e o período.** Abra `00_manifest/case.json` e confira o intervalo solicitado e as etapas previstas. Inventários atuais podem retratar o horário da captura. Eventos usam o intervalo do caso. Cópias inteiras de logs podem conter linhas fora dele.
2. **Abra Cobertura no Traceback.** Uma fonte **Coletada sem registros** corresponde a uma leitura vazia. **Sem coleta**, acesso negado, erro e cobertura parcial pedem revisão da mensagem da fonte. No LogHarvest, confira também `00_manifest/collection.log`, o histórico de etapas em `00_manifest/harvest-history.jsonl` e, no Windows, `00_manifest/log-coverage.json`.
3. **Confira o índice e os arquivos do ZIP.** `01_volatile` contém os inventários, `02_events` contém os eventos normalizados e `03_raw/artifacts/index.json` vincula os arquivos brutos ao caminho original. Uma cópia bruta pode estar preservada sem interpretação automática. O Traceback verifica `SHA256SUMS.txt` quando presente e pode rejeitar o pacote se um arquivo listado faltar ou tiver hash divergente.
4. **Revise os filtros do relatório.** Período, host, usuário, IP, entidade e tática podem ocultar registros já importados. Consulte **Outros snapshots** para fontes sem categoria própria. Uma falta de evidência pode refletir retenção, exclusão, restrições de leitura ou ausência de auditoria.

Senhas salvas, hashes do SAM, chaves privadas, cookies e chaves Wi-Fi estão fora do escopo. Consulte [coleta forense](coleta-forense.md) para entender os limites de cada fonte e [verificação local](verificacao.md) para reproduzir os testes.
