# LogHarvest

O LogHarvest exporta logs locais e reúne evidências forenses no Windows e no Ubuntu.

## Início rápido no Windows

### Opção 1 — Clonar com Git

Se `git --version` indicar que o comando está ausente, instale o Git e abra uma nova janela do PowerShell. [Git para Windows](https://git-scm.com/download/win)

```powershell
Set-Location "$HOME\Downloads"
git clone https://github.com/elyzel/Intelligent-Log-Extractor.git LogHarvest
Set-Location LogHarvest
.\Iniciar-Windows.bat
```

Para atualizar, abra o PowerShell na pasta clonada e execute `git pull --ff-only`. Em seguida, execute `.\Iniciar-Windows.bat` novamente.

### Opção 2 — Baixar e executar pelo ZIP

1. Baixe o [ZIP da versão mais recente da branch `main`][zip-main].
2. No Explorador de Arquivos, clique com o botão direito no ZIP e escolha **Extrair Tudo**.
3. Abra a pasta extraída que contém o `README.md` e dê um duplo clique em `Iniciar-Windows.bat`. Se preferir usar o PowerShell, abra-o nessa pasta e execute `.\Iniciar-Windows.bat`.

Para atualizar, baixe o ZIP novamente, extraia em uma nova pasta e abra o inicializador dessa pasta.

> [!IMPORTANT]
> **Execute como administrador para coletar logs protegidos no Windows.** Na pasta clonada ou extraída, clique com o botão direito em `Iniciar-Windows.bat`, selecione **Executar como administrador** e confirme a solicitação do Controle de Conta de Usuário (UAC). Se preferir o terminal, abra o PowerShell como administrador, entre na pasta do projeto e execute `.\Iniciar-Windows.bat`.

### Menu do Windows

Escolha **Extração Rápida** para exportar os metadados da última hora em CSV. Escolha **Extração Específica** para incluir as mensagens, selecionar outro intervalo ou gerar um EVTX. O destino padrão é a pasta `output`. O atalho `Iniciar.bat` também abre o inicializador do Windows.

Para automatizar, execute os comandos na pasta do projeto em Windows PowerShell 5.1 ou PowerShell 7.

```powershell
.\WinLogExtractor.ps1 -ListLogs
.\WinLogExtractor.ps1 -LogType System,Application -Quick -NoMenu
.\WinLogExtractor.ps1 -LogType System -Period Last24Hours -Level Error,Warning -MaxEvents 100 -NoMenu
```

## Início rápido no Ubuntu

### Opção 1 — Clonar com Git

Se `git --version` indicar que o comando está ausente, instale o Git.

```bash
sudo apt update
sudo apt install git
```

Clone o projeto e entre na pasta criada.

```bash
cd ~/Downloads
git clone https://github.com/elyzel/Intelligent-Log-Extractor.git LogHarvest
cd LogHarvest
```

Para atualizar, entre na pasta clonada e execute `git pull --ff-only`. Depois, siga os comandos de execução abaixo.

### Opção 2 — Baixar e executar pelo ZIP

1. Baixe o [ZIP da versão mais recente da branch `main`][zip-main].
2. No gerenciador de arquivos, clique com o botão direito no ZIP e escolha **Extrair aqui**.
3. No terminal, entre na pasta extraída que contém o `README.md`. Ajuste o caminho ao nome da pasta criada, por exemplo `cd ~/Downloads/LogHarvest-main`. Em seguida, use os comandos abaixo.

Para atualizar, baixe o ZIP novamente, extraia em uma nova pasta e execute a partir dela.

### Dê permissão e execute no Ubuntu

Na pasta clonada ou extraída, confira os arquivos, dê permissão de execução ao inicializador e abra o LogHarvest. Se o `ls` indicar algum item ausente, confira se você está na pasta que contém o `README.md` e se o projeto foi baixado por completo.

```bash
ls -d Iniciar-Ubuntu.sh LogHarvest.ps1 UbuntuLogExtractor.ps1 config src
chmod u+x Iniciar-Ubuntu.sh
./Iniciar-Ubuntu.sh
```

Digite `Iniciar-Ubuntu.sh` sem espaço antes de `sh`. Se ainda aparecer `Permission denied` ao executar diretamente, chame o inicializador com o Bash, que só precisa de permissão de leitura no arquivo.

```bash
bash ./Iniciar-Ubuntu.sh
```

> [!IMPORTANT]
> **Execute como root para coletar logs protegidos no Ubuntu.** Na pasta clonada ou extraída, rode `sudo bash ./Iniciar-Ubuntu.sh` com uma conta que tenha acesso ao `sudo`. Se já estiver em um terminal como root, rode `bash ./Iniciar-Ubuntu.sh`.

O inicializador verifica as dependências e instala as que faltam. Usa Snap para o PowerShell e APT para o SQLite e ferramentas de inventário. O terminal pode pedir a senha do `sudo`. Depois, a Análise Forense roda com as permissões de quem chamou o inicializador.

Use `bash ./Iniciar-Ubuntu.sh --sem-instalar` se o computador já estiver preparado ou se precisar evitar alterações nele antes da análise. As dependências já presentes são reaproveitadas. [PowerShell no Snap Store](https://snapcraft.io/install/powershell/ubuntu)

O menu do Ubuntu tem quatro modos:

| Modo | O que coleta |
| --- | --- |
| Extração Específica | Logs dos grupos selecionados. O menu oferece acesso e autenticação, execução e sistema, aplicações e serviços de contêineres. |
| Extração Completa | Journal do sistema sem filtro de grupo, com fallback para os logs de texto previstos no catálogo, conforme a disponibilidade. |
| Análise Forense | Pacote do caso com inventários, eventos, artefatos, relatório e hashes. |
| Triagem Forense | Pacote do caso com inventários voláteis e eventos prioritários. |

As extrações exportam **CSV** ou **JSON** no período escolhido. A específica gera um arquivo por grupo com resultados, e a completa reúne os eventos acessíveis em um arquivo. O painel final indica fontes sem resultados, parciais ou com erro.

## Análise forense

Escolha **Análise Forense** ou **Triagem Forense** no menu do Windows ou do Ubuntu. Para automatizar a triagem no Ubuntu, execute:

```bash
bash ./Iniciar-Ubuntu.sh -Depth Triage -Profile Full -CaseId INC-001 -Examiner Ana -Period Last6Hours -NoMenu
```

## Estrutura do projeto

A árvore lista os arquivos versionados. A pasta `output/` é gerada durante o uso e contém as exportações locais.

```text
LogHarvest/
├── .gitattributes
├── .gitignore
├── Iniciar-Ubuntu.sh
├── Iniciar-Windows.bat
├── Iniciar.bat
├── LogHarvest.ps1
├── README.md
├── UbuntuLogExtractor.ps1
├── WinLogExtractor.ps1
├── config/
│   ├── Forensic.Browsers.psd1
│   ├── Forensic.Ubuntu.psd1
│   ├── Forensic.Windows.psd1
│   └── LogCatalog.psd1
├── docs/
│   ├── arquitetura.md
│   ├── coleta-forense.md
│   ├── diagnostico.md
│   ├── extracao-windows.md
│   ├── matriz-de-cobertura.md
│   └── verificacao.md
├── src/
│   ├── Common/
│   │   ├── Runtime.psm1
│   │   └── TimeRange.psm1
│   ├── Forensics/
│   │   ├── BrowserHistory.psm1
│   │   ├── CaseArtifacts.psm1
│   │   ├── Collection.psm1
│   │   ├── CredentialReuse.psm1
│   │   ├── CredentialStorage.psm1
│   │   ├── FileArtifacts.psm1
│   │   ├── HarvestHistory.psm1
│   │   ├── PasswordChangeAudit.psm1
│   │   ├── Providers/
│   │   │   ├── Provider.Ubuntu.psm1
│   │   │   ├── Provider.Windows.psm1
│   │   │   ├── UbuntuCoverage.psm1
│   │   │   ├── WindowsFormatting.psm1
│   │   │   ├── WindowsInventory.psm1
│   │   │   ├── WindowsRegistrySnapshot.cs
│   │   │   ├── WindowsSecurityLogs.psm1
│   │   │   └── WindowsStorage.psm1
│   │   ├── SqliteSnapshot.psm1
│   │   ├── UbuntuExtraction.psm1
│   │   ├── UserProfiles.psm1
│   │   └── WindowsBrowserSqlite.cs
│   ├── Terminal/
│   │   ├── Navigation.psm1
│   │   ├── Terminal.Input.psm1
│   │   ├── Terminal.Progress.psm1
│   │   └── Terminal.Render.psm1
│   └── Windows/
│       ├── Catalog.psm1
│       ├── EventExport.psm1
│       ├── EventQuery.psm1
│       └── Extraction.psm1
└── tools/
    ├── Limpar-TesteLogHarvest.ps1
    ├── Measure-EventQuery.ps1
    ├── Measure-ForensicCollection.ps1
    ├── Test-AccountCreation.ps1
    ├── Test-ActivityCacheSnapshot.ps1
    ├── Test-BrowserSqliteFallback.ps1
    ├── Test-CredentialReuse.ps1
    ├── Test-DomainPasswordCorrelation.ps1
    ├── Test-EventQuery.ps1
    ├── Test-ForensicTriage.ps1
    ├── Test-HarvestHistory.ps1
    ├── Test-UbuntuCoverage.ps1
    ├── Test-WindowsFormatting.ps1
    ├── Test-WindowsSecurityLogs.ps1
    ├── Test-WindowsSoftwareInventory.ps1
    ├── Test-WindowsStorage.ps1
    ├── Testar-LogHarvest.bat
    └── Testar-LogHarvest.ps1
```

## Documentação

- [Matriz de cobertura](docs/matriz-de-cobertura.md) — evidências por modo, perfil e plataforma, dependências, destinos no Traceback e diagnóstico de ausências.
- [Extração no Windows](docs/extracao-windows.md) — menu, parâmetros, formatos, catálogo e solução de problemas.
- [Coleta forense](docs/coleta-forense.md) — perfis, pacote de evidências e conferência dos hashes.
- [Arquitetura](docs/arquitetura.md) — responsabilidades, fluxo de dados e pontos de extensão.
- [Verificação local](docs/verificacao.md) — testes de extração, regressão e coleta forense.
- [Diagnóstico técnico e plano de evolução](docs/diagnostico.md) — cobertura, riscos, prioridades e medição.

[zip-main]: https://github.com/elyzel/Intelligent-Log-Extractor/archive/refs/heads/main.zip
