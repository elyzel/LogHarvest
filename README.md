# LogHarvest

O LogHarvest exporta eventos locais do Windows e reúne evidências forenses no Windows e no Ubuntu.

## Início rápido no Windows

Abra `Iniciar-Windows.bat` e escolha **Extração Rápida** para exportar os metadados da última hora em CSV. Escolha **Extração Específica** para incluir as mensagens, selecionar outro intervalo ou gerar um EVTX. O destino padrão é a pasta `output`. O atalho `Iniciar.bat` também abre o inicializador do Windows.

Para automatizar, execute os comandos na pasta do projeto em Windows PowerShell 5.1 ou PowerShell 7.

```powershell
.\WinLogExtractor.ps1 -ListLogs
.\WinLogExtractor.ps1 -LogType System,Application -Quick -NoMenu
.\WinLogExtractor.ps1 -LogType System -Period Last24Hours -Level Error,Warning -MaxEvents 100 -NoMenu
```

## Início rápido no Ubuntu

No terminal do Ubuntu, entre na pasta do projeto e execute:

```bash
bash ./Iniciar-Ubuntu.sh
```

O inicializador abre o menu da **Análise Forense**. Se aparecer `PowerShell 7 (pwsh) nao encontrado`, instale o PowerShell 7 no próprio Ubuntu e confira com `pwsh --version`. [Instalação do PowerShell no Ubuntu](https://learn.microsoft.com/powershell/scripting/install/install-ubuntu)

## Análise forense

No Windows, escolha **Análise Forense** em `Iniciar-Windows.bat`. No Ubuntu, use `bash ./Iniciar-Ubuntu.sh`. A análise usa `-Depth Full` por padrão. Para priorizar inventários voláteis e eventos de alto valor, escolha **Triagem Forense** no Windows. No Ubuntu, execute:

```bash
bash ./Iniciar-Ubuntu.sh -Depth Triage -Profile Full -CaseId INC-001 -Examiner Ana -Period Last6Hours -NoMenu
```

## Documentação

- [Extração no Windows](docs/extracao-windows.md) — menu, parâmetros, formatos, catálogo e solução de problemas.
- [Coleta forense](docs/coleta-forense.md) — perfis, pacote de evidências e conferência dos hashes.
- [Arquitetura](docs/arquitetura.md) — responsabilidades, fluxo de dados e pontos de extensão.
- [Verificação local](docs/verificacao.md) — testes de extração, regressão e coleta forense.
- [Diagnóstico técnico e plano de evolução](docs/diagnostico.md) — cobertura, riscos, prioridades e medição.
