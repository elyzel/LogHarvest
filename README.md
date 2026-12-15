# LogHarvest

O LogHarvest exporta eventos locais do Windows e reúne evidências forenses no Windows e no Ubuntu.

## Início rápido no Windows

Abra `Iniciar.bat` e escolha **Extração Rápida** para exportar os metadados da última hora em CSV. Escolha **Extração Específica** para incluir as mensagens, selecionar outro intervalo ou gerar um EVTX. O destino padrão é a pasta `output`.

Para automatizar, execute os comandos na pasta do projeto em Windows PowerShell 5.1 ou PowerShell 7.

```powershell
.\WinLogExtractor.ps1 -ListLogs
.\WinLogExtractor.ps1 -LogType System,Application -Quick -NoMenu
.\WinLogExtractor.ps1 -LogType System -Period Last24Hours -Level Error,Warning -MaxEvents 100 -NoMenu
```

## Análise forense

No Windows, abra `Iniciar.bat` e escolha **Análise Forense**. No Ubuntu, use PowerShell 7.

```bash
pwsh -NoProfile -File ./LogHarvest.ps1
```

A análise forense usa `-Depth Full` por padrão. Para priorizar inventários voláteis e eventos de alto valor, escolha **Triagem Forense** no menu Windows ou execute:

```powershell
pwsh -NoProfile -File ./LogHarvest.ps1 -Depth Triage -Profile Full -CaseId INC-001 -Examiner Ana -Period Last6Hours -NoMenu
```

## Documentação

- [Extração no Windows](docs/extracao-windows.md) — menu, parâmetros, formatos, catálogo e solução de problemas.
- [Coleta forense](docs/coleta-forense.md) — perfis, pacote de evidências e conferência dos hashes.
- [Arquitetura](docs/arquitetura.md) — responsabilidades, fluxo de dados e pontos de extensão.
- [Verificação local](docs/verificacao.md) — testes de extração, regressão e coleta forense.
- [Diagnóstico técnico e plano de evolução](docs/diagnostico.md) — cobertura, riscos, prioridades e medição.
