# LogHarvest

O LogHarvest exporta logs locais e reúne evidências forenses no Windows e no Ubuntu.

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

## Documentação

- [Matriz de cobertura](docs/matriz-de-cobertura.md) — evidências por modo, perfil e plataforma, dependências, destinos no Traceback e diagnóstico de ausências.
- [Extração no Windows](docs/extracao-windows.md) — menu, parâmetros, formatos, catálogo e solução de problemas.
- [Coleta forense](docs/coleta-forense.md) — perfis, pacote de evidências e conferência dos hashes.
- [Arquitetura](docs/arquitetura.md) — responsabilidades, fluxo de dados e pontos de extensão.
- [Verificação local](docs/verificacao.md) — testes de extração, regressão e coleta forense.
- [Diagnóstico técnico e plano de evolução](docs/diagnostico.md) — cobertura, riscos, prioridades e medição.
