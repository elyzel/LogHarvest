# Diagnóstico técnico do LogHarvest

Base da revisão: commit `a8a05f1`. O laboratório local é Windows, com Windows PowerShell 5.1 e PowerShell 7.7. A execução WSL não estava disponível na sessão de teste. A avaliação do Ubuntu se baseia no código, nos planos e na documentação das ferramentas.

## Resumo executivo

A prioridade é preservar os resultados disponíveis quando uma fonte falha. No Windows PowerShell 5.1, reproduzi a interrupção de `All` por `NoMatchingEventsFound`. A consulta não chegou ao exportador TXT. No PowerShell 7, a mesma janela histórica retornou zero registros e um aviso de disponibilidade. Esta é uma falha de confiabilidade observada. Os pontos de desempenho abaixo identificam trabalho e alocações no código. A contribuição de cada um para o tempo total ainda precisa de medição.

## Arquitetura e fluxo atual

| Componente | Responsabilidade e dependências |
| --- | --- |
| `Iniciar.bat`, `WinLogExtractor.ps1`, `LogHarvest.ps1` | Entradas interativas e automáticas, escolhas de período e destino, validação da plataforma e elevação no Windows. |
| `src/Common` e `src/Terminal` | Permissões, tempo, destino, diagnóstico textual, menus, progresso e cancelamento cooperativo. |
| `config` e `src/Windows/Catalog.psm1` | Catálogo de canais, filtros, perfis forenses e caminhos de navegadores. |
| `EventQuery`, `Extraction`, `EventExport` | Consulta nativa por canal com `Get-WinEvent`, normalização, ordenação, exportação e validação de EVTX via `wevtutil` e releitura. |
| `Collection`, `CaseArtifacts`, provedores | Inventários, normalização, arquivos brutos, relatório, manifesto e hashes. O Windows reutiliza a consulta de eventos. O Ubuntu usa utilitários locais conforme disponibilidade. |
| `BrowserHistory`, `UserProfiles`, `CredentialStorage` | Descoberta local de perfis, consultas SQLite e inventário de presença de repositórios e políticas. |
| `FileArtifacts`, `PasswordChangeAudit` | Cópia de artefatos por plano e correlação de eventos de troca de senha. |

A extração percorre as fontes e publica um arquivo por fonte com resultado. `All` é uma fonte lógica com vários canais e um arquivo agregado. A coleta forense faz inventários, consulta eventos, exporta brutos, reúne arquivos complementares, gera as saídas consolidadas e fecha o pacote. O terminal recebe estados de cada camada, mas parte desses estados ainda depende de mensagens livres.

## Constatações, hipóteses e riscos

| ID | Evidência | Impacto | Pri. |
| --- | --- | --- | --- |
| D01 | Reprodução nativa de `NoMatchingEventsFound` interrompendo `All` no 5.1. A consulta isolada de um canal vazio pode funcionar. | O arquivo agregado pode deixar de ser publicado mesmo com outros canais elegíveis. | P0 |
| D02 | O histórico lista a criação dos arquivos de navegador como completa mesmo quando as consultas falham e as saídas ficam vazias. | A existência do arquivo pode ser interpretada como cobertura confirmada. | P1 |
| D03 | O EVTX é validado por conjunto de IDs. Divergências descartam o temporário. A validação atual não compara conteúdo ou proveniência além da consulta e dos IDs. | O teste protege contra registros ausentes ou extras. Aumentar a garantia exige uma identidade de referência estável. | P0 |
| D04 | `case.json`, `collection.log` e `WinLogExtractor.log` gravam mensagens livres. O inventário de cobertura é separado. | Pesquisa por causa e recuperação é frágil. Diagnósticos incluem caminhos e podem expor detalhes desnecessários. | P1 |
| D05 | A sincronização do relógio, a retenção, a disponibilidade de auditoria e a cópia de arquivos em uso dependem do host. No caso reportado, havia serviço de hora parado, canais desabilitados e Amcache em uso. | A cobertura temporal e a completude precisam ser demonstradas por fonte. | P1 |
| D06 | A rotina forense usa arquivos JSON consolidados; a publicação temporária é aplicada ao SHA-256 e à extração Windows, enquanto `Write-CaseJson` grava direto. | Interrupção durante uma gravação pode deixar uma saída forense incompleta. Falta validar cenários de I/O e cancelamento. | P0 |
| D07 | O alerta de sequência usa máquina, conta e IP. A auditoria de troca usa SID ou domínio e conta. Ambas dependem de janela, retenção e eventos disponíveis. | Um indício pode ter causa legítima ou perder contexto. O mesmo nome de conta em domínios diferentes merece teste específico no alerta de sequência. | P1 |

**Hipóteses para medir.** A enumeração de canais e a renderização de mensagens podem dominar a consulta ampla. A pressão de memória pode vir da retenção simultânea de eventos por fonte, linhas normalizadas e JSON. A vantagem de paralelizar estágios de leitura pode desaparecer por concorrência de I/O ou por afetar a ordem de aquisição. O custo de hash, assinatura e enumeração de módulos de processos também precisa ser medido antes de qualquer mudança de cobertura.

## Matriz de custos

| Estágio | Trabalho observado | Medição proposta |
| --- | --- | --- |
| Consulta Windows | Leitura sequencial, formatação de mensagens e resolução de SIDs no modo detalhado. | Tempo de enumeração, consulta e normalização, contagem e avisos por canal, comparação com `-Quick`. |
| Ordenação | Seleção repetida do limite global e ordenação final por data e RecordId. | Tempo e pico de memória com limite zero e positivo. Comparar as chaves de ordenação em empates entre canais. |
| Exportação | CSV/TXT escrevem linhas depois da consulta. JSON materializa o conjunto serializado. | Tempo, bytes, pico de memória e equivalência de registros por formato. |
| EVTX | Segunda leitura da origem com `wevtutil`, seguida de releitura do arquivo para validar IDs. | Medir exportação e validação separadamente com uma fonte estável e uma fonte sujeita a rotação. |
| Pacote forense | Mantém eventos normalizados em memória, copia arquivos e calcula os hashes depois da gravação. | Tempo por coletor, bytes brutos e normalizados, pico de memória, tempo de manifesto e hashes. |

## Cobertura forense

| Área | Cobertura implementada | Lacuna ou limite |
| --- | --- | --- |
| Windows | Canais selecionados, EVTX por fonte, inventários de processos, serviços, rede, Registro, tarefas e artefatos como Prefetch, Jump Lists, Amcache, SRUM e lixeira. | Retenção e auditoria locais limitam os eventos. Amcache/SRUM dependem da cópia consistente. Aquisição offline de hives, NTFS, RAM e VSS está fora da cobertura atual de aquisição. |
| Ubuntu | Journal, logs de texto e rotações, autenticação, configurações, persistência, inventários e Docker pelo socket local quando aplicável. | Arquivos copiados inteiros podem exceder o período. Cobertura varia com permissões, retenção, journal, formato das rotações, utilitários e driver de logs dos contêineres. [`journalctl` no Ubuntu 24.04](https://manpages.ubuntu.com/manpages/noble/man1/journalctl.1.html) |
| Navegadores | Motores Chromium e Firefox, visitas e downloads limitados por perfil, contexto complementar e arquivos de sessão inventariados. | A leitura usa `sqlite3` ou, para Chromium em Windows compatível, `winsqlite3.dll`. Perfis voláteis ou sem registros locais ficam fora. Leitura das bases WAL depende da disponibilidade dos arquivos auxiliares e das condições do SQLite. [Dependências e fallback](coleta-forense.md#histórico-de-navegação) · [SQLite e WAL](https://www.sqlite.org/wal.html) |
| Autenticação | Eventos locais de acesso, sequência de falhas seguidas de sucesso, correlação de trocas bem-sucedidas 4723/4724 com falhas 4625 aplicáveis, além da leitura de autenticação no Ubuntu. | A aquisição local pode não conter os eventos no controlador de domínio ou provedor de identidade. Correlacionar pelo identificador e domínio quando disponíveis. Validar diferenças de horário, endereços intermediários e empates. |
| Integridade | Hashes do pacote e dos arquivos de código, índice de origem e validação de IDs EVTX antes da publicação. | O manifesto não é assinado. Hash de um objeto adquirido não confirma que toda a fonte foi capturada. A cobertura e a integridade precisam de verificações próprias. |

O modelo de aquisição deve registrar separadamente consulta temporal, cópia integral, cópia por última gravação e inventário instantâneo. As fontes opcionais devem aparecer com motivo. Para cópias de bases em uso, avaliar a consistência do conjunto e o FQID/código de compartilhamento antes de recomendar nova tentativa ou aquisição offline. A escolha sobre VSS deve preservar a origem e documentar a data do snapshot.

## Evolução técnica

Manter as entradas e os provedores atuais. Primeiro, padronizar os diagnósticos emitidos por nó de aquisição. Em seguida, introduzir métricas no orquestrador e separar resultados volumosos da memória do relatório. A concorrência deve começar com leituras independentes e limite configurável, depois de validar encerramento, consumo de memória e impacto em I/O. Preservar ordem das fases voláteis, propriedade de cada arquivo por uma única tarefa e ordenação final determinística. Para grandes volumes, avaliar escrita incremental de JSON e ordenação externa ou seleção limitada com desempate equivalente. Preservar o contrato dos formatos atuais.

### Gestão de falhas e armazenamento

Usar uma taxonomia independente do idioma, baseada em FQID, tipo de exceção, código nativo e contexto. Persistir ocorrências em JSONL por execução ou caso. Campos mínimos: identificador de execução e de ocorrência, hora UTC, host, versão, etapa, fonte, código, tipo nativo, impacto na cobertura e decisão de recuperação. Para recorrência, calcular a impressão digital a partir de código, fase e identificador normalizado da fonte. Mensagens e caminhos passam por sanitização antes de entrar em um diagnóstico pesquisável. Evidência original permanece separada de diagnóstico, métrica, limitação e sinal forense.

| Estado ou código inicial | Uso e orientação |
| --- | --- |
| `NoMatchingEventsFound` | Estado esperado da consulta, sem código de falha. Continuar os outros canais. |
| `LH-ACC-001` | Acesso negado. Confirmar a conta e as permissões da fonte. |
| `LH-SRC-002` | Fonte desabilitada. Registrar a indisponibilidade e a política vigente. |
| `LH-EVT-001` | Erro de consulta. Preservar fontes independentes e registrar o ID nativo. |
| `LH-EVT-003` | EVTX divergente. Descartar a publicação e avaliar mudança na origem. |
| `LH-FIL-002` | Arquivo em uso. Avaliar snapshot consistente ou aquisição offline autorizada. |
| `LH-DEP-002` | SQLite indisponível. Verificar executável e opções na sessão do coletor. |
| `LH-INT-002` | Validação ou fechamento do pacote falhou. Indicar integridade pendente. |

TXT segue útil como log operacional. CSV atende exportação tabular de diagnósticos já consolidados. JSON fica no manifesto do caso. JSONL suporta append e pesquisa local em PowerShell sem dependência adicional. SQLite pode indexar cópias dos diagnósticos por código, host, versão, fonte e recorrência depois de medir o volume. O índice deve poder ser reconstruído a partir do JSONL e não precisa fazer parte do pacote de evidências.

### Plano priorizado

| ID | Entrega | Esforço | Risco e condição de avanço |
| --- | --- | --- | --- |
| P0.1 | Corrigir consulta agregada vazia, preservar erros reais e adicionar regressão nas duas versões de PowerShell. | Baixo | Exercitar canal vazio antes e depois de canal válido, acesso negado e cancelamento. |
| P0.2 | Registrar duração das fases e validar I/O, publicação, cancelamento e hashes. | Médio | Comparar arquivo a arquivo, inclusive destinos com erro e pacote incompleto. |
| P1.1 | Estruturar falhas, cobertura por canal e pesquisa em JSONL. | Médio | Preservar log e esquema existentes. Não criar dependência de SQLite para diagnóstico. |
| P1.2 | Separar aquisição de gravação no histórico de navegação e ampliar os testes de correlação. | Médio | Validar Chromium, Firefox, WAL, bloqueio, relógio e dados vazios. |
| P2.1 | Medir materialização e ordenação, testar streaming e limites. | Médio | Comparar IDs, ordenação, valores, erros, arquivos e limites com a linha de base. |
| P2.2 | Avaliar concorrência limitada e checkpoints atômicos. | Alto | Medir picos de memória e I/O e exercitar cancelamento, retomada e fontes que mudam. |
| P3.1 | Avaliar aquisição offline e novas fontes de alto valor. | Alto | Exigir autorização, corpus controlado e documentação de proveniência. |

### Benchmark e critérios de aceitação

Usar um corpus estável consentido, em um host de teste, com aproximadamente 1 mil, 10 mil, 100 mil e 1 milhão de eventos quando disponíveis. Rodar cada cenário comparável pelo menos três vezes e registrar versão, filtros, formatos e privacidade da saída. Medir medianas e faixa. Exercitar consulta individual, múltiplos canais, `All`, `-Quick`, os cinco formatos, coleta forense Windows/Ubuntu, navegador, cancelamento, acesso negado e espaço insuficiente. Os cenários simulados validam lógica e não compõem o benchmark de desempenho nativo. Pester pode complementar o conjunto. Uma regressão de aquisição deve poder rodar sem instalar módulos.

| Critério | Verificação |
| --- | --- |
| Cobertura | Cada fonte tem estado e razão verificáveis. Ausência esperada fica separada de restrição e falha. |
| Equivalência | Mesmos limites e filtros, chaves de registros, ordenação, codificação, campos e formato. |
| Integridade | Todo arquivo publicado tem a validação aplicável. Divergências de EVTX e hashes são testadas. |
| Resiliência | Falha isolada preserva resultados de outras fontes. Cancelamento preserva saídas já publicadas. |
| Compatibilidade | Testes no Windows PowerShell 5.1, PowerShell 7 no Windows e PowerShell 7 no Ubuntu 24.04. |
| Desempenho | Somente atribuir ganhos após medidas comparáveis. A meta de 30–50% se aplica a gargalos confirmados. |

## Primeiro incremento aplicado

| Arquivo e função | Alteração e resultado | Risco, teste e reversão |
| --- | --- | --- |
| `src/Windows/EventQuery.psm1`, `Invoke-LogQuery` | Captura os erros do cmdlet por canal. `NoMatchingEventsFound` deixa o fluxo seguir. Erros reais continuam como avisos em `All` ou exceções na consulta individual. A função pode devolver o estado e os IDs de erro de cada canal. | Risco de ocultar erro real ou cancelamento. Validado com fontes vazias antes e depois de fontes válidas, acesso negado, cancelamento, limite e ordem. Reverter o diff da função junto aos consumidores do novo parâmetro. |
| `src/Windows/Extraction.psm1`, `Invoke-WindowsLogExport`, e `WinLogExtractor.ps1`, resumo final | Distingue vazio com cobertura suficiente de execução incompleta. Se alguma consulta ocorreu, mas houve restrição e zero linhas publicadas, o resumo mostra cobertura parcial. O resultado da função contém as etapas por canal. | Risco de regressão da classificação final. Validados os estados vazio, parcial e falha. Reverter os diffs de apresentação e classificação junto ao parâmetro opcional da consulta. |
| `tools/Test-EventQuery.ps1` e `tools/Measure-EventQuery.ps1` | Regressão controlada, integração nativa opcional e comparativo com o commit-base. | Os testes nativos usam um período fixo e dependem dos canais e das permissões locais. A regressão controlada não depende disso. Remover os scripts apenas se a revisão for revertida por inteiro. |
| `README.md` e `docs/` | Registra o diagnóstico, a mudança de comportamento, o procedimento de verificação e as lacunas. | Atualizar as instruções junto de uma eventual reversão funcional. |

### Linha de base e resultados

Três execuções por cenário e versão de código, no mesmo host, com `-Quick`. A janela histórica de `All` consultou 01–02/01/2000, com limite 1. O cenário System usou 07–14/12/2026, com limite 25. As células mostram mediana e faixa em milissegundos.

| PowerShell e cenário | Antes | Depois | Resultado observado |
| --- | ---: | ---: | --- |
| Windows PowerShell 5.1, `All` histórico | 2.912 (2.835–4.021) | 5.319 (5.250–5.847) | Antes a execução abortava nas três tentativas. Depois as três terminaram a consulta, com zero eventos e um aviso. |
| Windows PowerShell 5.1, System | 118 (98–156) | 95 (87–134) | Os mesmos 25 registros, na mesma ordem, em todas as execuções. |
| PowerShell 7.7, `All` histórico | 5.857 (5.390–7.097) | 6.153 (5.858–7.092) | As duas versões concluíram a consulta, com zero eventos e um aviso. |
| PowerShell 7.7, System | 140 (125–191) | 135 (135–147) | Os mesmos 25 registros, na mesma ordem, em todas as execuções. |

A diferença no modo agregado do Windows PowerShell 5.1 compara uma interrupção com uma consulta que termina. Os intervalos do cenário System variam e a amostra é pequena para atribuir ganho de desempenho. Esta linha de base mede a consulta. O consumo de memória, os volumes maiores e os tempos por formato e estágio ficam para a próxima medição.

O teste nativo com `-Native` passou nos dois PowerShells. Publicou dois registros de System em TXT e em EVTX, exercitando o caminho de validação nativa. Em `All`, consultou 137 canais, retornou zero registros e manteve um aviso de cobertura, com estado final **Parcial** e nenhum TXT publicado. O teste controlado também passou nas duas versões. Permanecem pendentes a matriz de volumes e formatos, a coleta Ubuntu em ambiente compatível e os testes de destino cheio, rotação, retomada e concorrência.

## Benchmark forense de 500 eventos

Foram feitas 12 execuções nativas no mesmo host, três por combinação de PowerShell e profundidade. O benchmark isolou o canal Windows `System`, usou o perfil `Persistence` e aplicou a mesma janela (`2026-12-07T03:00:00Z` a `2026-12-14T03:00:00Z`) e o mesmo limite de 500 eventos. Os dois modos usaram o mesmo plano de teste para esse canal, sem filtros distintos de ID, outros canais ou inventários. As saídas incluíram EVTX, CSV, JSON e HTML.

As células mostram a mediana e a faixa observada em milissegundos.

| PowerShell | Modo | Até publicar o EVTX | Coleta e fechamento | Hash e gravação do ledger |
| --- | --- | ---: | ---: | ---: |
| 5.1.26100.10248 | Full | 3.936 (3.870–5.032) | 4.633 (4.628–6.230) | 77,7 (68,6–122,4) |
| 5.1.26100.10248 | Triage | 2.992 (2.722–3.786) | 3.951 (3.858–5.268) | 122,8 (110,0–180,8) |
| 7.7.0 | Full | 3.146 (3.069–3.854) | 3.871 (3.616–4.926) | 82,1 (55,4–127,0) |
| 7.7.0 | Triage | 1.999 (1.937–2.522) | 2.575 (2.518–3.774) | 116,1 (78,6–142,2) |

O tempo até o EVTX usa o registro de publicação em `collection.log`, após a validação nativa. O tempo total inclui o fechamento do pacote. A coluna do ledger mede o cálculo dos hashes dos artefatos registrados, a serialização e a gravação das linhas.

`Triage` reduziu a mediana até o EVTX em **24,0%** no 5.1 e **36,5%** no 7.7. A mediana do tempo total caiu **14,7%** e **33,5%**, respectivamente. As faixas do tempo total se sobrepõem nos dois PowerShells. São resultados de três amostras por modo em um único canal, suficientes para descrever o cenário medido. O ganho em uma coleta multicanal ainda precisa ser medido.

**Equivalência dos EVTX.** Cada um dos 12 arquivos continha os mesmos 500 registros de `System`, na mesma ordem de leitura por `Get-WinEvent -Path`. O script comparou a sequência de `RecordId` entre as três execuções de cada combinação, sem reordená-la. As quatro combinações produziram o mesmo `SelectionSha256` da sequência, `chOk8ITfKM++Mq8mRNh298iSPuRGLMOyZZ5z5wZEyQE=` (Base64). Também passaram a conferência dos hashes de artefatos do ledger, dos checksums do pacote e dos totais do manifesto e do terminal.

Para reproduzir no Windows, `pwsh.exe` deve apontar para a série 7.7.

```powershell
foreach ($exe in 'powershell.exe', 'pwsh.exe') {
    foreach ($depth in 'Full', 'Triage') {
        & $exe -NoProfile -File .\tools\Measure-ForensicCollection.ps1 -Runs 3 -Depth $depth -MaxEvents 500 `
            -Start '2026-12-07T00:00:00' -End '2026-12-14T00:00:00'
    }
}
```

As datas no comando são locais. Compare `PowerShell`, `StartUtc`, `EndUtc` e `SelectionSha256` entre as saídas.
