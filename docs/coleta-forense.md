# Análise forense

No Windows, abra `Iniciar.bat` e pressione Enter e selecione **Análise Forense** no menu de modos. No Ubuntu, abra um terminal na pasta do projeto com PowerShell 7 instalado e execute `pwsh -NoProfile -File ./LogHarvest.ps1`. A coleta ocorre no computador onde o processo é executado.

Escolha o perfil, informe um nome como **Caso 123**, o examinador, o período e o caminho completo de exportação. Pressione Enter no destino para usar `output`. O manifesto e o relatório mantêm o nome original, e o nome da pasta usa uma versão adequada ao sistema de arquivos. **Completo** combina os perfis. **Acesso e autenticação** prioriza sessões, contas e logs de acesso. **Persistência e execução** prioriza processos, serviços, tarefas, registros de execução e mecanismos de inicialização. Se o sistema restringir alguma fonte, o manifesto registra a coleta como parcial e indica o que faltou.

Use **[B] Voltar** nos campos, nas escolhas e na confirmação. Em um console interativo, **B** durante a coleta retorna à confirmação no próximo ponto seguro. O caso interrompido fica no destino, com estado `Cancelado` e os hashes dos arquivos gravados. Após concluir, o programa oferece abrir a pasta do caso e pergunta se deseja voltar ao menu inicial. A resposta **S** volta ao menu de modos quando a coleta foi iniciada por `Iniciar.bat`, ou ao menu de perfis quando foi iniciada diretamente com `LogHarvest.ps1`.

```powershell
.\LogHarvest.ps1 -Platform Windows -Mode Forensic -Profile Access -CaseName 'Caso 123' -Examiner 'Ana' -Period Last7Days -NoMenu
```

```bash
pwsh -NoProfile -File ./LogHarvest.ps1 -Platform Ubuntu -Mode Forensic -Profile Persistence -CaseId INC-002 -Examiner Ana -Period Last7Days -OutputPath ./output -NoMenu
```

No Windows, os três perfis incluem fontes do canal Segurança. Use um terminal elevado quando o canal estiver restrito. No Ubuntu, as permissões de leitura de `journalctl`, `/var/log`, crontabs e `lastb` variam. Rode com uma conta autorizada a ler as evidências. `-MaxEvents` limita os eventos normalizados **por fonte**, os EVTX correspondentes e as visitas **por perfil de navegador**. O journal bruto usa o período inteiro e as rotinas do Ubuntu preservam arquivos de texto e rotações inteiros, que podem conter registros fora do período. O inventário do sistema retrata o momento da coleta.

Quando o CIM falha, o coletor do Windows tenta APIs locais alternativas para conexões TCP, rede, serviços, usuários e grupos locais e informações do sistema. O inventário JSON registra `Method` e `PrimaryError` quando usa uma alternativa. Se algum dado continuar inacessível, o manifesto registra a falha ou a limitação. O estado `Vazio` indica que a leitura ocorreu e retornou zero resultados. `Ignorado` identifica um canal opcional ausente, como o Sysmon quando seu canal não existe, ou um EVTX que depende de uma consulta que falhou.

| Diretório do caso | Conteúdo |
| --- | --- |
| `00_manifest` | `case.json`, `tool-info.json`, `collection.log` e `SHA256SUMS.txt`. |
| `01_volatile` | Inventários locais, com horário UTC de captura. |
| `02_events` | Eventos normalizados em CSV e JSON, com horários UTC e local. Os perfis Completo e Acesso incluem `browser-history.csv` e `browser-history.json`. |
| `03_raw` | EVTX por fonte no Windows. Journal export, logs de texto e registros `last`/`lastb` quando disponíveis no Ubuntu. |
| `04_report` | Linha do tempo ordenada por UTC e relatório HTML com sinais para revisão humana. |

O plano usa como referência os inventários e as fontes dos scripts de coleta de incidente de Windows 10/11 e Ubuntu 24.04. Os catálogos ficam em `config/Forensic.Windows.psd1` e `config/Forensic.Ubuntu.psd1`. A coleta preserva impressões digitais de chaves SSH quando disponíveis. O pacote pode conter dados pessoais e conteúdo sensível dos próprios logs. Guarde-o em um destino com acesso restrito, de preferência em um volume dedicado ao caso.

A ferramenta apoia investigações. A coleta em um sistema em execução não substitui uma imagem ou ferramenta forense certificada, e os hashes não garantem validade legal.

## Histórico de navegação

O histórico integra os perfis **Completo** e **Acesso e autenticação**. A coleta usa o executável local `sqlite3` no `PATH`, com suporte às opções `-readonly`, `-json` e `-safe`. O manifesto registra bases encontradas que não puderam ser lidas, incluindo bloqueios do navegador e ausência do executável.

| Plataforma | Navegadores e locais pesquisados |
| --- | --- |
| Windows | Chrome, Edge, Firefox, Chromium, Brave, Vivaldi, Opera e Opera GX em diretórios padrão de `AppData`. A busca usa a lista de perfis do Windows e as pastas da conta atual. |
| Ubuntu | Chrome, Edge, Firefox, Chromium, Brave, Vivaldi e Opera em diretórios padrão dos usuários locais. Inclui os caminhos listados de Firefox e Chromium em Snap e Flatpak, além de `XDG_CONFIG_HOME` da conta atual quando definido. |

A lista de caminhos fica em [config/Forensic.Browsers.psd1](../config/Forensic.Browsers.psd1). A busca cobre bases acessíveis nos diretórios do catálogo, incluindo perfis adicionais sob esses diretórios. Instalações portáteis, caminhos personalizados fora do catálogo e navegadores com outros formatos ficam fora da cobertura. [Localização dos perfis Chromium](https://chromium.googlesource.com/chromium/src/+/HEAD/docs/user_data_dir.md)

Cada linha representa uma visita persistida e contém data em UTC, navegador, diretório do usuário, perfil, caminho da base, ID da visita, URL e título armazenado. O SQLite aplica o início e o fim inclusivos ao horário da visita. Se `-MaxEvents` for positivo, ficam as visitas mais recentes de cada base no intervalo. Os arquivos são ordenados por horário UTC e incluídos em `SHA256SUMS.txt`. O relatório e o manifesto mostram a contagem de visitas separada da contagem dos eventos do sistema.

O pacote exporta as visitas filtradas, incluindo as visíveis no WAL quando o SQLite consegue ler a base aberta. A cobertura se limita às visitas que o perfil ainda conserva, inclusive visitas sincronizadas quando gravadas localmente. Bancos completos, cookies, senhas e registros exclusivos de download ficam fora da exportação. URLs e títulos podem conter dados pessoais. [SQLite em modo WAL](https://www.sqlite.org/wal.html)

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
