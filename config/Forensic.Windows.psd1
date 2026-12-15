@{
    Sources = @(
        @{ Key = 'SecurityAccess'; Channel = 'Security'; Profiles = @('Access'); Ids = @(4624,4625,4634,4647,4648,4672,4720,4722,4723,4724,4726,4728,4732,4740,1102); Tier = 1; Priority = 10; Reason = 'Autenticação, contas e limpeza de logs' }
        @{ Key = 'SecurityPolicy'; Channel = 'Security'; Profiles = @('Access'); Ids = @(4719,4725,4738,4756,4798,4799); Tier = 1; Priority = 11; TriageOnly = $true; Reason = 'Política de auditoria e alterações de contas e grupos' }
        @{ Key = 'SecurityNetwork'; Channel = 'Security'; Profiles = @('Access'); Ids = @(4768,4769,4771,4776,5140,5145); Tier = 1; Priority = 12; TriageOnly = $true; Reason = 'Kerberos, credenciais e acessos a compartilhamentos' }
        @{ Key = 'SecurityExecution'; Channel = 'Security'; Profiles = @('Persistence'); Ids = @(4688,4698); Tier = 1; Priority = 20; Reason = 'Processos, serviços e tarefas'; TriageIds = @(4688,4697,4698,4699,4702) }
        @{ Key = 'System'; Channel = 'System'; Profiles = @('Persistence'); Ids = @(104,7045,41,6008); Tier = 1; Priority = 30; Reason = 'Serviços, reinicializações e limpeza de logs'; TriageIds = @(104,7045,7034,7036,7040,41,6005,6006,6008,1074) }
        @{ Key = 'PowerShell'; Channel = 'Microsoft-Windows-PowerShell/Operational'; Profiles = @('Persistence'); Ids = @(4103,4104); Tier = 1; Priority = 40; Reason = 'Execução de scripts'; TriageIds = @(4103,4104,4105,4106) }
        @{ Key = 'RdpSessions'; Channel = 'Microsoft-Windows-TerminalServices-LocalSessionManager/Operational'; Profiles = @('Access'); Ids = @(21,22,23,24,25); Tier = 1; Priority = 60; Reason = 'Sessões remotas' }
        @{ Key = 'RdpAuthentication'; Channel = 'Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational'; Profiles = @('Access'); Ids = @(1149); Tier = 1; Priority = 61; Reason = 'Autenticação RDP' }
        @{ Key = 'Defender'; Channel = 'Microsoft-Windows-Windows Defender/Operational'; Profiles = @('Persistence'); Ids = @(1116,1117); Tier = 1; Priority = 45; Reason = 'Detecções e mudanças na proteção'; TriageIds = @(1116,1117,1121,5001,5007,5010,5012) }
        @{ Key = 'TaskScheduler'; Channel = 'Microsoft-Windows-TaskScheduler/Operational'; Profiles = @('Persistence'); Tier = 1; Priority = 80; Reason = 'Registro e execução de tarefas'; TriageIds = @(106,140,141,200,201) }
        @{ Key = 'Sysmon'; Channel = 'Microsoft-Windows-Sysmon/Operational'; Profiles = @('Persistence'); Optional = $true; Tier = 1; Priority = 50; Reason = 'Processos, arquivos, rede e DNS'; TriageIds = @(1,3,7,8,10,11,12,13,14,19,20,21,22,25) }
        @{ Key = 'WmiActivity'; Channel = 'Microsoft-Windows-WMI-Activity/Operational'; Profiles = @('Persistence'); Tier = 1; Priority = 81; Reason = 'Atividade WMI'; TriageIds = @(5857,5858,5859,5860,5861) }
        @{ Key = 'DeviceFramework'; Channel = 'Microsoft-Windows-DriverFrameworks-UserMode/Operational'; Profiles = @('Access'); Optional = $true; Tier = 2; Priority = 200; Reason = 'Atividade de dispositivos' }
        @{ Key = 'KernelPnp'; Channel = 'Microsoft-Windows-Kernel-PnP/Configuration'; Profiles = @('Access'); Optional = $true; Tier = 2; Priority = 210; Reason = 'Configuração de dispositivos' }
        @{ Key = 'Firewall'; Channel = 'Microsoft-Windows-Windows Firewall With Advanced Security/Firewall'; Profiles = @('Access'); Optional = $true; Tier = 1; Priority = 70; Reason = 'Mudanças de política de firewall'; TriageIds = @(2004,2005,2006,2033) }
        @{ Key = 'WinRM'; Channel = 'Microsoft-Windows-WinRM/Operational'; Profiles = @('Access'); Optional = $true; Tier = 1; Priority = 63; Reason = 'Gerenciamento remoto' }
        @{ Key = 'SmbServer'; Channel = 'Microsoft-Windows-SMBServer/Operational'; Profiles = @('Access'); Optional = $true; Tier = 1; Priority = 65; Reason = 'Atividade do servidor SMB' }
        @{ Key = 'SmbClient'; Channel = 'Microsoft-Windows-SMBClient/Connectivity'; Profiles = @('Access'); Optional = $true; Tier = 1; Priority = 66; Reason = 'Conexões do cliente SMB' }
        @{ Key = 'DnsClient'; Channel = 'Microsoft-Windows-DNS-Client/Operational'; Profiles = @('Access'); Optional = $true; Tier = 1; Priority = 75; Reason = 'Resolução de nomes' }
        @{ Key = 'Bits'; Channel = 'Microsoft-Windows-Bits-Client/Operational'; Profiles = @('Persistence'); Optional = $true; Tier = 1; Priority = 82; Reason = 'Transferências BITS' }
        @{ Key = 'AppLocker'; Channel = 'Microsoft-Windows-AppLocker/EXE and DLL'; Profiles = @('Persistence'); Optional = $true; Tier = 1; Priority = 83; Reason = 'Controle de execução de binários' }
        @{ Key = 'CodeIntegrity'; Channel = 'Microsoft-Windows-CodeIntegrity/Operational'; Profiles = @('Persistence'); Optional = $true; Tier = 1; Priority = 84; Reason = 'Integridade de código' }
        @{ Key = 'ApplicationExperience'; Channel = 'Microsoft-Windows-Application-Experience/Program-Telemetry'; Profiles = @('Persistence'); Optional = $true; Tier = 1; Priority = 85; Reason = 'Telemetria de execução' }
        @{ Key = 'PowerShellClassic'; Channel = 'Windows PowerShell'; Profiles = @('Persistence'); Optional = $true; Tier = 1; Priority = 41; TriageOnly = $true; Ids = @(400,403,600,800); Reason = 'Sessões e provedores do PowerShell clássico' }
        @{ Key = 'RdpCore'; Channel = 'Microsoft-Windows-RemoteDesktopServices-RdpCoreTS/Operational'; Profiles = @('Access'); Optional = $true; Tier = 1; Priority = 62; TriageOnly = $true; Ids = @(98,131,140); Reason = 'Transporte RDP' }
        @{ Key = 'SmbServerSecurity'; Channel = 'Microsoft-Windows-SMBServer/Security'; Profiles = @('Access'); Optional = $true; Tier = 1; Priority = 64; TriageOnly = $true; Reason = 'Segurança do servidor SMB' }
    )
    Inventory = @(
        @{ Key = 'conexoes-tcp'; Tier = 0; Priority = 10; Reason = 'Conexões ativas' }
        @{ Key = 'processos'; Tier = 0; Priority = 20; Reason = 'Processos e árvores em execução' }
        @{ Key = 'sessoes'; Tier = 0; Priority = 30; Reason = 'Sessões ativas' }
        @{ Key = 'cache-dns'; Tier = 0; Priority = 40; Reason = 'Resoluções em cache' }
        @{ Key = 'arp-neighbors'; Tier = 0; Priority = 50; Reason = 'Vizinhos da rede' }
        @{ Key = 'routes'; Tier = 0; Priority = 60; Reason = 'Rotas correntes' }
        @{ Key = 'servicos'; Tier = 0; Priority = 70; Reason = 'Serviços e estado' }
        @{ Key = 'tarefas-agendadas'; Tier = 0; Priority = 80; Reason = 'Tarefas e ações configuradas' }
    )
}
