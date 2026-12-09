@{
    # A ordem das entradas define a ordem do menu.
    Logs = @(
        @{ Key = 'System'; Nome = 'Sistema'; Descricao = 'Eventos do Windows e de seus componentes'; LogName = 'System'; RequerAdmin = $false }
        @{ Key = 'Application'; Nome = 'Aplicação'; Descricao = 'Eventos publicados por aplicativos'; LogName = 'Application'; RequerAdmin = $false }
        @{ Key = 'Security'; Nome = 'Segurança geral'; Descricao = 'Auditoria de segurança do Windows'; LogName = 'Security'; RequerAdmin = $true }
        @{ Key = 'Logons'; Nome = 'Logons com sucesso e falha'; Descricao = 'Tentativas de entrada em contas'; LogName = 'Security'; Ids = @(4624, 4625); RequerAdmin = $true }
        @{ Key = 'LogoffAndLockout'; Nome = 'Logoff e bloqueio de conta'; Descricao = 'Encerramento de sessões e bloqueios'; LogName = 'Security'; Ids = @(4634, 4647, 4740); RequerAdmin = $true }
        @{ Key = 'ServiceInstall'; Nome = 'Instalação de serviços'; Descricao = 'Registro de novos serviços do Windows'; LogName = 'System'; Ids = @(7045); RequerAdmin = $false }
        @{ Key = 'UnexpectedShutdown'; Nome = 'Desligamento inesperado / BSOD'; Descricao = 'Desligamentos anormais e verificações de erro'; LogName = 'System'; Ids = @(41, 6008, 1001); RequerAdmin = $false }
        @{ Key = 'WindowsUpdate'; Nome = 'Windows Update'; Descricao = 'Atividade do cliente Windows Update'; LogName = 'Microsoft-Windows-WindowsUpdateClient/Operational'; RequerAdmin = $false }
        @{ Key = 'PowerShell'; Nome = 'PowerShell'; Descricao = 'Módulos e blocos de script registrados'; LogName = 'Microsoft-Windows-PowerShell/Operational'; Ids = @(4103, 4104); RequerAdmin = $false }
        @{ Key = 'TaskScheduler'; Nome = 'Agendador de Tarefas'; Descricao = 'Atividade de tarefas agendadas'; LogName = 'Microsoft-Windows-TaskScheduler/Operational'; RequerAdmin = $false }
        @{ Key = 'RDP'; Nome = 'RDP'; Descricao = 'Eventos de sessão dos Serviços de Área de Trabalho Remota'; LogName = 'Microsoft-Windows-TerminalServices-LocalSessionManager/Operational'; RequerAdmin = $false }
        @{ Key = 'Defender'; Nome = 'Windows Defender'; Descricao = 'Atividade operacional do Microsoft Defender'; LogName = 'Microsoft-Windows-Windows Defender/Operational'; RequerAdmin = $false }
        @{ Key = 'All'; Nome = 'Todos os logs ativos'; Descricao = 'Canais habilitados com eventos'; LogName = '*'; RequerAdmin = $false }
    )
}
