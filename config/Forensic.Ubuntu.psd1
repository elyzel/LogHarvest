@{
    # Grupos do journal separados por + correspondem ao operador OR de journalctl.
    Sources = @(
        @{ Key = 'Authentication'; Profiles = @('Access'); Matches = @('SYSLOG_IDENTIFIER=sshd','+','SYSLOG_IDENTIFIER=sudo','+','SYSLOG_IDENTIFIER=su','+','SYSLOG_IDENTIFIER=systemd-logind','+','_SYSTEMD_UNIT=auditd.service'); Files = @('auth.log','audit/audit.log'); Tier = 1; Priority = 10; Reason = 'Autenticação, sudo e auditoria'; TriageRawFiles = @('wtmp','btmp','lastlog') }
        @{ Key = 'Execution'; Profiles = @('Persistence'); Matches = @('SYSLOG_IDENTIFIER=CRON','+','_SYSTEMD_UNIT=cron.service','+','_SYSTEMD_UNIT=apt-daily.service','+','_SYSTEMD_UNIT=apt-daily-upgrade.service','+','_SYSTEMD_UNIT=snapd.service','+','_TRANSPORT=kernel'); Files = @('syslog','kern.log','dpkg.log','apt/history.log'); Tier = 1; Priority = 20; Reason = 'Cron, kernel e mudanças de pacotes' }
        @{ Key = 'Applications'; Profiles = @('Access'); Matches = @('_SYSTEMD_UNIT=apache2.service','+','_SYSTEMD_UNIT=nginx.service','+','_SYSTEMD_UNIT=postfix.service','+','_SYSTEMD_UNIT=dovecot.service','+','_SYSTEMD_UNIT=fail2ban.service','+','_SYSTEMD_UNIT=ufw.service','+','_SYSTEMD_UNIT=apparmor.service','+','_SYSTEMD_UNIT=cloud-init.service','+','_SYSTEMD_UNIT=cloud-init-local.service','+','_SYSTEMD_UNIT=cloud-final.service'); Files = @(); Tier = 2; Priority = 100; Reason = 'Contexto de aplicações e serviços' }
        @{ Key = 'Containers'; Profiles = @('Persistence'); Matches = @('_SYSTEMD_UNIT=docker.service','+','_SYSTEMD_UNIT=containerd.service'); Files = @(); Tier = 1; Priority = 30; Reason = 'Atividade dos serviços de contêineres' }
    )
    Inventory = @(
        @{ Key = 'conexoes'; Tier = 0; Priority = 10; Reason = 'Sockets ativos' }
        @{ Key = 'processos'; Tier = 0; Priority = 20; Reason = 'Processos e árvores em execução' }
        @{ Key = 'sessoes'; Tier = 0; Priority = 30; Reason = 'Sessões ativas' }
        @{ Key = 'neighbors'; Tier = 0; Priority = 40; Reason = 'Vizinhos da rede' }
        @{ Key = 'routes'; Tier = 0; Priority = 50; Reason = 'Rotas correntes' }
        @{ Key = 'servicos'; Tier = 0; Priority = 60; Reason = 'Serviços e estado' }
        @{ Key = 'timers'; Tier = 0; Priority = 70; Reason = 'Tarefas agendadas pelo systemd' }
        @{ Key = 'crontabs'; Tier = 0; Priority = 80; Reason = 'Tarefas agendadas pelo cron' }
        @{ Key = 'kernel-modules'; Tier = 0; Priority = 90; Reason = 'Módulos do kernel carregados' }
        @{ Key = 'firewall-ufw'; Tier = 0; Priority = 100; Reason = 'Estado do firewall UFW'; Optional = $true; Profiles = @('Access'); Requires = 'ufw' }
        @{ Key = 'firewall-iptables'; Tier = 0; Priority = 101; Reason = 'Regras do iptables'; Optional = $true; Profiles = @('Access'); Requires = 'iptables' }
        @{ Key = 'firewall-nft'; Tier = 0; Priority = 102; Reason = 'Regras do nftables'; Optional = $true; Profiles = @('Access'); Requires = 'nft' }
        @{ Key = 'containers'; Tier = 0; Priority = 110; Reason = 'Contêineres presentes e seu estado'; Optional = $true; Profiles = @('Persistence'); Requires = 'Docker e socket local' }
        @{ Key = 'container-logs'; Tier = 0; Priority = 120; Reason = 'Logs locais dos contêineres no intervalo'; Optional = $true; Profiles = @('Persistence'); Requires = 'Docker e socket local' }
    )
}
