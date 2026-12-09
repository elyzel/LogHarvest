@{
    # Grupos do journal separados por + correspondem ao operador OR de journalctl.
    Sources = @(
        @{ Key = 'Authentication'; Profiles = @('Access'); Matches = @('SYSLOG_IDENTIFIER=sshd','+','SYSLOG_IDENTIFIER=sudo','+','SYSLOG_IDENTIFIER=su','+','SYSLOG_IDENTIFIER=systemd-logind','+','_SYSTEMD_UNIT=auditd.service'); Files = @('auth.log','audit/audit.log') }
        @{ Key = 'Execution'; Profiles = @('Persistence'); Matches = @('SYSLOG_IDENTIFIER=CRON','+','_SYSTEMD_UNIT=cron.service','+','_SYSTEMD_UNIT=apt-daily.service','+','_SYSTEMD_UNIT=apt-daily-upgrade.service','+','_SYSTEMD_UNIT=snapd.service','+','_TRANSPORT=kernel'); Files = @('syslog','kern.log','dpkg.log','apt/history.log') }
    )
}
