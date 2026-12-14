@{
    Sources = @(
        @{ Key = 'SecurityAccess'; Channel = 'Security'; Profiles = @('Access'); Ids = @(4624,4625,4634,4647,4648,4672,4720,4722,4723,4724,4726,4728,4732,4740,1102) }
        @{ Key = 'SecurityExecution'; Channel = 'Security'; Profiles = @('Persistence'); Ids = @(4688,4698) }
        @{ Key = 'System'; Channel = 'System'; Profiles = @('Persistence'); Ids = @(104,7045,41,6008) }
        @{ Key = 'PowerShell'; Channel = 'Microsoft-Windows-PowerShell/Operational'; Profiles = @('Persistence'); Ids = @(4103,4104) }
        @{ Key = 'RdpSessions'; Channel = 'Microsoft-Windows-TerminalServices-LocalSessionManager/Operational'; Profiles = @('Access'); Ids = @(21,22,23,24,25) }
        @{ Key = 'RdpAuthentication'; Channel = 'Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational'; Profiles = @('Access'); Ids = @(1149) }
        @{ Key = 'Defender'; Channel = 'Microsoft-Windows-Windows Defender/Operational'; Profiles = @('Persistence'); Ids = @(1116,1117) }
        @{ Key = 'TaskScheduler'; Channel = 'Microsoft-Windows-TaskScheduler/Operational'; Profiles = @('Persistence') }
        @{ Key = 'Sysmon'; Channel = 'Microsoft-Windows-Sysmon/Operational'; Profiles = @('Persistence'); Optional = $true }
        @{ Key = 'WmiActivity'; Channel = 'Microsoft-Windows-WMI-Activity/Operational'; Profiles = @('Persistence') }
        @{ Key = 'DeviceFramework'; Channel = 'Microsoft-Windows-DriverFrameworks-UserMode/Operational'; Profiles = @('Access'); Optional = $true }
        @{ Key = 'KernelPnp'; Channel = 'Microsoft-Windows-Kernel-PnP/Configuration'; Profiles = @('Access'); Optional = $true }
        @{ Key = 'Firewall'; Channel = 'Microsoft-Windows-Windows Firewall With Advanced Security/Firewall'; Profiles = @('Access'); Optional = $true }
        @{ Key = 'WinRM'; Channel = 'Microsoft-Windows-WinRM/Operational'; Profiles = @('Access'); Optional = $true }
        @{ Key = 'SmbServer'; Channel = 'Microsoft-Windows-SMBServer/Operational'; Profiles = @('Access'); Optional = $true }
        @{ Key = 'SmbClient'; Channel = 'Microsoft-Windows-SMBClient/Connectivity'; Profiles = @('Access'); Optional = $true }
        @{ Key = 'DnsClient'; Channel = 'Microsoft-Windows-DNS-Client/Operational'; Profiles = @('Access'); Optional = $true }
        @{ Key = 'Bits'; Channel = 'Microsoft-Windows-Bits-Client/Operational'; Profiles = @('Persistence'); Optional = $true }
        @{ Key = 'AppLocker'; Channel = 'Microsoft-Windows-AppLocker/EXE and DLL'; Profiles = @('Persistence'); Optional = $true }
        @{ Key = 'CodeIntegrity'; Channel = 'Microsoft-Windows-CodeIntegrity/Operational'; Profiles = @('Persistence'); Optional = $true }
        @{ Key = 'ApplicationExperience'; Channel = 'Microsoft-Windows-Application-Experience/Program-Telemetry'; Profiles = @('Persistence'); Optional = $true }
    )
}
