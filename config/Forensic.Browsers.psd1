@{
    Windows = @(
        @{ Name = 'Chrome'; Engine = 'Chromium'; Base = 'Local'; Paths = @('Google/Chrome/User Data','Google/Chrome Beta/User Data','Google/Chrome Dev/User Data','Google/Chrome SxS/User Data') }
        @{ Name = 'Edge'; Engine = 'Chromium'; Base = 'Local'; Paths = @('Microsoft/Edge/User Data','Microsoft/Edge Beta/User Data','Microsoft/Edge Dev/User Data','Microsoft/Edge SxS/User Data') }
        @{ Name = 'Firefox'; Engine = 'Firefox'; Base = 'Roaming'; Paths = @('Mozilla/Firefox/Profiles') }
        @{ Name = 'Chromium'; Engine = 'Chromium'; Base = 'Local'; Paths = @('Chromium/User Data') }
        @{ Name = 'Brave'; Engine = 'Chromium'; Base = 'Local'; Paths = @('BraveSoftware/Brave-Browser/User Data') }
        @{ Name = 'Vivaldi'; Engine = 'Chromium'; Base = 'Local'; Paths = @('Vivaldi/User Data') }
        @{ Name = 'Opera'; Engine = 'Chromium'; Base = 'Roaming'; Paths = @('Opera Software/Opera Stable') }
        @{ Name = 'Opera GX'; Engine = 'Chromium'; Base = 'Roaming'; Paths = @('Opera Software/Opera GX Stable') }
    )
    Ubuntu = @(
        @{ Name = 'Chrome'; Engine = 'Chromium'; Base = 'Config'; Paths = @('google-chrome','google-chrome-beta','google-chrome-unstable') }
        @{ Name = 'Edge'; Engine = 'Chromium'; Base = 'Config'; Paths = @('microsoft-edge','microsoft-edge-beta','microsoft-edge-dev') }
        @{ Name = 'Firefox'; Engine = 'Firefox'; Base = 'Home'; Paths = @('.mozilla/firefox','snap/firefox/common/.mozilla/firefox','.var/app/org.mozilla.firefox/.mozilla/firefox') }
        @{ Name = 'Chromium'; Engine = 'Chromium'; Base = 'Config'; Paths = @('chromium') }
        @{ Name = 'Chromium'; Engine = 'Chromium'; Base = 'Home'; Paths = @('snap/chromium/common/chromium','.var/app/org.chromium.Chromium/config/chromium') }
        @{ Name = 'Brave'; Engine = 'Chromium'; Base = 'Config'; Paths = @('BraveSoftware/Brave-Browser') }
        @{ Name = 'Vivaldi'; Engine = 'Chromium'; Base = 'Config'; Paths = @('vivaldi') }
        @{ Name = 'Opera'; Engine = 'Chromium'; Base = 'Config'; Paths = @('opera') }
    )
}
