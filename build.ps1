# Builds the plugin (Release) and packs:
#   build\Blowfish2-for-AdiIRC-<version>-setup.exe   installer: finds AdiIRC, copies the plugin, registers it in config.ini
#   build\Fish2-<version>.zip                        the three DLLs for AdiIRC's Plugins folder + README (by hand)
#   buildlowfish2-adiirc_<version>_all.deb, -<version>-1.noarch.rpm, -<version>-linux.tar.gz
#                                                    AdiIRC under Wine on Linux (made in WSL with Docker; -SkipLinux)
# Tests run first; -SkipTests leaves them out. -TestLinux also tests the Linux packages in Ubuntu/Debian/Fedora containers.
param(
    [string]$Iscc = "$env:LOCALAPPDATA\Programs\Inno Setup 6\ISCC.exe",
    [switch]$SkipTests,
    [switch]$SkipLinux,
    [switch]$TestLinux,
    [string]$WslDistro = 'Ubuntu'
)
$ErrorActionPreference = 'Stop'
Set-Location $PSScriptRoot
$version = ([xml](Get-Content Directory.Build.props)).Project.PropertyGroup.Version | Where-Object { $_ } | Select-Object -First 1
if (-not $SkipTests) {
    dotnet test tests/Fish2.Tests -v q -nologo
    if ($LASTEXITCODE -ne 0) { throw 'tests failed' }
}
$out = Join-Path $PSScriptRoot 'build\plugin'
if (Test-Path $out) { Remove-Item $out -Recurse -Force }
dotnet build src/AdiIrcFish2 -c Release -o $out -v q -nologo -p:DebugType=none
if ($LASTEXITCODE -ne 0) { throw 'build failed' }
dotnet build src/SetupHelper -c Release -v q -nologo -p:DebugType=none
if ($LASTEXITCODE -ne 0) { throw 'helper build failed' }

# zip for installing by hand
$stage = Join-Path $PSScriptRoot "build\Fish2-$version"
if (Test-Path $stage) { Remove-Item $stage -Recurse -Force }
New-Item -ItemType Directory $stage | Out-Null
Copy-Item (Join-Path $out 'Fish2.dll'), (Join-Path $out 'Fish2.Core.dll'), (Join-Path $out 'BouncyCastle.Cryptography.dll'), README.md $stage
$zip = Join-Path $PSScriptRoot "build\Fish2-$version.zip"
if (Test-Path $zip) { Remove-Item $zip -Force }
Compress-Archive -Path "$stage\*" -DestinationPath $zip

# installer
& $Iscc /Q "/DAppVersion=$version" "/DPluginDir=$out" "/DHelperDir=$PSScriptRoot\src\SetupHelper\bin\Release\net48" "/O$PSScriptRoot\build" installer\blowfish2-setup.iss
if ($LASTEXITCODE -ne 0) { throw 'ISCC failed' }
Get-Item $zip, (Join-Path $PSScriptRoot "build\Blowfish2-for-AdiIRC-$version-setup.exe") | Select-Object Name, Length

# Linux packages (WSL: dpkg-deb, Docker for the rpm)
if (-not $SkipLinux) {
    $wslRoot = (wsl.exe -d $WslDistro -- wslpath -a ($PSScriptRoot -replace '\\', '/')).Trim()
    wsl.exe -d $WslDistro --cd $wslRoot -- bash packaging/linux/package-linux.sh $version .
    if ($LASTEXITCODE -ne 0) { throw 'Linux packaging failed' }
    if ($TestLinux) {
        wsl.exe -d $WslDistro --cd $wslRoot -- bash packaging/linux/test-packages.sh $version .
        if ($LASTEXITCODE -ne 0) { throw 'Linux package tests failed' }
    }
}
