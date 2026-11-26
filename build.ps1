# Builds the plugin (Release) and packs build\Fish2-<version>.zip: the three DLLs for AdiIRC's Plugins folder + README.
$ErrorActionPreference = 'Stop'
Set-Location $PSScriptRoot
$version = ([xml](Get-Content Directory.Build.props)).Project.PropertyGroup.Version | Where-Object { $_ } | Select-Object -First 1
dotnet test tests/Fish2.Tests -v q -nologo
if ($LASTEXITCODE -ne 0) { throw 'tests failed' }
$out = Join-Path $PSScriptRoot 'build\plugin'
if (Test-Path $out) { Remove-Item $out -Recurse -Force }
dotnet build src/AdiIrcFish2 -c Release -o $out -v q -nologo -p:DebugType=none
if ($LASTEXITCODE -ne 0) { throw 'build failed' }
$stage = Join-Path $PSScriptRoot "build\Fish2-$version"
if (Test-Path $stage) { Remove-Item $stage -Recurse -Force }
New-Item -ItemType Directory $stage | Out-Null
Copy-Item (Join-Path $out 'Fish2.dll'), (Join-Path $out 'Fish2.Core.dll'), (Join-Path $out 'BouncyCastle.Cryptography.dll'), README.md $stage
$zip = Join-Path $PSScriptRoot "build\Fish2-$version.zip"
if (Test-Path $zip) { Remove-Item $zip -Force }
Compress-Archive -Path "$stage\*" -DestinationPath $zip
Get-Item $zip | Select-Object Name, Length
