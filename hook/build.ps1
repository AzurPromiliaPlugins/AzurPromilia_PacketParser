#Requires -Version 5.1
<#
.SYNOPSIS
Builds AzurCapture.dll and the offline decoder tests.

.EXAMPLE
.\build.ps1
.\build.ps1 -Configuration Debug
.\build.ps1 -Test
#>
[CmdletBinding()]
param(
    [ValidateSet('Release', 'Debug')]
    [string]$Configuration = 'Release',
    [switch]$Test,
    [switch]$PublisherOnly,
    [string]$VisualStudioRoot,
    [string]$DistributionDirectory
)

$ErrorActionPreference = 'Stop'
if ($Test -and $PublisherOnly) { throw '-PublisherOnly cannot be combined with -Test.' }
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
$dist = if ($DistributionDirectory) {
    $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($DistributionDirectory)
} else {
    Join-Path (Split-Path -Parent $root) 'dist'
}
$build = Join-Path $root 'build'
New-Item -ItemType Directory -Force -Path $dist, $build | Out-Null

if (-not $VisualStudioRoot) {
    $locator = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
    if (Test-Path -LiteralPath $locator) {
        $VisualStudioRoot = & $locator -latest -products '*' -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath | Select-Object -First 1
    }
}
if (-not $VisualStudioRoot) { throw 'Install the x64 MSVC build tools or specify -VisualStudioRoot.' }
$vcvars = Join-Path $VisualStudioRoot 'VC\Auxiliary\Build\vcvars64.bat'
if (-not (Test-Path -LiteralPath $vcvars -PathType Leaf)) { throw "Missing x64 build environment: $vcvars" }

# Import the MSVC environment without writing a batch file: cmd.exe would read a
# generated file in the console code page, which cannot represent this path.
$environment = & cmd.exe /c "`"$vcvars`" >nul 2>&1 && set"
foreach ($line in $environment) {
    if ($line -match '^([^=]+)=(.*)$') {
        Set-Item -Path ("env:" + $matches[1]) -Value $matches[2]
    }
}
if (-not (Get-Command cl.exe -ErrorAction SilentlyContinue)) {
    throw "MSVC environment did not provide cl.exe."
}

Push-Location $root
try {
    $optimization = if ($Configuration -eq 'Debug') { @('/Od', '/Zi', '/RTC1', '/MDd') } else { @('/O2', '/MD') }
    $common = @('/nologo', '/c', '/std:c++20', '/EHsc', '/W4', '/permissive-', '/utf-8', '/DUNICODE', '/D_UNICODE', '/DNOMINMAX')
    $executable = @('/nologo', '/std:c++20', '/EHsc', '/W4', '/utf-8', '/DUNICODE', '/D_UNICODE', '/DNOMINMAX')

    $dllSources = @(
        'src\common.cpp', 'src\crypto.cpp', 'src\protocol.cpp', 'src\pipe_server.cpp',
        'src\hook_engine.cpp', 'src\producer.cpp', 'src\dllmain.cpp'
    )
    $dllObjects = @()
    foreach ($source in $dllSources) {
        $object = Join-Path $build ((Split-Path -Leaf $source) -replace '\.cpp$', '.obj')
        $dllObjects += $object
        # Thread-safe static initialization emits TLS guard data, and a manually
        # mapped image must stay TLS-free. The provider's function-local statics
        # are initialized from single owner threads.
        & cl.exe @common @optimization '/DAZUR_HOOK_BUILD' '/Zc:threadSafeInit-' "/Fo$object" $source
        if ($LASTEXITCODE -ne 0) { throw "Compilation failed for $source" }
    }

    $asmObject = Join-Path $build 'hook_stubs.obj'
    & ml64.exe /nologo /c "/Fo$asmObject" 'src\hook_stubs.asm'
    if ($LASTEXITCODE -ne 0) { throw "Assembly failed for hook_stubs.asm" }
    $dllObjects += $asmObject

    & link.exe /nologo /DLL /SUBSYSTEM:WINDOWS /MACHINE:X64 "/NOIMPLIB" "/OUT:$dist\AzurCapture.dll" @dllObjects bcrypt.lib advapi32.lib psapi.lib
    if ($LASTEXITCODE -ne 0) { throw "Link failed for AzurCapture.dll" }
    $exports = Join-Path $dist 'AzurCapture.exp'
    if (Test-Path -LiteralPath $exports -PathType Leaf) { Remove-Item -LiteralPath $exports }

    # The injector and the host test both link the manual mapper and its remote
    # bootstrap; build their objects separately so the DLL objects keep the
    # AZUR_HOOK_BUILD definition.
    $mapperBuild = Join-Path $build 'mapper'
    New-Item -ItemType Directory -Force -Path $mapperBuild | Out-Null
    & ml64.exe /nologo /c "/Fo$mapperBuild\map_stub.obj" 'src\map_stub.asm'
    if ($LASTEXITCODE -ne 0) { throw "Assembly failed for map_stub.asm" }
    $mapperSources = @('src\injector.cpp', 'src\manual_map.cpp', 'src\common.cpp')
    $mapperObjects = @()
    foreach ($source in $mapperSources) {
        $object = Join-Path $mapperBuild ((Split-Path -Leaf $source) -replace '\.cpp$', '.obj')
        $mapperObjects += $object
        & cl.exe @common '/MD' '/O2' "/Fo$object" $source
        if ($LASTEXITCODE -ne 0) { throw "Compilation failed for $source" }
    }
    & link.exe /nologo /SUBSYSTEM:CONSOLE "/OUT:$dist\AzurCaptureInjector.exe" @mapperObjects `
        "$mapperBuild\map_stub.obj" advapi32.lib
    if ($LASTEXITCODE -ne 0) { throw "Build failed for AzurCaptureInjector.exe" }

    if (-not $PublisherOnly) {
        & ml64.exe /nologo /c "/Fo$build\test_hook.obj" 'src\test_hook.asm'
        if ($LASTEXITCODE -ne 0) { throw "Assembly failed for test_hook.asm" }

        & cl.exe @executable '/MD' '/O2' "/Fo$build\\" "/Fe$build\AzurCaptureTests.exe" 'src\tests.cpp' 'src\crypto.cpp' 'src\protocol.cpp' 'src\hook_engine.cpp' "$build\test_hook.obj" /link /SUBSYSTEM:CONSOLE
        if ($LASTEXITCODE -ne 0) { throw "Build failed for AzurCaptureTests.exe" }

        & cl.exe @executable '/MD' '/O2' "/Fo$build\host.obj" 'src\host.cpp' /c
        if ($LASTEXITCODE -ne 0) { throw "Build failed for AzurCaptureHost.exe" }
        & link.exe /nologo /SUBSYSTEM:CONSOLE "/OUT:$build\AzurCaptureHost.exe" "$build\host.obj" `
            "$build\pipe_server.obj" "$mapperBuild\manual_map.obj" "$mapperBuild\common.obj" `
            "$mapperBuild\map_stub.obj" advapi32.lib
        if ($LASTEXITCODE -ne 0) { throw "Link failed for AzurCaptureHost.exe" }
    }
    Get-ChildItem -LiteralPath $dist | Select-Object Name, Length | Format-Table -AutoSize
    Write-Host "Build completed: $dist"
}
finally {
    Pop-Location
}

if ($Test) {
    & (Join-Path $build 'AzurCaptureTests.exe')
    if ($LASTEXITCODE -ne 0) {
        throw "Decoder tests failed with exit code $LASTEXITCODE."
    }
    # Hold the helper's stdin open so its cancellation thread never fires, then
    # check the discovery timeout it reports. This runs before the host check
    # that leaves a zero exit code behind.
    $injectorInfo = [Diagnostics.ProcessStartInfo]::new((Join-Path $dist 'AzurCaptureInjector.exe'))
    foreach ($argument in @('--dll', (Join-Path $dist 'AzurCapture.dll'), '--timeout-ms', '50')) {
        $injectorInfo.ArgumentList.Add($argument)
    }
    $injectorInfo.UseShellExecute = $false
    $injectorInfo.RedirectStandardInput = $true
    $injectorInfo.RedirectStandardOutput = $true
    $injectorProcess = [Diagnostics.Process]::Start($injectorInfo)
    try {
        $injectorStatus = $injectorProcess.StandardOutput.ReadLine()
        $injectorProcess.WaitForExit()
        if ($injectorProcess.ExitCode -ne 1 -or $injectorStatus -ne 'status=1460') {
            throw "Injector check failed: $injectorStatus exit=$($injectorProcess.ExitCode)"
        }
    } finally {
        $injectorProcess.Dispose()
    }
    & (Join-Path $build 'AzurCaptureHost.exe') (Join-Path $dist 'AzurCapture.dll')
    if ($LASTEXITCODE -ne 0) { throw "Hook host check failed with exit code $LASTEXITCODE." }
}









