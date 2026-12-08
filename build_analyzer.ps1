[CmdletBinding()]
param(
    [string]$Python = 'python',
    [string]$DistributionDirectory = (Join-Path $PSScriptRoot 'dist')
)

$ErrorActionPreference = 'Stop'
$dist = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($DistributionDirectory)
$repo = $PSScriptRoot
$compiler = Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
if (-not (Test-Path -LiteralPath $compiler -PathType Leaf)) { throw 'The .NET Framework 4.x x64 compiler is required.' }
[IO.Directory]::CreateDirectory($dist) | Out-Null
$parent = (Get-Item -LiteralPath $dist).Parent.FullName
# Keep nested runtime paths short on systems that still enforce MAX_PATH.
$stage = Join-Path $parent ('.az-' + [IO.Path]::GetRandomFileName())
[IO.Directory]::CreateDirectory($stage) | Out-Null
$rollback = Join-Path $stage 'previous'
[IO.Directory]::CreateDirectory($rollback) | Out-Null

# Serialize updates to the same install directory, including builds from other checkouts.
$hash = [Security.Cryptography.SHA256]::Create()
try {
    $key = [BitConverter]::ToString($hash.ComputeHash([Text.Encoding]::UTF8.GetBytes($dist.ToUpperInvariant()))).Replace('-', '')
} finally { $hash.Dispose() }
$mutex = [Threading.Mutex]::new($false, ('Local\AzurParserBuild-' + $key))
$locked = $false
$preserveBackup = $false
try {
    $runtime = Join-Path $stage '_runtime'
    & $Python -B (Join-Path $PSScriptRoot 'build_runtime.py') $runtime
    if ($LASTEXITCODE -ne 0) { throw 'Could not assemble the private Python runtime.' }

    $version = Join-Path $repo 'release\Version.cs'
    $localization = Join-Path $repo 'Localization'
    $parser = Join-Path $stage 'AzurPromilia_PacketParser.exe'
    $helper = Join-Path $stage 'AzurPacketPluginHost.exe'
    $desktop = Join-Path $PSScriptRoot 'desktop'
    $sources = @('Program.cs','ParserRun.cs','ParserWindow.cs','PythonRuntime.cs','FolderPicker.cs',
        'LocalSettingsFile.cs','PacketLogFolderSettings.cs','PluginSettings.cs','PluginDownloadMark.cs','ExecutionLevel.cs') |
        ForEach-Object { Join-Path $desktop $_ }
    & $compiler /nologo /target:exe /platform:x64 /optimize+ /warnaserror+ /codepage:65001 "/out:$parser" $version @sources `
        "/win32manifest:$(Join-Path $desktop 'app.manifest')" "/win32icon:$(Join-Path $PSScriptRoot 'assets\AzurPromilia_PacketParser.ico')" `
        /reference:System.Drawing.dll /reference:System.Windows.Forms.dll (Join-Path $localization 'LocalText.cs') `
        (Join-Path $localization 'LanguageMenu.cs') "/resource:$(Join-Path $PSScriptRoot 'interface.tsv'),interface.tsv"
    if ($LASTEXITCODE -ne 0) { throw 'Parser compilation failed.' }
    & $compiler /nologo /target:exe /platform:x64 /optimize+ /warnaserror+ "/out:$helper" $version `
        (Join-Path $desktop 'PluginProcess.cs') (Join-Path $desktop 'ExecutionLevel.cs') (Join-Path $desktop 'StandardUserProcess.cs') `
        (Join-Path $desktop 'PythonRuntime.cs')
    if ($LASTEXITCODE -ne 0) { throw 'Plugin host compilation failed.' }
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    try {
        $admin = [Security.Principal.WindowsPrincipal]::new($identity).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    } finally { $identity.Dispose() }
    if (-not $admin) {
        $smoke = [Diagnostics.ProcessStartInfo]::new($parser, '--help')
        $smoke.UseShellExecute = $false
        $smoke.CreateNoWindow = $true
        $smoke.RedirectStandardOutput = $true
        $check = [Diagnostics.Process]::Start($smoke)
        try {
            $help = $check.StandardOutput.ReadToEnd()
            $check.WaitForExit()
            if ($check.ExitCode -ne 0 -or $help -notmatch '--replay') { throw 'Parser startup check failed.' }
        } finally { $check.Dispose() }
    } else {
        Write-Verbose 'The standard-user release check exercises the runtime outside the privileged build process.'
    }

    $guides = @('README.md', 'README.en-US.md')
    $owned = @('_runtime', 'AzurPromilia_PacketParser.exe', 'AzurPacketPluginHost.exe', 'LICENSE', 'THIRD_PARTY.md') + $guides
    $retiredGuide = 'README.zh-CN.md'
    foreach ($name in @('LICENSE','THIRD_PARTY.md')) {
        Copy-Item -LiteralPath (Join-Path $repo $name) -Destination $stage
    }
    foreach ($name in $guides) {
        Copy-Item -LiteralPath (Join-Path $repo "release\$name") -Destination $stage
    }
    try { $locked = $mutex.WaitOne(30000) } catch [Threading.AbandonedMutexException] { $locked = $true }
    if (-not $locked) { throw 'Another parser installation is updating this directory.' }
    $backedUp = @()
    $installed = @()
    try {
        foreach ($name in ($owned + $retiredGuide)) {
            $target = Join-Path $dist $name
            if (Test-Path -LiteralPath $target) {
                Move-Item -LiteralPath $target -Destination (Join-Path $rollback $name)
                $backedUp += $name
            }
            if ($name -eq $retiredGuide) { continue }
            Move-Item -LiteralPath (Join-Path $stage $name) -Destination $target
            $installed += $name
        }
    } catch {
        $preserveBackup = $true
        foreach ($name in $installed) {
            Move-Item -LiteralPath (Join-Path $dist $name) -Destination (Join-Path $stage $name)
        }
        foreach ($name in $backedUp) {
            Move-Item -LiteralPath (Join-Path $rollback $name) -Destination (Join-Path $dist $name)
        }
        $preserveBackup = $false
        throw
    }
} finally {
    if ($locked) { $mutex.ReleaseMutex() }
    $mutex.Dispose()
    $actual = (Get-Item -LiteralPath $stage).FullName
    if ($actual -eq $stage -and (Split-Path $actual -Parent) -eq $parent -and
        (Split-Path $actual -Leaf) -match '^\.az-[a-z0-9]{8}\.[a-z0-9]{3}$' -and -not $preserveBackup) {
        Remove-Item -LiteralPath $actual -Recurse -Force
    }
}
Write-Output $dist
