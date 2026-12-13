
param([string]$DistPath = 'dist', [switch]$RebuildEngines)

$ErrorActionPreference = 'Stop'
Push-Location -LiteralPath $PSScriptRoot
$originalPythonPath = $env:PYTHONPATH
try {
    if (Test-Path -LiteralPath "$PSScriptRoot/build/deps") {
        $env:PYTHONPATH = "$PSScriptRoot/build/deps;$originalPythonPath"
    }
    if ($RebuildEngines -or !(Test-Path build/engines/net/Erevos.Reader.exe) -or !(Test-Path build/engines/dex/ErevosDex.jar)) {
        & "$PSScriptRoot/tools/build_engines.ps1"
    }
    python -m PyInstaller --noconfirm --onedir --windowed --name Erevos --specpath build --workpath build/pyinstaller --distpath $DistPath --icon "$PSScriptRoot/assets/erevos.ico" --add-data "$PSScriptRoot/assets:assets" --version-file "$PSScriptRoot/tools/version_info.txt" --hidden-import yara "$PSScriptRoot/main.py"
    if ($LASTEXITCODE -ne 0) { throw "PyInstaller failed with exit code $LASTEXITCODE." }
    $target = Join-Path $DistPath 'Erevos'
    Copy-Item -LiteralPath 'build/engines','engines/notices','LICENSE','README.md','PLUGINS.md','TYPES.md','ANALYST.md','EXTERNAL_AI.md','WORKBENCH.md','DISTRIBUTION.md','CHANGELOG.md','bridge','docs' -Destination $target -Recurse -Force
} finally {
    $env:PYTHONPATH = $originalPythonPath
    Pop-Location
}
