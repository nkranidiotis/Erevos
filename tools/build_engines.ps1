$ErrorActionPreference = 'Stop'
Push-Location (Join-Path $PSScriptRoot '..')
try {
    dotnet publish engines/managed -c Release -r win-x64 --self-contained true -o build/engines/net
    if ($LASTEXITCODE) { throw 'C# reader publish failed' }
    $gradle = (Get-Command gradle.bat -ErrorAction SilentlyContinue).Source
    if (!$gradle) {
        $gradle = (Get-ChildItem "$env:USERPROFILE/.gradle/wrapper/dists/gradle-9.5.0-bin/*/gradle-*/bin/gradle.bat" -ErrorAction SilentlyContinue | Select-Object -First 1).FullName
    }
    if (!$gradle) { throw 'Install Gradle 9.5 on PATH to build the Java reader' }
    & $gradle -p engines/dalvik --no-daemon --max-workers=2 bundle
    if ($LASTEXITCODE) { throw 'DEX reader build failed' }
} finally { Pop-Location }
