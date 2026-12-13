# Distribution and corresponding source

The original EREVOS code retains its MIT notice in LICENSE. The combined desktop application using the GPL edition of PyQt6 is distributed under GNU GPL version 3. The full GPL is included in PyQt6.txt in the notices directory. Components retain their respective copyrights, license terms and warranty disclaimers. The source tree stores notices under engines/notices. The portable ZIP stores them under notices.

## Source for this release

[EREVOS v3.0.0-beta.1 source](https://github.com/nkranidiotis/Erevos/archive/refs/tags/v3.0.0-beta.1.zip) includes the Python code, assets, engine projects and build scripts. External libraries are used unmodified. Their upstream source locations are listed below.

| Component | Release source |
|---|---|
| PyQt6 6.11.0 | [Source archive](https://files.pythonhosted.org/packages/8b/47/b25c13eca5bebc6505394d0223e46d7ebf0c57dcac2ed908d7d19b18ab6b/pyqt6-6.11.0.tar.gz) |
| Qt 6.11.1 | [Qt source archives](https://download.qt.io/archive/qt/6.11/6.11.1/single/) |
| PyQt6-sip 13.11.1 | [Source archive](https://files.pythonhosted.org/packages/90/24/a753e1af94b9ae5b2da63d4598457308da3cdbf0838c959381db086ccc86/pyqt6_sip-13.11.1.tar.gz) |
| Capstone 5.0.7 | [Source](https://github.com/capstone-engine/capstone/tree/5.0.7) |
| yara-python 4.5.4 | [Source archive](https://files.pythonhosted.org/packages/51/38/347d1fcde4edabd338d5872ca5759ccfb95ff1cf5207dafded981fd08c4f/yara_python-4.5.4.tar.gz) |
| CPython 3.10.4 | [Python release](https://www.python.org/downloads/release/python-3104/) |
| PyInstaller 6.21.0 | [Bootloader and packaging sources](https://github.com/pyinstaller/pyinstaller/tree/v6.21.0) |
| ILSpy 9.1 | [Decompiler](https://github.com/icsharpcode/ILSpy/tree/v9.1) |
| .NET 10 | [Runtime](https://github.com/dotnet/runtime/tree/release/10.0) |
| JADX 1.5.2 | [Source](https://github.com/skylot/jadx/tree/v1.5.2) |

## Rebuilding

Install a 64-bit Windows Python environment and the matching dependencies below. Use .NET 10 SDK, a JDK 17+ and Gradle 9.5 for the separate readers. The managed and Java dependencies are declared in engines/managed/Reader.csproj and engines/dalvik/build.gradle. The build downloads their dependencies when missing.

```powershell
python -m pip install -r requirements.txt PyQt6==6.11.0 PyQt6-Qt6==6.11.1 PyQt6-sip==13.11.1 PyInstaller==6.21.0
.\build.ps1 -RebuildEngines
```

The PyInstaller output is a directory. Qt libraries are dynamically loaded from the adjacent runtime. The optional MCP bridge has a separate requirements file. No AI model or Java runtime is bundled.
