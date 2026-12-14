<p align="center"><img src="assets/skull.png" width="92" alt="EREVOS skull"></p>
<h1 align="center">EREVOS</h1>
<p align="center"><strong>Static analysis and reverse engineering for Windows x64</strong></p>
<p align="center">
  <a href="https://github.com/nkranidiotis/Erevos/releases/tag/v3.0.0-beta.1">Download the beta</a> ·
  <a href="docs/EREVOS-3-User-Guide.pdf">User guide (PDF)</a> ·
  <a href="WORKBENCH.md">Workbench</a> ·
  <a href="ANALYST.md">CLI and SDK</a> ·
  <a href="EXTERNAL_AI.md">MCP tools</a> ·
  <a href="CHANGELOG.md">Release notes</a>
</p>

![EREVOS showing a six-case switch next to the instructions and file metadata](docs/screens/workspace.png)

EREVOS lets you follow a finding from a file offset to the instructions that reference it. Select a line of inferred C to inspect the corresponding assembly and bytes. Open **Explain** to see how the function uses a value, where the evidence came from and what remains uncertain.

## Get started

1. Download **Erevos-3.0.0-beta.1-win-x64.zip** and **SHA256SUMS.txt** from the [release page](https://github.com/nkranidiotis/Erevos/releases/tag/v3.0.0-beta.1). The beta is unsigned. Compare the ZIP hash before extracting.
2. Extract the entire folder and run **Erevos.exe**. Keep the adjacent folders in place. The desktop needs no Python installation. Java 17+ is required for optional DEX source reconstruction.
3. Press **Ctrl+O** and choose a file. Start with a known test binary. Use an isolated analysis environment for untrusted inputs.
4. Select a function, press **Ctrl+E** and follow a row back to its instruction. Use **Ctrl+P** for commands, **Ctrl+G** for an address and **F11** to expand the active pane.

```powershell
Get-FileHash .\Erevos-3.0.0-beta.1-win-x64.zip -Algorithm SHA256
```

## Illustrated user guide

[Open the 16-page PDF](docs/EREVOS-3-User-Guide.pdf) · [Download a copy](https://raw.githubusercontent.com/nkranidiotis/Erevos/main/docs/EREVOS-3-User-Guide.pdf)

Follow the screenshots to navigate the workspace, trace values, compare builds and export your findings. The last page doubles as a keyboard shortcut reference.

<p align="center">
  <a href="docs/EREVOS-3-User-Guide.pdf">
    <img src="docs/screens/user-guide-cover.png" width="360" alt="EREVOS 3 practical user guide. Open the 16-page PDF.">
  </a>
</p>

## From file to evidence

| Question | Where to look |
|---|---|
| What does this function return? | Synchronized disassembly, C-like pseudocode and control-flow graph |
| Where did this argument originate? | Evidence graph, register definitions and cross-function bindings |
| Does this string have a code reference? | Triage, strings, cross-references and indexed call paths |
| What changed between samples? | Function fingerprints, matched functions and side-by-side differences |
| Which findings need review? | YARA hit offsets, inferred capabilities and MITRE ATT&CK candidates |
| How can I share my conclusions? | Case notebook, HTML reports, PDF briefs and structured JSON |

### Explore the workspace

| [Decompiler](docs/screens/decompiler.png) | [Control flow](docs/screens/graph.png) |
|---|---|
| ![Recovered structure and array access](docs/screens/decompiler.png) | ![Function graph](docs/screens/graph.png) |
| [Static intelligence](docs/screens/intelligence.png) | [Android inventory](docs/screens/android.png) |
| ![Evidence for a training input](docs/screens/intelligence.png) | ![APK analysis](docs/screens/android.png) |

[Start screen](docs/screens/start.png) · [Evidence graph](docs/screens/evidence.png) · [YARA](docs/screens/yara.png) · [ATT&CK](docs/screens/attack.png)

All screenshots show the application with synthetic fixtures. A string, an import or a rule match alone does not establish runtime activity.

## Coverage and limits

- **Native** — PE, ELF and Mach-O. Architecture and instruction coverage varies. Register and stack SSA are strongest on x86/x64. Selected ARM and AArch64 inputs have separate lifts.
- **Managed and Android** — .NET source viewing through ILSpy and Android inventory for APK/DEX with an optional JADX reader.
- **Analysis** — local static inspection and imported trace review. Indirect calls, packed code, ambiguous types and partial indexes can leave gaps. Verify inferred C against the listing.
- **Automation** — [headless CLI and Python SDK](ANALYST.md), [SQL queries](PLUGINS.md) and [shared type libraries](TYPES.md).

## Optional external agents

**Plugins → AI researcher session** exposes 13 MCP tools for an explicitly selected set of files. A client can request sequential batch reports, compare two samples, navigate a function or scan a reviewed rule. Stop the session from the desktop to revoke access.

For smaller disclosures, use **External AI and MCP** to review and export a fixed snapshot. It exposes eight read-only queries. Models run outside EREVOS. A remote provider may receive anything shared with the client, including strings and inferred code in live mode.

See the [integration guide](EXTERNAL_AI.md) for OpenCode, Claude Code, local Ollama and the private HTTP endpoint for ChatGPT. The ChatGPT tunnel and account connection require separate setup.

## Run from source

Use a Windows x64 Python environment. The release was built with Python 3.10, PyQt6 6.11 and PyInstaller 6.21.

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe main.py
```

For the full Windows package, activate the environment, install PyInstaller and run `.\build.ps1 -RebuildEngines`. The reader build uses .NET SDK 10, JDK 17+ and Gradle. See [distribution and source details](DISTRIBUTION.md).

## Feedback

This is a public beta. [Report an issue](https://github.com/nkranidiotis/Erevos/issues) with the version, architecture, expected behavior and a minimal safe reproduction. Keep live samples, credentials, private paths and sensitive case data out of public issues.

Next priorities include broader compiler coverage, independent decompiler validation and clean-machine packaging tests.

## License

The project's original source retains the [MIT license](LICENSE). The combined desktop distribution with GPL PyQt6 is provided under GPLv3. Third-party components retain their respective licenses. See [distribution details](DISTRIBUTION.md).
