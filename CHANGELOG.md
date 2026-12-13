# EREVOS releases

## 3.0.0-beta.1

The first public beta of the rewritten Windows workbench replaces the previous PE-focused implementation. Earlier code remains in the Git history.

- Inspect native binaries with linked assembly, inferred C, cross-references and control-flow graphs.
- Review static evidence, YARA hits, ATT&CK candidates and cross-function argument paths.
- Inspect .NET and Android artifacts with separate readers.
- Save case notes and export HTML, JSON and PDF briefs.
- Run a headless analysis or connect an external MCP client to a reviewed snapshot or a live session.

### Known limitations

The Windows x64 ZIP is unsigned. Keep the whole directory together. There is no migration guarantee for previous project files. Use copies for testing. DEX reconstruction needs Java 17+. External MCP setup needs Python and separate dependencies. The ChatGPT account and tunnel path has not been tested end to end.

Decompiler coverage is partial. Analyst review remains essential. The beta was tested offscreen on the development machine, including a packaged smoke check. A separate clean Windows VM and signing are pending.
