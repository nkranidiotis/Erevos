# EREVOS · Function analysis

## Desktop

Open a native sample and select a function. Click a line of pseudocode to select its mapped instruction. The Bytes tab highlights the corresponding instruction bytes. Double-click a resolved direct function name on a mapped call line to follow it. Right-click a supported local identifier to rename it. Clear the name to restore the original identifier. Use the existing prototype editor for argument and return types.

Press **Ctrl+E** or use **Analysis → Explain function and evidence**.

- **Explain** shows reconstructed expressions, API hypotheses, signature and evidence sites. Double-click a site to return to the listing. Partial, Single site and Corroborated describe available evidence. Multiple sites can support different effects. These labels do not measure correctness or maliciousness.
- **Evidence graph** shows one neighborhood at a time. Click a node to recenter or double-click to navigate. Select an edge in the table to inspect its origin. Blue nodes feed the center. Gold nodes are destinations. The graph displays up to 32 neighbors on each side and the table lists the first 4,096 edges. Read and phi edges come from x86/x64 register and tracked stack SSA. Other edges use available references, calls and inferred bindings. Unknown calls can lack a target.
- **Case notebook** groups multiple samples under a case. Enter the case name and note, then save. Search with Enter and select a result to read it. Double-click a saved address with the matching sample loaded. Results show the latest 250 matches. Records use case name, SHA-256 and VA. Updating a record replaces its current snapshot. The database is local, unencrypted and independent of projects. It lives in cases.sqlite3 beside the annotations folder. It contains summaries, names and notes. Treat these as sensitive.
- **Export PDF** creates an A4 brief with a sample overview, the selected function, up to 100 edges and current pseudocode. File → Export report retains the detailed HTML export. Desktop function views require native code. APK and DEX have separate package views.

## Headless batch analysis

From the repository root with project dependencies installed, run the following in PowerShell.

```powershell
python -m erevos.cli build/layout-x64.dll build/x86_64.so --limit 3 --out build/review
python -m erevos.cli build/layout-x64.dll --html --out build/review
python -m erevos.cli build/layout-x64.dll --address 0x180001000 --case Training --db build/training.sqlite3
```

With no output directory the CLI writes one JSON object per successful input to stdout. Failures are reported on stderr and produce exit code 1 after the batch. Output files use a digest suffix and existing files are preserved. The default is eight native functions in address order, up to 100. Use --limit 0 for sample inventory or --address for a single indexed VA. Package reports include up to 500 records. Case writes preserve existing notes. Pass the desktop database path to share a notebook.

## Python SDK

```python
from erevos import sdk

report = sdk.analyze("build/layout-x64.dll", limit=3)
for item in report["functions"]:
    print(hex(item["address"]), item["name"], item["purpose"])

session = sdk.load("build/layout-x64.dll")
detail = sdk.function(session, report["functions"][0]["address"])
print(detail["limits"])
print(sdk.Cases("build/training.sqlite3").search("Training"))
```

The SDK reuses the desktop loader without opening a window. CLI and SDK results use automatic names. Desktop annotations remain local to the workspace.

## Accuracy checks

Run `python tools/background_tests.py unit release oracle` for focused checks. Omit the arguments for the full suite including the compiler matrix. The oracle compares interpreted C output with independently written Python arithmetic for 40 fixed synthetic x64 functions, each with 100 boundary pairs and 156 seeded random pairs. It writes build/oracle.json and counts failures in the denominator. The compiler matrix separately checks six architecture/platform combinations at four optimization levels. This is in-house validation, with no external audit or comparison against another decompiler. Neither suite establishes general correctness on arbitrary binaries.
