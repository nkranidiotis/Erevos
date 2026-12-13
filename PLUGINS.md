# EREVOS plugins and scripting

## Run a plugin

1. Open a file. Choose **Plugins → Query Studio** or press **Ctrl+Alt+P**.
2. Double-click **Network evidence**. Type a domain fragment into the filter, or leave it empty.
3. Press **Ctrl+Enter** in the editor or click **Run**.
4. Double-click a result to inspect the bytes. On APK and DEX tabs, a result with a value column filters Android evidence. Reopen Query Studio to return to the results.
5. **Export JSON** saves the full cells, sample name, SHA-256, query and filter. Review the export before sharing it. Queries may include analyst comments and local indicators.

Each tab has its own editor. A run reads a snapshot. Run again after changing the selected function, rule results, names or notes. Save scripts before closing the input tab.

## Create a plugin

A plugin is a UTF-8 .sql file with one read-only SQLite SELECT or nonrecursive WITH query. Use **Open SQL** to inspect a shared script. **Save plugin** stores your version in the proposed application data folder. **Reload library** discovers files added since opening the editor. Nothing runs when a plugin is loaded. Python scripts run separately in your own interpreter.

Try this in a native tab and save it as Call counts.sql. Double-clicking a row opens the mapped function.

```sql
SELECT f.va, f.name, count(*) AS calls
FROM functions f
JOIN instructions i ON i.function_va = f.va
WHERE i.flow = 'call' AND instr(lower(f.name), lower(:term))
GROUP BY f.va, f.name
ORDER BY calls DESC, f.va
```

The filter binds text to `:term` without changing the query. Use integer columns named `va` or `file_offset` for navigation. Addresses outside SQLite's signed 64-bit range are stored as hex strings. Empty tables can indicate a format mismatch. The Schema tab lists available columns.

## Python API and batch mode

From the source folder with EREVOS dependencies installed, run a script on multiple inputs. Paths below refer to local test fixtures.

```powershell
python -B -m erevos.plugins "assets/plugins/Network evidence.sql" build/FieldNotes.apk build/engine.dll --term invalid
```

The command writes one JSON object per file on stdout and continues past individual failures. Exit status 1 means at least one file failed. The Python API can reuse the same analysis for several reports.

```python
from erevos.plugins import analyze, query, read_script

sample = analyze("build/FieldNotes.apk")
report = query(sample, read_script("assets/plugins/Network evidence.sql"), term="invalid")
for row in report["rows"]:
    print(dict(zip(report["columns"], row)))
```

## Query contract v1

The Python API and CLI analyze the file afresh. The current native pseudocode, analyst comments and unsaved workspace names are available only from the GUI snapshot. Query output uses `erevos.query.v1`. The `input_partial` field flags index limits or package warnings. The `limited` field indicates truncation of the query output.

The runner uses an in-memory database with read-only authorization during query execution. It accepts a limited set of numeric, comparison, aggregation and string functions. Writes, attaching databases, external extensions, recursive CTEs, blob results and string concatenation are disabled. The limits are 16 KiB per script, 256 filter characters, 24 columns, 1,000 output rows and 2 MiB of serialized row values. A progress handler interrupts expensive queries after about five million SQLite instructions or five seconds. These limits are cooperative. Review untrusted queries before running them.

## Tables


- **sample** — name, format, arch, sha256, partial

- **functions** — va, name, instructions, suggestion, fingerprint, partial

- **instructions** — va, function_va, mnemonic, operands, flow, target

- **imports** — va, library, symbol

- **strings** — va, file_offset, value, encoding

- **sections** — file_offset, name, size, executable

- **findings** — file_offset, category, kind, value, evidence, hits

- **intelligence** — va, file_offset, basis, category, interpretation, caveat

  Open Behavior intelligence in Query Studio. Search by category, interpretation, evidence basis or caveat. Each native row links to its first piece of evidence. Expand the corresponding lead in Research → Triage → Intelligence for additional references. Android summaries have no native address. Results are static hypotheses.

- **paths** — va, category, api, route, effect, argument, value

- **bindings** — va, caller, target, role, expression, origin, bits

  The Across functions plugin joins each binding with its caller and target. The va column points to the call site. To navigate directly to an inferred source, use SELECT origin AS va, role, expression FROM bindings WHERE origin IS NOT NULL. The same argument slot can have different values at different sites.

- **yara** — file_offset, rule, identifier, size

- **techniques** — technique, label, evidence, va

- **comments** — va, note

- **pseudocode** — va, line_number, code

- **android** — category, item, value, source
