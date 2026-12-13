
# EREVOS workbench reference

Open **Plugins → Query Studio** with **Ctrl+Alt+P** on a loaded input. See the [SQL plugin and scripting guide](PLUGINS.md) for examples, tables, limits and batch mode.

## Following evidence in the development version

1. Open a native binary. Ctrl+Shift+I opens Triage. Choose Decoded to find indicators inside Base64, hex or percent-encoded strings. Double-click to inspect the encoded token at its file offset. The scan considers one encoding layer and only retains recognized indicators.
2. Select Call paths to search possible activity by category, API, route, address or inferred argument. Double-click a route and expand Behavior to navigate the individual calls. Ctrl+Shift+G opens the interactive call graph. Hover over a function to see its paths.
3. Ctrl+Shift+F opens Functions. Filter suggestions, then choose Apply visible names. A batch is one Undo step. Named exports and existing analyst aliases are preserved.
4. Use Ctrl+Alt+T to customize a native layout. To bind a type to Record_1, enter a layout like the one below. Preserve the width and position of every detected scalar. Use Custom Point for a standalone declaration in the current function.

```
Record_1 Point
0 int32_t x
4 int32_t y
8 char label[32]
```

The layout editor supports one custom definition per function and up to 128 aligned non-overlapping fields. The ARM renderer recognizes simple constant offsets on incoming argument registers before control transfers. Check the original Lift to resolve ambiguities.

### Workspace navigation

Press Ctrl+E on native code for Explain, Evidence graph, Case notebook and PDF export. See the [analyst guide](ANALYST.md) for batch analysis, SDK examples and benchmark scope.

Open a file with Ctrl+O. Press F1 for searchable shortcuts or Ctrl+P to run a command or jump to a function. Ctrl+G focuses the address field. Use Ctrl+F to search the listing, then F3 or Shift+F3 to move between matches.

Press F11 to maximize the active docked pane inside the window. Press it again to restore the previous layout. Narrow listings automatically hide the byte column. Hover over the instruction to inspect its bytes, or turn off **Auto-hide byte column in narrow listings** in View.

For offscreen UI checks, run `python tools/background_tests.py release` from the project root with the QA fixtures installed. The check writes workspace previews to `build/qa-*.png`.

### Behavior intelligence

Open a native sample and go to **Research → Triage → Intelligence** or press **Ctrl+Alt+B**. The first lines summarize up to two categories. Select a lead to see the interpretation and the next check. Expand it and double-click evidence to inspect a virtual address or a file offset. Search also matches child rows, including API names and offsets. **Ctrl+Shift+I** returns to the raw triage observations. The Behavior tab follows the selected function.

| Basis | How to interpret it |
| --- | --- |
| Data flow | A supported API return reaches a specific argument of a compatible call. Check conditional paths and failure handling. |
| Argument | An inferred literal reaches an API parameter, possibly through wrappers. Inspect the origin and call site. |
| Same function | Related operations appear in one function. They can occur on different branches or use unrelated data. |
| Call site | A classified call or tail transfer was found. The target values may be unknown. |
| String reference | An instruction refers to a string containing the indicator. Its consumer may be unknown. |
| Context | A file artifact, YARA pattern or ATT&CK candidate warrants review. |
| Import only | The bounded flow index found no matching call. |

For example, opening a notes file and embedding a help URL can produce a file argument and a URL reference. Neither observation establishes a download. Network requests, successful writes and malicious intent require independent verification. Evidence tiers describe the connection between observations. They are not probability scores.

The pass uses existing native call paths and argument summaries. It distinguishes different caller values and collapses redundant wrapper paths. Supported relationships include file and device handles, selected WinINet and WinHTTP handles, library and symbol resolution, and service handles. A direct literal may be truncated at 160 characters. For long routes inspect **Call paths**. Up to 160 leads are displayed and exported, with up to four code references per indicator. Hover over the summary or tally for limitations. Findings may be incomplete with indirect calls, discarded paths or missing metadata.

YARA overlap requires a shared byte range. For decoded values only the first byte of the original encoded token is tested. A rule match on nearby bytes is separate. Custom rule scans refresh the view. ATT&CK mappings remain sample-level candidates. HTML and triage JSON include the interpretation, source addresses, limitations and review guidance. All processing is local. No model or network lookup is required.

For APK and DEX select **Intelligence** in the Android evidence dropdown. The package view checks declared permissions against related method identifiers and summarizes URL strings, explicitly exported components and native libraries. A method identifier can occur without a call. Standalone DEX files lack manifest context.

### Stability and performance checks

Native files, APKs, standalone DEX, projects and traces are read using the file size from the open handle. The parser rejects oversized inputs and detects size changes during the read. A same-size edit still requires the separate content hash check. The section lookup uses a sorted index for non-overlapping sections and retains original order for overlapping ranges. String extraction searches the original buffer with bounded UTF-16 matches. Repeated open requests on one tab keep one running job and the latest replacement. Separate tabs still share the worker pool.

The Windows test runner uses Qt offscreen and runs test groups sequentially at below-normal priority. Each child has a 420-second timeout. The development environment needs the existing local fixtures, Zig, pytest, pycparser and psutil. The classes check also uses the MSVC toolchain. Generated shared libraries are parsed as data. These tests do not package the application.

- **stress** measures a 16 MiB data section and 900 arithmetic functions in three fresh processes. CPU and elapsed seconds cover the analysis call. Peak working set includes process startup and imports. The median and output digests go to build/stress/latest.json. Copy a baseline to build/stress/before.json before changing code to compare identical fixture hashes.
- **soak** cycles two sets of 12 tabs, checks image lifetime using weak references, and exercises 100 rapid replacement requests and recovery from a worker exception. This checks object release. Heap allocators and Qt can retain process memory.
- **measure** records open and repeat listing times on 16 local inputs including a padded 32 MiB PE.
- **matrix** checks source mappings on 45 functions across six targets and four optimization levels. The interpreter checks 624 scalar functions with 100 argument pairs each. The remaining cases cover navigation and structure, without a numerical correctness claim.

Run the suite from the source directory in the configured Windows environment with python -B tools/background_tests.py. The log is written to build/background-tests.log.

### ARM, ELF and Mach-O analysis

- On ARM and Thumb, use Ctrl+T on a named function to edit integer or pointer arguments and the return type. Keep arg1, arg2 and subsequent parameter names in order. Clear the prototype to restore inference. A saved signature also labels argument and result registers at direct calls. Changes support undo, redo and project restore. The editor accepts up to four ARM32 or eight ARM64 register arguments. It rejects floating-point arguments, stack arguments and ARM32 register pairs. Keep the width of observed registers and use Ctrl+Alt+L for inferred record fields.
- On 32-bit ARM ELF, the decoder follows function address bits and $a, $t and $d mapping symbols. Data markers stop disassembly. The pseudocode title shows the active mode. Missing or conflicting metadata can leave interworking unresolved. A stripped file without mode evidence uses the image default.
- On ELF, the common version 1 .eh_frame_hdr with PC-relative 32-bit frame pointer and data-relative signed 32-bit search entries supplies additional starts. Selected x64, x86 and ARM64 PLT stubs are linked only when a recognized instruction sequence refers to a known import slot.
- On Mach-O, LC_FUNCTION_STARTS supplies function addresses. If absent or empty, version 1 __unwind_info regular and compressed pages provide additional candidates. An unwind range can be a fragment of a larger function. Indirect symbol tables supply stub and pointer references. Chained fixups without indirect symbols remain unresolved. The same import may appear at several addresses.
- Additional starts are navigation hints, separate from named symbols. Coverage depends on available sections and the existing index budgets. The reader still selects one supported universal slice. Use tests/check_parity.py through tools/background_tests.py for offline static fixtures.

### Cross-function analysis

Open a native file and press Ctrl+Shift+D for Data Flow. Rows marked Call show the outgoing argument slot or inferred return at a call site. Rows marked Caller show values supplied by the callers of the selected function. Double-click to visit the call site. The expression arg1 refers to the first input of that caller. A width describes the tracked value, which may occupy a wider ABI slot than the source type.

Ctrl+Shift+I → Call paths lists possible paths to classified imports. Expand a Behavior row to inspect individual hops and jump to a recovered string source. The graph follows reachable direct calls and recognized tail transfers. It stops revisiting functions on the same path. There is no fixed call-depth cutoff. The function inventory, analysis workload and display limits still apply. The call graph view remains centered on immediate neighbors.

Ctrl+Alt+P → Across functions searches the same bindings in Query Studio. Export the query or use the full HTML and triage JSON reports. The analysis uses the indexed instructions and offline import prototypes. Manual prototype overrides are for the decompiler and do not recompute this pass.

The engine propagates ABI argument references, constants, simple constant offsets, string addresses and selected import return tokens. It computes a summary across known returns and revisits callers when a callee summary changes. Distinct callers bind the summary independently. Conflicting predecessor states lose their speculative value. A partial write invalidates a full pointer. Unknown calls invalidate volatile registers and tracked stack values. Stack support covers selected pointer-width accesses at fixed offsets and simple x86 pushes. ABI models cover Windows x64, System V x64, x86 stack arguments and ARM integer registers.

The index covers up to 1,500 functions and 60,000 instructions. The analysis tracks up to eight integer or pointer slots, 400,000 instruction visits and 8,192 displayed bindings across the image. Routes are limited to 32 per root, 4,096 overall and a combined budget of 200,000 stored hops or candidate expansions. Partial coverage is flagged. Unresolved indirect dispatch, general heap and global memory, floating-point arguments and arbitrary pointer aliasing remain outside this pass. Static paths do not prove execution.

The background runner includes tests/check_interflow.py. It reads two locally compiled, benign shared libraries without executing them. The known function passes 37 to fifth, whose five nested increments yield 42 at the call site. The caller then adds one itself. See build/interflow-results.json for the raw bindings.

## Multiformat preview

Open PE, ELF, Mach-O, APK or DEX with Ctrl+O. Keep the entire Erevos folder together.

- ELF supports little-endian 32/64-bit executables and shared objects for x86, x64, ARM and ARM64. Mixed ARM and Thumb code uses ELF mapping symbols and function addresses when available. Mach-O selects the first supported x86, x64 or ARM64 slice. Symbol and function coverage depends on the available metadata.
- F5 shows native pseudocode. Ctrl+Alt+T edits names and signedness of inferred integer fields at their original widths. Use Undo or Redo to review changes.
- Use Decompile C# for managed assemblies (ILSpy library, bundled .NET runtime). External assemblies are not resolved. Use Decompile Java for DEX or a selected APK module (JADX, requires Java 17+ on PATH). Both readers run locally with a 45-second timeout. Search or save the recovered text. Verify ambiguous results against instructions.
- Rebuild both helpers with ./build.ps1 -RebuildEngines using .NET SDK 10, a JDK and Gradle 9.5. The default build reuses existing helpers when present.

## Windows PE

A standalone Windows reverse-engineering workbench built in a new project. EREVOS reads x86, x64, ARM64 and ARMv7 Thumb-2 Windows PE files for static analysis and replays previously recorded events.

## Run

Install the packages from requirements.txt and run python main.py. On Windows, install PyInstaller and run .\build.ps1 to create dist\Erevos\Erevos.exe. Keep its _internal folder alongside the executable.

## Explore a sample

- Use **Open file**, drop a file, or pass its path to the executable at startup.
- Filter the **Symbols** tree to find functions, imports, exports, sections or strings. Enter a preferred virtual address, **rva:1000**, or **file:400** in the toolbar.
- The **Listing** and **Pseudocode** views share their selection. Pseudocode reconstructs C-like control flow. Lift preserves the instruction-level translation. Use **Xrefs**, **CFG** and **Bytes** for related evidence.
- **Research** contains linked Behavior rows, bundled and custom YARA rules, a curated set of MITRE ATT&CK candidates, PE structure and two-sample comparison. Open an evidence row to jump to its address or file offset.
- Use **Edit** to rename a function or comment an instruction. Saved annotations are keyed by file SHA-256. **Export report** saves the active listing and evidence as HTML.

## Replay a recording

Use **Import trace** to open a UTF-8 JSON recording with schema **erevos.trace.v1**. Copy the exact sample hash from the PE panel into sample_sha256. Events are ordered by time_ms. Their optional rva is a file-relative virtual address, and registers contains recorded values.

    {
      "schema": "erevos.trace.v1",
      "sample_sha256": "<64 hex digits from the PE panel>",
      "events": [
        {
          "time_ms": 0,
          "source": "recorder",
          "event": "Selected sample entry",
          "rva": "0x1000",
          "registers": {"rax": "0x0"}
        }
      ]
    }

**Previous event** and **Next event** select recorded state and open mapped code when an RVA is present. Static capability and ATT&CK rows are file-derived hypotheses. Imported events retain their supplied source, time and register values.

## Analysis scope

EREVOS owns the PE parser, listing model, instruction lift, evidence views, annotations and replay. It uses Capstone for instruction decoding, Qt for desktop widgets and YARA for matching rules. The first release handles PE files up to 128 MiB, uses bounded function discovery for its xref index, and reads up to 32 MiB for bounded static string extraction. The debugger-style controls operate on imported recordings. Run tests with python -m pytest.

## Static workspace shortcuts

Open the Capabilities view to review recognized APIs. Double-click a row to inspect the first indexed call site or the import slot. Import only means the bounded index found no direct call through that slot. Neither entry proves execution or malicious intent. Behavior follows the current listing.

Ctrl+P focuses search across symbols, addresses, strings and notes. Select a string and use Xrefs to find indexed references. Ctrl+Space toggles Flow graph. Click a block to sync the pseudocode, drag the canvas to pan and use Ctrl+wheel to zoom. Long listings show up to 80 blocks around the selection. CFG lists all blocks in the current listing. PE shows Shannon entropy for the first 256 KiB or less of each raw section. The HTML report includes the overview and entropy samples.

## C-like decompiler

Press F5 to focus Pseudocode. Ctrl+Alt+C copies the current function. The HTML report includes the reconstructed function. Select a conditional to jump to its branch instruction. A comparison and its consumer can share a source line.

The local pass recognizes frame slots, fixed stack allocations, some Windows x64 argument registers, x86 frame arguments, direct calls, conditional diamonds and simple pre-test and post-test loops. Integer types describe storage width. Variable names, prototypes and returns are heuristic. LOW8, HIGH8 and LOW16 denote register slices. An empty parameter list means no arguments recovered. Call arguments marked inferred are recent register assignments and may omit or include values incorrectly.

Output is for reading, not recompilation. Unresolved edges may use labels, flag expressions or jump_to(). Unknown operations remain asm(). The listing is bounded and linear, so unreachable bytes can appear after a return. Verify aliasing, flags, stack changes, indirect targets and type assumptions in Listing and Lift. The tool does not recover original symbols or perform full data-flow or type analysis.

## Types and dispatch recovery

Open View > Types or use the Types tab. Double-click an evidence row to jump to the instruction. The HTML export carries the same evidence. The decompiler tracks register origins and stack depth through local control flow, retaining facts that agree at joins. It recognizes Windows x64 integer argument registers, some stack parameters on x86 and x64, and common caller-cleaned x86 argument pushes. It infers tentative pointer layouts, padding, signed extensions and scaled array references. A field suffix is a hexadecimal byte offset. Padding represents unobserved bytes. Names, complete array lengths, original signedness and unused parameters cannot generally be recovered. Packed or overlapping layouts, floating-point conventions and complex aliases may still require manual analysis.

Switch recovery supports chains of at least three equality tests, bounded x86 absolute tables and a common MSVC x64 RVA dispatch. It validates file ranges and local instruction boundaries for every table target. Shared or non-linear arms can use labeled jumps. Unrecognized dispatches retain lower-level code. Use Lift and Listing to verify inferred expressions.

For integration tests, compile tests/layout.c from each MSVC developer prompt using cl /c /O2 /GS- and link /dll /noentry /nodefaultlib, with outputs build/layout-x86.dll and build/layout-x64.dll. Run python -m tests.check_layout or set PYTHONPATH to the project root and run python tests/check_layout.py. These files are read as bytes only.

## Analysis Intelligence

- Ctrl+Shift+G opens Call graph. The selected function sits between indexed callers and callees from the current listing. Click a function to recenter, or an import to open its first visible call site and declaration. Ctrl+wheel zooms. The graph groups repeated calls and displays up to 64 neighbors per side. Indexed callers depend on existing discovery limits. Calls through unresolved registers remain indirect.
- Ctrl+Shift+D shows Data Flow. Filter by register, Constant, Merge, Branch, Return, Windows API or No path. Double-click a fact to inspect its instruction. The first 1,800 facts appear in the panel. Export report includes the current function's full facts.
- Ctrl+Alt+I opens Windows API. The default list covers imported symbols. Select All SDK entries to search every bundled prototype by name, type or parameter. Declarations are extracted from local Windows SDK 10.0.26100.0 headers and simplified for reading. They omit annotations and may be incomplete. An API-set match by symbol is provisional. No online lookup is required.

The local pass uses integer register SSA. Version zero means a live-in, positive versions refer to listing positions and phi denotes merged predecessors. Constants survive a merge only on agreement. Supported integer operations wrap at operand width. Partial writes and unknown results invalidate the corresponding constant. Calls invalidate volatile registers under the Windows calling convention. This is not memory SSA. Floating point, unusual calling conventions, aliasing and unknown indirect edges limit the analysis. Consistent return definitions and unchanged arguments at known API boundaries provide signature hints.

Dimmed listing rows have no path from the current entry in the local graph. A constant branch or a missing edge can both produce this result. The tool retains these rows for manual review. Interpret all findings as static hypotheses.
## Function review

**Ctrl+Shift+F** opens Functions. Search by VA, original byte hash, normalized hash, name or suggestion. The × count groups identical normalized listings. Select a row to inspect the two SHA-256 values and the naming evidence. Apply name saves the selected proposal or a manual C identifier to the current file's annotations. Restore original removes that alias. Existing names stay in place until edited. Local aliases are keyed by file SHA-256, function VA and the generated token. They change displayed pseudocode and report text only. A register-derived variable can represent several source-level values.

Function proposals describe imported calls or thunks. Suggested local names use recovered API parameters, record layouts, array access and switch selectors. These are review hints. Fingerprints index the current sample and the chosen comparison file. No external library or malware identity database is used.

**Ctrl+Alt+D** opens Function diff. Choose another PE at the prompt. Use Compare with… in Research to change candidates. Switch between Assembly and C-like, toggle Differences only or filter by status. Double-click a reference line to open its VA. Reports include hashes, aliases and pairing evidence.

Hashes cover decoded instruction bytes, excluding one trailing INT3 after a return or jump. Normalization uses architecture, local branch indices, referenced strings, resolved imports and generic placeholders for some external targets and RIP displacements. It retains ordinary literal operands. Exact means the decoded bytes and normalized fingerprints match. Normalized means only the latter match. Neither proves behavioral equivalence. Inferred C can also differ due to names or addresses.

Pairing prioritizes identical images, unique exports, byte and normalized hashes, then tentative reciprocal similarity using uncommon mnemonic triples. Tentative pairs require a score of at least 0.78 and a margin of 0.10 over alternatives retained for scoring. Shape combines mnemonic triples, normalized token overlap and length. It is not a probability. Cross-architecture matches require a common unique export. One-sided entries can represent undiscovered or ambiguous pairs. The automatic index is limited to 1,500 functions and 60,000 instructions per sample. Function boundaries inherit the bounded linear decoder's limitations.

### Function comparison integration test

Compile tests/versions.c with MSVC x64 /c /O2 /GS- and link /dll /noentry /nodefaultlib as build/before.dll. Repeat with /DREVISION as build/after.dll. With the layout fixtures present and PYTHONPATH set to the project root, run python tests/check_functions.py. The test reads the binaries without loading or running them.
## Decompiler engine

### Scalar recovery

For structured 32-bit unsigned leaf functions the decompiler propagates variable copies only when all incoming paths agree. It drops stale copies on reassignment and recomputes facts on loop edges. Simple stack-based loops can nest and have separate index names. Direct comparison chains may become short-circuit conditions when the branch targets agree. The renderer retains the original listing when it cannot account for every jump in the region.

Short x64 and ARM64 leaf patterns recover signed or unsigned indexed loads, read-only pointer types and zero-comparison predicates. These are inferred types. A comparison returning zero or one does not prove that the original source declared a bool. Inspect Types and Lift to verify the evidence. Optimized SIMD loops, arbitrary pointer aliasing and irreducible control flow remain outside this pass.

Run tests/check_nested.py with the local Zig compiler in build/compiler/ziglang and pycparser installed. It creates shared library fixtures for static inspection, then interprets the recovered arithmetic AST for selected cases without loading the libraries. Run tests/check_corpus.py build/Recovery.csv followed by tests/check_values.py build/Recovery.json for the wider matrix.

Select a named function and press Ctrl+T to review its C-like prototype. Keep the function identifier and use arg1, arg2 and so on in order. Change return or argument types, or clear the line to restore automatic inference. Use Functions to change displayed aliases separately. Overrides persist locally by file SHA-256 and VA. Prototypes describe the analyst's interpretation and can disagree with the instructions.

Data Flow now tracks up to 64 fixed, non-overlapping stack locations per listing relative to the entry stack pointer. It tracks exact-width integer MOV stores and loads and joins across local branches. Calls and possible aliasing stores invalidate saved constants. This does not model general heap or global memory. The Types tab records frame evidence. The decompiler can use local direct callee summaries across one call edge, bounded to 24 targets and inferred from indexed functions of at most 384 instructions. The analysis cannot resolve arbitrary indirect calls. Compiler frame setup and conditional moves are simplified only for recognized patterns.

For Windows x64, Research > PE includes a bounded scan for MSVC RTTI and virtual function tables, with navigable method addresses. Detection validates image-relative metadata, raw type descriptors and executable method addresses. Virtual dispatch patterns in a function are separate hypotheses. A candidate slot does not identify a runtime class. Nested layout inference supports a pointer field followed by nearby, aligned child member loads. Padding and field names remain inferred. Validated MSVC x64 base descriptors populate an inheritance tree. Open Edit → Shared type library (Ctrl+Alt+L) to inspect methods, infer switch enums and bind reusable classes, records or unions. See [C++ recovery and shared types](TYPES.md) for examples and limits.

The MSVC fixture is tests/engine.cpp. Compile with /O2 /GR /GS- and link the x64 object as build/engine.dll using /dll /noentry /nodefaultlib and the SDK msvcrt.lib and ucrt.lib. Run python tests/check_engine.py with the project root and dependencies on PYTHONPATH. The fixture is analyzed as bytes.

## Professional workspace

Open up to 12 local binaries in movable tabs with Ctrl+O. Save a project with Ctrl+S or save a copy with Ctrl+Shift+S. Open a project with Ctrl+Alt+O. Launch without arguments to resume the last session. Explicit command-line paths start a separate working set that becomes the last session when saved or closed.

Projects are unencrypted JSON snapshots up to 32 MiB. They reference local binaries by absolute path and SHA-256. They include annotations, navigation, layout, recorded trace data and saved custom YARA results. Comparisons are recomputed from the candidate file. Keep the original files available. Use Locate binary to recover a moved input. Only open trusted projects. Project annotations are isolated from the default per-hash notes. Save again to update a named snapshot. The undo stack lasts for the current tab lifetime.

Use Ctrl+P to search symbols, notes, tabs and commands. Type > to restrict results to commands. Ctrl+B toggles bookmarks, F8 cycles bookmarks, Ctrl+Shift+K assigns a function color and Ctrl+Z / Ctrl+Y undo and redo annotation changes. Open View to detach Symbols, Inspector or Research. Close a floating panel to dock it. Right-click a listing or evidence row for related actions. Hover over pseudocode for mapped instructions and available type evidence.

Run tests/check_workspace.py with the engine.dll and layout-x64.dll fixtures in build to verify tab isolation, restoration and SHA-256 checks.

## Static triage

Ctrl+Shift+I opens Research → Triage. Choose Capabilities to inspect API calls and imports. Double-click an observation to inspect the first matching file offset. Right-click to copy a value. JSON exports all indexed observations regardless of the current filter, including current YARA results, candidate ATT&CK mappings and API evidence. HTML includes the triage table. Treat reports as potentially sensitive.

Network and local observations are pattern matches in printable ASCII and ASCII-range UTF-16LE. Domain suffix coverage is selective. Mapped strings use the PE index (32 MiB, 8,000 entries, 400 characters per entry). Overlay strings have a separate 2 MiB / 5,000 entry budget. The scanner keeps up to 1,200 observations and checks up to 512 nested MZ candidates. Entropy samples up to 256 KiB per section, flagging at least 7.4 bits per byte over 1 KiB or more. Certificate range checks do not verify digital signatures. Structural flags and string matches are review leads only. Absence of findings does not indicate safety.

Run tests/test_triage.py with pytest and tests/check_triage.py with the synthetic engine.dll fixture.

## Architecture support

The Windows host automatically chooses a decoder per PE tab. The supported input pairs are I386 / PE32, AMD64 / PE32+, ARMNT / PE32 and ARM64 / PE32+. ARMNT code is Thumb-2. ARM64EC, ARM64X and legacy ARM mode are outside the Windows PE decoder.

For ARM, F5 shows register-level translations with instruction mapping. Arithmetic, selected loads and stores, direct calls and conditional branches have explicit translations. Other operations retain assembly. Data Flow lists decoded register accesses. Windows exception metadata supplies additional function boundaries where present. Indirect calls can remain unresolved. Simple branches and loops can become if/else and do/while. ARM supports record inference and register-based prototype editing. The full SSA view remains x86/x64 only. Compare pairs unique named exports across architectures without a similarity score.

Build tests/arch.c using Zig 0.13 for each target triple aarch64-windows-msvc and thumb-windows-msvc. Use zig cc -target TRIPLE -O1 -ffreestanding -fno-stack-protector -c tests/arch.c -o build/ARCH.obj and zig lld-link /dll /noentry /nodefaultlib /out:build/ARCH.dll build/ARCH.obj with ARCH set to aarch64 or thumb. Run tests/check_arch.py with those DLLs and both layout fixtures. tests/test_arch.py uses in-memory examples without a compiler.

## Android APK review and external AI

Open .apk via Ctrl+O or drop an APK into the workspace. Android tabs show selected manifest declarations, DEX class definitions, method IDs (including external references), network strings, native library paths and archive inventory. Filter, double-click to copy a value, or export all indexed observations to JSON or HTML. Project restore requires the original APK and verifies SHA-256. Analysis does not install or launch apps.

Limits include 256 MiB input, 40,000 entries, 4 MiB manifest, 12 standard DEX files, 48 MiB per DEX and 96 MiB aggregate. The DEX reader targets versions 035 and 037–040. Per DEX it samples at most 30,000 strings, 500 class definitions and 1,000 method IDs with a shared row budget. Text and network matching are approximate. Native libraries are listed by archive path. Double-click a supported .so under Native to analyze it in a separate tab. APK signature verification and resource resolution remain outside this build.

Open **Plugins → AI researcher session** to authorize a live static research workspace. For a limited export, use **Plugins → External AI and MCP**. Models run outside the application. See the [external researcher guide](EXTERNAL_AI.md) for session controls, Ollama, OpenCode, Claude Code, ChatGPT and batch processing.

The synthetic FieldNotes fixture is built from tests/android using Android SDK aapt2 link, javac --release 8 and D8. Run tests/check_apk.py with build/FieldNotes.apk and build/engine.dll. No Android device is required.
