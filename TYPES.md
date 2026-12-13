# C++ recovery and shared types

Open a native binary and choose **Edit → Shared type library** (Ctrl+Alt+L).

## Read compiler evidence

On PE x64, the MSVC RTTI tab shows validated complete objects and nested base descriptors. Expand each vtable and double-click a method to open it. Research → PE, method evidence and HTML reports link inheritance to addresses. Ordinary displacements refer to the complete object. For virtual bases the viewer shows the vbptr, vbtable displacement and member displacement separately. The final runtime offset may vary.

The scan covers up to 4 MiB of eligible sections, 128 tables, 128 methods per table and 256 descriptors per hierarchy. Missing or unsupported RTTI can leave this tab empty. Decorated names may remain. Access specifiers, full field layouts and runtime dispatch cannot be read from these records alone.

## Apply an interpretation

1. Select **Definitions**. Choose a target in the current function. **Infer from target** appends an editable definition from scalar record fields, an overlay or numeric switch cases. Rename generated labels using the evidence you have.
2. Select a type and inspect the preview. EREVOS checks offsets and widths. The example below fits two 32-bit fields at offsets 0 and 4.
3. **Save library** makes definitions available across files for your Windows profile. Import replaces the editor contents. Export writes a portable .types file. Save before closing or applying if you want to keep edits in the library.
4. **Apply snapshot** stores one binding and its dependencies in the function annotations. It takes precedence over local structure edits. **Detach** restores those edits. Undo and redo work on the binding. Library changes require explicit reapplication. Opening a project never installs definitions globally.

```text
enum State uint32_t
Idle = 0
Running = 1

union Payload
uint32_t raw
int32_t signedValue

struct Header
0 State status

class Packet : Header
4 Payload payload.raw
```

With Packet selected, a field access such as `arg1->field_4` becomes `arg1->payload.raw`. A switch over status can show `case State::Running:`. For a local switch selector only the switch expression is cast. Unknown case values stay numeric.

An Overlay candidate appears for non-indexed accesses of different widths at offset zero alone. Partial reads can produce the same pattern. Bind a union with one matching member per observed integer type, or select a specific view in a record as above.

## Definition limits

Use ASCII names and fixed-width integer types from int8_t through uint64_t. Define dependencies first. Use aligned, increasing byte offsets in decimal or hex. A library supports 64 types, 128 members per definition, 32 KiB of text and layouts up to 64 KiB. Manual classes support one earlier record base with explicit offsets. The displayed public members are an analyst convention. The automatic RTTI tree supports multiple bases. Use the local structure editor for arrays. Packed records, nested pointer overrides and automatic recovery of original enum labels are outside this format.

