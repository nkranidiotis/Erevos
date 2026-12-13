"""Recognize bounded local dispatches. All targets must be instruction starts."""
from collections import defaultdict
from dataclasses import dataclass
import re


@dataclass(frozen=True)
class Dispatch:
    selector: str
    end: int
    cases: tuple   # (value or None for default, target row, source row)
    table: tuple = ()


def _number(text):
    return int(text, 0) if re.fullmatch(r"-?(?:0x[0-9a-f]+|\d+)", text) else None


def _compare(row):
    if row.mnemonic != "cmp":
        return None, None
    reg, _, value = row.operands.partition(", ")
    if not re.fullmatch(r"e[abcd]x|e[sd]i|r(?:[89]|1[0-5])d", reg):
        return None, None
    return reg, _number(value)


def _chain(rows, start, key, edges, incoming):
    cases = []
    seen = set()
    j = start
    while j+1 < len(rows) and len(cases) < 128:
        reg, val = _compare(rows[j])
        if reg != key or val is None or rows[j+1].mnemonic != "je":
            break
        if val in seen or j+1 not in edges or j+1 in incoming or (j != start and j in incoming):
            return None
        seen.add(val)
        cases.append((val, edges[j+1], j+1))
        j += 2
    if len(cases) < 3 or j >= len(rows) or j in incoming:
        return None
    if rows[j].mnemonic == "jmp" and j in edges:
        cases.append((None, edges[j], j))
        j += 1
    else:
        cases.append((None, j, j))
    if min(t for _, t, _ in cases) < j:
        return None
    return Dispatch(key, j, tuple(cases))


def _full(reg):
    return "r"+reg[1:] if reg.startswith("e") else reg.removesuffix("d")


def _table(rows, start, key, last, image, edges, index, incoming):
    if image is None or last is None or not 1 <= last <= 255 or start+1 not in edges:
        return None
    j = start+2
    if j >= len(rows):
        return None
    if image.arch == "x86":
        m = re.fullmatch(r"dword ptr \[" + key + r"\*4 \+ (0x[0-9a-f]+)\]", rows[j].operands)
        if rows[j].mnemonic != "jmp" or not m:
            return None
        address, base = int(m[1], 0), 0
    else:
        # MSVC uses a RIP-relative image base and zero-extended table RVAs.
        if rows[j].mnemonic == "mov":
            dest, _, src = rows[j].operands.partition(", ")
            if src != key or not re.fullmatch(r"e[abcd]x|r(?:[89]|1[0-5])d", dest):
                return None
            idx = _full(dest)
            j += 1
        else:
            idx = _full(key)
        if j+3 >= len(rows):
            return None
        lea, load, add, jump = rows[j:j+4]
        m = re.fullmatch(r"(r\w+), \[rip ([+-]) (0x[0-9a-f]+|\d+)\]", lea.operands)
        if not m or lea.mnemonic != "lea" or m[1] == idx:
            return None
        base = lea.va + len(lea.raw) + int(m[3], 0) * (1 if m[2] == "+" else -1)
        n = re.fullmatch(r"(e[abcd]x|r(?:[89]|1[0-5])d), \[" + m[1] + r" \+ " + idx +
                         r"\*4(?: \+ (0x[0-9a-f]+|\d+))?\]", load.operands.replace("dword ptr ", ""))
        if not n or load.mnemonic != "mov" or _full(n[1]) == m[1]:
            return None
        dst = _full(n[1])
        if add.text != f"add {dst}, {m[1]}" or jump.text != f"jmp {dst}":
            return None
        address = base + int(n[2] or "0", 0)
        j += 3
    if any(k in incoming for k in range(start+1, j+1)):
        return None
    size = 4*(last+1)
    raw = image.bytes_at(address, size)
    if len(raw) != size:
        return None
    cases = []
    for k in range(last+1):
        va = base + int.from_bytes(raw[k*4:k*4+4], "little")
        if va not in index or index[va] <= j or address <= va < address+size:
            return None
        cases.append((k, index[va], j))
    default = edges[start+1]
    if default <= j or address <= rows[default].va < address+size:
        return None
    cases.append((None, default, start+1))
    return Dispatch(key, j+1, tuple(cases), (address, address+size))


def discover(rows, image, edges, index, incoming):
    result = {}
    i = 0
    while i+1 < len(rows):
        key, value = _compare(rows[i])
        found = None
        if key and rows[i+1].mnemonic == "je":
            found = _chain(rows, i, key, edges, incoming)
        elif key and rows[i+1].mnemonic == "ja":
            found = _table(rows, i, key, value, image, edges, index, incoming)
        if found:
            result[i] = found
            i = found.end
        else:
            i += 1
    return result


def bodies(dispatch, rows, edges, incoming, lo, hi):
    """Inline only disjoint, linear arms ending in return or a common join."""
    targets = defaultdict(list)
    for value, dest, source in dispatch.cases:
        targets[dest].append((value, source))
    order = sorted(targets)
    if order[0] != dispatch.end or order[-1] >= hi:
        return None
    groups = []
    join = None
    for pos, begin in enumerate(order):
        stop = order[pos+1] if pos+1 < len(order) else hi
        cursor = begin
        while cursor < stop and rows[cursor].flow in ("fallthrough", "call"):
            cursor += 1
        if cursor == stop or (pos+1 < len(order) and cursor+1 != stop):
            return None
        if any(not lo <= src < dispatch.end for k in range(begin, cursor+1) for src in incoming.get(k, ())):
            return None
        if rows[cursor].flow == "jump" and cursor in edges:
            if join is not None and edges[cursor] != join:
                return None
            join = edges[cursor]
        elif rows[cursor].flow != "return":
            return None
        groups.append((targets[begin], begin, cursor))
    if join is not None and join != groups[-1][2]+1:
        return None
    return groups

