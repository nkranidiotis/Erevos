"""Function-local argument provenance and conservative memory layouts."""
from collections import defaultdict, deque
from dataclasses import dataclass
import re

_ABI = ("rcx", "rdx", "r8", "r9")
SYSV = ("rdi","rsi","rdx","rcx","r8","r9")
_VOLATILE = (*_ABI, "rax", "r10", "r11")
_SIZE = {"byte": 1, "word": 2, "dword": 4, "qword": 8}
_STACK = re.compile(r"(esp|rsp|ebp|rbp)(?: \+ (0x[\da-f]+|\d+))?$")
_ACCESS = re.compile(r"(byte|word|dword|qword) ptr \[(\w+)(?: \+ (\w+?)(?:\*([1248]))?)?(?: \+ (0x[\da-f]+|\d+))?\]$")
_ALIAS = {part: "r"+a+"x" for a in "abcd" for part in (a+"l", a+"h", a+"x", "e"+a+"x")}
_ALIAS.update({"esi":"rsi", "edi":"rdi", "si":"rsi", "di":"rdi", "sil":"rsi", "dil":"rdi"})
_ALIAS.update({f"r{i}{suffix}":f"r{i}" for i in range(8,16) for suffix in "dwb"})


def base(reg):
    return _ALIAS.get(reg, reg)


@dataclass(frozen=True)
class Access:
    arg: int
    offset: int
    size: int
    index: str | None
    scale: int
    signed: bool
    read: bool
    row: int


def _stack_arg(expr, state, wide, abi=_ABI):
    m = _STACK.fullmatch(expr)
    if not m:
        return None
    offset = int(m[2] or "0", 0)
    if m[1].endswith("bp"):
        if "frame" not in state:
            return None
        offset += state["frame"]
    elif "sp" in state:
        offset += state["sp"]
    else:
        return None
    size = 8 if wide else 4
    if offset % size or offset < (8 if wide and abi==SYSV else 40 if wide else 4) or offset > 64*size:
        return None
    return offset // size + (6 if wide and abi==SYSV else 0)


def _advance(row, env, wide, abi=_ABI):
    result = env.copy()
    dst, _, src = row.operands.partition(", ")
    op = row.mnemonic
    size = 8 if wide else 4
    sp = "rsp" if wide else "esp"
    fp = "rbp" if wide else "ebp"
    if op in ("push", "pop") and "sp" in env:
        result["sp"] += size if op == "pop" else -size
    elif op in ("add", "sub") and dst == sp and "sp" in env and re.fullmatch(r"0x[0-9a-f]+|\d+", src):
        result["sp"] += int(src, 0) * (1 if op == "add" else -1)
    elif sp in row.writes and row.flow != "call":
        result.pop("sp", None)
    if fp in row.writes:
        result.pop("frame", None)
    if op == "mov" and dst == fp and src == sp and "sp" in env:
        result["frame"] = env["sp"]
    if op=="lea" and dst==fp and "sp" in env:
        m = re.fullmatch(r"\["+sp+r" \+ (0x[0-9a-f]+|\d+)\]",src)
        if m:
            result["frame"] = env["sp"]+int(m[1],0)
    if op=="mov" and dst==sp and src==fp and "frame" in env:
        result["sp"] = env["frame"]
    if op=="leave" and "frame" in env:
        result["sp"] = env["frame"]+size
    for reg in row.writes:
        result.pop(base(reg), None)
    if row.flow == "call":
        for reg in (*abi,"rax","r10","r11") if wide else ("rax", "rcx", "rdx"):
            result.pop(reg, None)
        if not wide:
            result.pop("sp", None)
    if op == "mov" and dst in row.writes and dst not in (sp, fp):
        match = re.fullmatch(r"(?:dword|qword) ptr \[(.*)\]", src)
        arg = _stack_arg(match[1], env, wide, abi) if match else env.get(base(src))
        if arg and (not wide or dst == base(dst)):
            result[base(dst)] = arg
    return result


def flow(rows, edges, switches, wide, abi=_ABI):
    # A register retains its origin only if every reachable predecessor agrees.
    if not rows:
        return {}
    states = {0: {"sp":0, **({reg:i+1 for i,reg in enumerate(abi)} if wide else {})}}
    work = deque([0] if rows else [])
    while work:
        i = work.popleft()
        row = rows[i]
        after = _advance(row, states[i], wide, abi)
        if i in switches:
            dispatch = switches[i]
            if dispatch.table:
                for k in range(i+1, dispatch.end):
                    after = _advance(rows[k], after, wide, abi)
            successors = {dest for _,dest,_ in dispatch.cases}
        else:
            successors = {edges[i]} if i in edges else set()
            if row.flow in ("call","fallthrough","branch") and i+1 < len(rows):
                successors.add(i+1)
        for dest in successors:
            if dest not in states:
                states[dest] = after
            else:
                common = {k:v for k,v in states[dest].items() if after.get(k) == v}
                if common == states[dest]:
                    continue
                states[dest] = common
            work.append(dest)
    return states


class Recovery:
    def __init__(self, rows, edges, switches, wide, sysv=False):
        self.abi = SYSV if sysv else _ABI
        self.wide = wide
        self.states = flow(rows, edges, switches, wide,self.abi)
        self.accesses = {}
        self.params = {}
        self.pointer = {}
        self.layouts = []
        self.signed = set()
        self.by_arg = defaultdict(list)
        self.evidence = []
        self.first = {}
        signed, unsigned = set(), set()
        for i, env in sorted(self.states.items()):
            row = rows[i]
            dst, _, src = row.operands.partition(", ")
            if row.mnemonic in ("xor", "sub") and dst == src:
                continue
            for reg in row.reads:
                root = base(reg)
                arg = env.get(root)
                if not arg or root not in self.abi or not wide or arg != self.abi.index(root)+1:
                    continue
                bits = 64 if reg == root else 32
                if row.mnemonic == "lea" and dst.startswith("e"):
                    bits = 32
                self.params[arg] = max(bits, self.params.get(arg, 0))
                self.first.setdefault(arg, (i, root))
            if (row.mnemonic=="cmp" or (row.mnemonic=="test" and dst==src)) and i+1<len(rows) and base(dst) in env:
                arg = env[base(dst)]
                branch = re.sub(r"^(?:set|cmov)","j",rows[i+1].mnemonic)
                if branch in ("jl","jle","jg","jge"):
                    signed.add(arg)
                elif branch in ("ja","jae","jb","jbe"):
                    unsigned.add(arg)
            for operand in row.operands.split(", "):
                match = _ACCESS.fullmatch(operand)
                if not match or row.mnemonic == "lea":
                    continue
                size, reg, index, scale, off = match.groups()
                if reg in ("rsp", "esp", "ebp", "rbp"):
                    arg = _stack_arg(operand.split("[")[1][:-1], env, wide,self.abi)
                    if arg:
                        self.params[arg] = max(self.params.get(arg,0), _SIZE[size]*8)
                        self.first.setdefault(arg, (i, f"stack + 0x{(arg-(6 if wide and sysv else 0))*(8 if wide else 4):x}"))
                    continue
                arg = env.get(base(reg))
                if not arg or (wide and reg != base(reg)):
                    continue
                if index and index[0].isdigit():
                    off, index = index, None
                access = Access(arg, int(off or "0",0), _SIZE[size], index, int(scale or "1"),
                                row.mnemonic in ("movsx", "movsxd"), operand != dst or row.mnemonic in ("cmp","test"), i)
                self.by_arg[arg].append(access)
                self.accesses[i, operand] = access
        # No writes or calls in this leaf. Qualify simple pointees conservatively.
        self.readonly=all(not r.memory_write and r.flow!="call" for r in rows)
        self.signed = signed - unsigned
        for arg, items in sorted(self.by_arg.items()):
            self._layout(arg, items)
        for num, (i, origin) in self.first.items():
            if num not in self.pointer:
                self.evidence.append((i, f"arg{num}", self.parameter(num, self.params[num]).split()[0],
                                      f"Incoming {origin}"))
        self.evidence.sort()

    def _layout(self, arg, items):
        offsets = defaultdict(set)
        for item in items:
            offsets[item.offset].add(item.size)
        if any(len(sizes) > 1 for sizes in offsets.values()):
            for off,sizes in offsets.items():
                if len(sizes)>1:
                    row=next(a.row for a in items if a.offset==off)
                    widths="/".join(str(s*8) for s in sorted(sizes))
                    self.evidence.append((row,f"arg{arg}","Possible union",f"Offset {off:#x} · {widths} bits, also consistent with partial access"))
            if set(offsets)=={0} and not any(a.index for a in items):
                tag=f"Overlay_{arg}"
                self.pointer[arg]=("union","union "+tag)
                self.params[arg]=64 if self.wide else 32
                self.layouts.append(("union "+tag+" {",items[0].row))
                for size in sorted(offsets[0]):
                    same=[a for a in items if a.size==size]
                    self.layouts.append((f"    {self._type(same)} as_{size*8};",same[0].row))
                self.layouts.append(("};",items[-1].row))
            return
        prev = 0
        fields = []
        for off in sorted(offsets):
            size = next(iter(offsets[off]))
            if off < prev or off > 4096 or off % size:
                return
            fields.append((off, size))
            prev = off+size
        if any(a.index for a in items):
            if len({a.size for a in items}) != 1 or any(a.index and a.scale != a.size for a in items):
                return
            self.pointer[arg] = ("array", self._type(items))
        elif 2 <= len(fields) <= 64:
            tag = f"Record_{arg}"
            self.pointer[arg] = ("struct", f"struct {tag}")
            self.layouts.append((f"struct {tag} {{", items[0].row))
            cursor = 0
            for offset, size in fields:
                same = [a for a in items if a.offset == offset]
                if offset > cursor:
                    self.layouts.append((f"    uint8_t pad_{cursor:x}[{offset-cursor}];", same[0].row))
                self.layouts.append((f"    {self._type(same)} field_{offset:x};", same[0].row))
                self.evidence.append((same[0].row, f"field_{offset:x}", self._type(same),
                                      f"arg{arg} + 0x{offset:x}, {size*8}-bit access"))
                cursor = offset + size
            self.layouts.append(("};", items[-1].row))
        elif len(fields) == 1 and fields[0][0] == 0:
            self.pointer[arg] = ("scalar", self._type(items))
        else:
            return
        self.params[arg] = 64 if self.wide else 32
        self.evidence.append((items[0].row, f"arg{arg}", self.pointer[arg][1]+" *",
                              f"{self.pointer[arg][0]} · {len(items)} accesses · {len(fields)} offsets"))

    @staticmethod
    def _type(items):
        sign = any(a.signed for a in items) and not any(a.read and not a.signed for a in items)
        return ("int" if sign else "uint") + str(items[0].size*8) + "_t"

    def parameter(self, number, bits):
        if number in self.pointer:
            kind,target=self.pointer[number]
            qualifier="const " if self.readonly and kind!="struct" and all(a.read for a in self.by_arg[number]) else ""
            return f"{qualifier}{target} *arg{number}"
        return f"{'int' if number in self.signed else 'uint'}{bits}_t arg{number}"

    def memory(self, raw, i, reg):
        acc = self.accesses.get((i, raw))
        if not acc or acc.arg not in self.pointer:
            return None
        kind, _ = self.pointer[acc.arg]
        name = f"arg{acc.arg}"
        if kind == "struct":
            return f"{name}->field_{acc.offset:x}"
        if kind == "union":
            return f"{name}->as_{acc.size*8}"
        if kind == "scalar":
            return "*" + name
        idx = reg(acc.index) if acc.index else "0"
        if acc.offset:
            idx = (idx + " + " if acc.index else "") + str(acc.offset//acc.size)
        return f"{name}[{idx}]"

    def stack_arg(self, expr, i):
        return _stack_arg(expr, self.states.get(i, {}), self.wide,self.abi)

