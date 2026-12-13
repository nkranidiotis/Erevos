"""Conservative C-like reconstruction from bounded x86/x64 listings.

Each rendered statement retains its contributing instruction indices. Regions
are formed only over local edges, with an explicit label for unconsumed jumps.
"""
from collections import defaultdict
from dataclasses import dataclass
import re

from .recovery import Recovery
from .frame import Frame
from .signatures import direct
from .objects import nested
from .dataflow import RegisterFlow, literal
from .switches import discover, bodies


@dataclass(frozen=True)
class Source:
    text: str
    line_to_row: tuple
    row_to_line: tuple
    evidence: tuple = ()
    flow: tuple = ()
    unreached: frozenset = frozenset()
    links: tuple = ()


def identifier(value):
    name = re.sub(r"[^a-zA-Z0-9_]", "_", value)[:120]
    return name if name and not name[0].isdigit() else "fn_" + name


_PAIR = {"je": "==", "jne": "!=", "jg": ">", "jge": ">=", "jl": "<", "jle": "<=",
         "ja": ">", "jae": ">=", "jb": "<", "jbe": "<="}
_NEGATE = {"==": "!=", "!=": "==", "<": ">=", ">=": "<", ">": "<=", "<=": ">"}
_OP = {"add": "+", "sub": "-", "and": "&", "or": "|", "xor": "^", "shl": "<<", "shr": ">>"}
_MEM = re.compile(r"(?:(byte|word|dword|qword) ptr )?\[([^\]]+)\]$")
_SLOT = re.compile(r"([re][bs]p)(?: ([+-]) (0x[\da-f]+|\d+))?$")
_WIDTH = {"byte": 8, "word": 16, "dword": 32, "qword": 64}
_FAMILIES = [("rax", "eax"), ("rcx", "ecx"), ("rdx", "edx"), ("rbx", "ebx"),
             ("rsi", "esi"), ("rdi", "edi")] + [(f"r{i}", f"r{i}d") for i in range(8, 16)]
_REG = {reg: family for family in _FAMILIES for reg in family}
_TOKEN = re.compile(r"\b(?:[re](?:[abcd]x|[sd]i)|r(?:[89]|1[0-5])d?)\b")
_PARTS = {short: ("e" + base + "x", part) for base in "abcd"
          for short, part in ((base+"l", "LOW8"), (base+"h", "HIGH8"), (base+"x", "LOW16"))}
_MOVES = {"mov", "movabs", "movzx", "movsx", "movsxd", "lea"}


class Variables:
    def __init__(self, rows, arch):
        self.wide = arch == "x64"
        self.bits = 64 if self.wide else 32
        self.types = {}
        self.params = {}
        self.uses = set(_TOKEN.findall(" ".join(r.operands for r in rows)))
        self.fp = any(r.text in ("mov ebp, esp", "mov rbp, rsp") for r in rows[:6])
        # Only give stack offsets stable identities inside a single fixed allocation.
        self.frame_start = self.frame_end = -1
        sp = "rsp" if self.wide else "esp"
        changes = [(i, r) for i, r in enumerate(rows)
                   if r.mnemonic in ("push", "pop", "leave", "enter") or
                   (r.operands.split(",")[0] == sp and r.mnemonic not in ("cmp", "test"))]
        alloc = [(i, r) for i, r in changes if r.mnemonic == "sub"]
        if len(alloc) == 1 and alloc[0][0] < 12:
            start, r = alloc[0]
            if re.fullmatch(sp + r", (0x[0-9a-f]+|\d+)", r.operands):
                self.frame_start = start
                self.size = int(r.operands.split(", ")[1], 0)
                self.frame_end = next((i for i, _ in changes if i > start), len(rows))
        self.inputs = {}
        self.current = 0

    def bind(self, recovery):
        self.recovery = recovery
        self.params.update({f"arg{k}":bits for k,bits in recovery.params.items()})
        if self.wide:
            self.inputs = {r:k for k,r in enumerate(recovery.abi,1) if k in recovery.params}

    def reg(self, name, dest=False):
        if name not in _REG:
            return name
        full, low = _REG[name]
        bits = 64 if full in self.uses else 32
        number = self.inputs.get(full)
        state = self.recovery.states.get(self.current, {})
        if number and number in self.recovery.pointer and (dest or state.get(full) != number):
            number = None
        if number:
            var = f"arg{number}"
            bits = self.params[var]
        else:
            var = "result" if full == "rax" else "v_" + full[1:] if not full[1].isdigit() else "v_" + full
            self.types[var] = bits
        if bits == 64 and name == low and not dest:
            return f"(uint32_t){var}"
        return var

    def slot(self, expr, width, i):
        m = _SLOT.fullmatch(expr)
        if not m:
            return None
        base, sign, raw = m.groups()
        off = int(raw or "0", 0) * (-1 if sign == "-" else 1)
        arg = self.recovery.stack_arg(expr, i)
        if (i,expr) in self.frame.unsafe:
            return None
        if (i,expr) in self.frame.names:
            name = self.frame.names[i,expr]
            width = self.frame.sizes[self.frame.offset[name]]*8
        elif arg:
            name = f"arg{arg}"
        elif base.endswith("bp") and self.fp:
            if off < 0:
                name = f"local_{-off:x}"
            elif not self.wide and off >= 8 and off % 4 == 0:
                name = f"arg{off//4-1}"
            else:
                return None
        elif base.endswith("sp") and self.frame_start < i < self.frame_end and 0 <= off < self.size:
            name = f"stack_{off:x}"
        else:
            return None
        table = self.params if name.startswith("arg") else self.types
        if name not in table:
            table[name] = width or self.bits
        if width and width != table[name]:
            return f"*(uint{width}_t *)&{name}"
        return name

    def expr(self, raw, i, dest=False, address=False):
        self.current = i
        if raw in _PARTS:
            base, part = _PARTS[raw]
            return f"{part}({self.reg(base, True)})"
        if raw in _REG:
            return self.reg(raw, dest)
        match = _MEM.fullmatch(raw)
        if not match:
            return raw
        size, expr = match.groups()
        if not address:
            if (i,raw) in self.nested:
                return self.nested[i,raw]
            field = self.recovery.memory(raw, i, self.reg)
            if field:
                return field
        slot = self.slot(expr, _WIDTH.get(size), i)
        if slot:
            return ("&" if address else "") + slot
        if re.fullmatch(r"rip(?: [+-] (?:0x[0-9a-f]+|[0-9]+))?", expr):
            row = self.rows[i]
            offset = int(expr[6:], 0) * (-1 if expr[4] == "-" else 1) if len(expr) > 3 else 0
            expr = f"0x{row.va + len(row.raw) + offset:X}"
        expr = _TOKEN.sub(lambda m: self.reg(m[0]), expr)
        return f"({expr})" if address else f"*(uint{_WIDTH.get(size, self.bits)}_t *)({expr})"

    def width(self, raw):
        if raw in _PARTS:
            return 16 if raw.endswith("x") else 8
        if raw in _REG:
            return 64 if raw == _REG[raw][0] else 32
        return _WIDTH.get(raw.split(" ")[0], self.bits)


class Decompiler:
    def __init__(self, rows, arch, name, image=None):
        self.rows = rows
        self.name = identifier(name)
        self.vars = Variables(rows, arch)
        self.index = {r.va: i for i, r in enumerate(rows)}
        self.edges = {}
        self.incoming = defaultdict(list)
        self.loops = defaultdict(list)
        for i, r in enumerate(rows):
            if r.flow in ("jump", "branch") and r.target in self.index:
                target = self.index[r.target]
                self.edges[i] = target
                self.incoming[target].append(i)
                if target < i and r.flow == "branch":
                    self.loops[target].append(i)
        self.switches = discover(rows, image, self.edges, self.index, self.incoming)
        self.recovery = Recovery(rows, self.edges, self.switches, self.vars.wide,getattr(image,"is_sysv",False))
        self.frame = self.vars.frame = Frame(rows, self.recovery.states, self.vars.wide,getattr(image,'is_sysv',False))
        self.edit = getattr(image,"prototype_edits",{}).get(rows[0].va) if rows else None
        self.flow = RegisterFlow(rows, self.edges, self.switches, self.vars.wide, image,self.frame,direct(rows,image))
        # Address generation can read a 64-bit index after a zero-extending
        # 32-bit write. This does not turn the return value into a pointer.
        live = [rows[k] for k in self.recovery.states]
        scalar = {op for row in live for op in row.operands.split(", ")}
        for full, low in _FAMILIES:
            if low in scalar and full not in scalar:
                self.vars.uses.discard(full)
        self.vars.bind(self.recovery)
        self.vars.rows = rows
        self.lines = []
        self.evidence = list(self.recovery.evidence)+self.frame.evidence
        self.param_types = {}
        # An untouched Windows argument passed in the same ABI slot supplies
        # type evidence. Reject conflicting uses, stores and layout overrides.
        hints = defaultdict(set)
        if self.vars.wide:
            for site, api in self.flow.apis.items():
                if site not in self.flow.before or site in self.flow.unreached:
                    continue
                for n, (reg, param) in enumerate(zip(self.recovery.abi, api.args),1):
                    if (reg not in self.flow.before[site] and api.header in ("analyst","inferred")
                            and n not in self.recovery.params):
                        kind = param.rsplit(" ",1)[0]
                        bits = 64 if "*" in kind or "64" in kind else 32
                        self.vars.params[f"arg{n}"] = bits
                        self.recovery.params[n] = bits
                        self.vars.inputs[reg] = n
                    if (reg not in self.flow.before[site] and n in self.recovery.params
                            and n not in self.recovery.pointer):
                        kind = param.rsplit(" ",1)[0]
                        hints[n].add(kind)
                        self.evidence.append((site,f"arg{n}",kind,f"Passed unchanged to {api.name} as {param}"))
        self.param_types = {n:next(iter(kinds)) for n,kinds in hints.items() if len(kinds)==1}
        for idx, api in self.flow.apis.items():
            self.evidence.append((idx, api.name, api.result, api.text))
        self.omit = set() if set(self.frame.hide) & set(self.incoming) else set(self.frame.hide)
        nested(self)
        self.vars.nested = self.nested
        if image and rows:
            for c in getattr(image,"classes",()):
                if any(rows[0].va in table[1] for table in c.tables):
                    for b in c.bases:
                        self.evidence.append((0,b.parent,"MSVC base "+b.name,f"{b.location} in {c.name} · descriptor {b.descriptor:X}"))
            for cls,addr,methods,delta in getattr(image,"vtables",()):
                if rows[0].va in methods:
                    self.evidence.append((0,cls,"MSVC virtual method",f"Table {addr:X} · slot {methods.index(rows[0].va)} · object offset {delta}"))
        # Fold caller-cleaned pushes only after argument recovery has succeeded.
        if not self.vars.wide:
            for k, row in enumerate(rows):
                if row.flow == "call" and k+1 not in self.incoming and self.arguments(k).endswith("/* inferred */"):
                    count = int(rows[k+1].operands.split(", ")[1], 0)//4
                    self.omit.update(range(k-count, k))
                    self.omit.add(k+1)
        for dispatch in self.switches.values():
            if dispatch.table:
                lo, hi = dispatch.table
                self.omit.update(k for k,r in enumerate(rows) if lo <= r.va < hi and k not in self.incoming)
        if self.indirect and not any("rax" in r.operands and k not in self.indirect and k not in self.omit for k,r in enumerate(rows)):
            self.vars.uses.discard("rax")
        self.labels = set()
        self.small_returns = set()
        self.return_reg = "rax" if self.vars.wide and "rax" in self.vars.uses else "eax"
        self.has_result = self.flow.return_type != "VOID" and any(r.flow == "call" or
                              (r.operands.split(",")[0] in ("eax", "rax", "ax", "al") and
                               (r.mnemonic in _MOVES | set(_OP) | {"inc", "dec", "imul", "neg", "not"} or
                                r.mnemonic.startswith(("cmov","set"))))
                              for r in rows)

    def condition(self, i, invert=False, branch=None):
        row = self.rows[i]
        j = i - 1
        branch = branch or row.mnemonic
        op = _PAIR.get(branch)
        if j >= 0 and op and i not in self.incoming:
            prev = self.rows[j]
            a, _, b = prev.operands.partition(", ")
            if prev.mnemonic in ("dec", "inc") and op in ("==", "!=") and a in _REG:
                return f"{self.vars.expr(a, j)} {_NEGATE[op] if invert else op} 0", (i,)
            if b and (prev.mnemonic == "cmp" or (prev.mnemonic == "test" and op in ("==", "!="))):
                x = self.vars.expr(a, j)
                y = self.vars.expr(b, j)
                if prev.mnemonic == "test":
                    x, y = (x if a == b else f"({x} & {y})"), "0"
                elif op not in ("==", "!="):
                    prefix = "u" if branch in ("ja", "jae", "jb", "jbe") else ""
                    cast = f"({prefix}int{self.vars.width(a)}_t)"
                    x, y = cast + x, cast + y
                if invert:
                    op = _NEGATE[op]
                return f"{x} {op} {y}", (j, i)
        cond = row.pseudo.partition("if (")[2].partition(") goto")[0] or row.mnemonic + "_condition"
        return (f"!({cond})" if invert else cond), (i,)

    def arguments(self, i):
        # Contiguous register setup is suggestive only. Do not assign a prototype.
        api = self.flow.apis.get(i)
        if api and not api.args:
            return ""
        if i in self.incoming:
            return "/* args unknown */"
        self.vars.current = i
        if not self.vars.wide:
            if i+1 >= len(self.rows) or self.rows[i+1].mnemonic != "add":
                return "/* args unknown */"
            cleanup = re.fullmatch(r"esp, (0x[0-9a-f]+|[0-9]+)", self.rows[i+1].operands)
            size = int(cleanup[1],0) if cleanup else 0
            if not 4 <= size <= 64 or size % 4 or size//4 > i:
                return "/* args unknown */"
            args = []
            for j in range(i-1, i-1-size//4, -1):
                push = self.rows[j]
                if push.mnemonic != "push" or j in self.incoming or "esp" in push.operands:
                    return "/* args unknown */"
                args.append(self.vars.expr(push.operands, j))
            return ", ".join(args) + " /* inferred */"
        prepared = {}
        stack = {}
        for j in range(i - 1, max(-1, i - 10), -1):
            row = self.rows[j]
            dst, _, src = row.operands.partition(", ")
            if row.mnemonic not in _MOVES and not (row.mnemonic == "xor" and dst == src):
                break
            store = re.fullmatch(r"(?:qword|dword) ptr \[rsp \+ (0x[0-9a-f]+|[0-9]+)\]", dst)
            if store and row.mnemonic == "mov":
                stack.setdefault(int(store[1],0), dst)
            if dst in _REG:
                base = _REG[dst][0]
                prepared.setdefault(base, dst)
            if j in self.incoming:
                break
        values = []
        for reg in self.recovery.abi:
            if api and len(values) >= len(api.args):
                break
            known = self.flow.constant(i, reg)
            if known is not None:
                values.append(literal(known))
            elif reg in prepared:
                values.append(self.vars.reg(prepared[reg]))
            elif api and reg not in self.flow.before.get(i,{}) and len(values)+1 in self.param_types:
                values.append(f"arg{len(values)+1}")
            else:
                break
        if len(values) == len(self.recovery.abi):
            for offset in range(0 if len(values)==6 else 32, 96, 8):
                if offset not in stack or (api and len(values) >= len(api.args)):
                    break
                values.append(self.vars.expr(stack[offset], i))
        if values and api:
            values = [f"/* {param.split()[-1]} */ {val}" for val,param in zip(values,api.args)]
            if len(values) < len(api.args):
                return ", ".join(values) + " /* partial, inferred */"
        return ", ".join(values) + " /* inferred */" if values else "/* args unknown */"

    def statement(self, i):
        row = self.rows[i]
        m = row.mnemonic
        args = row.operands.split(", ")
        a = args[0]
        if row.flow == "return":
            if self.edit and self.edit.result.lower()=="void":
                return "return;"
            if self.has_result:
                last = next((r for r in reversed(self.rows[max(0, i-6):i])
                             if r.flow == "call" or r.operands.split(",")[0] in ("eax", "rax", "ax", "al")
                             and r.mnemonic not in ("cmp", "test")), None)
                if last and last.flow != "call" and last.operands.split(",")[0] in ("al", "ax"):
                    a = last.operands.split(",")[0]
                    self.small_returns.add(self.vars.width(a))
                    return "return " + self.vars.expr(a, i) + ";"
                self.small_returns.add(self.vars.width(self.return_reg))
                return "return " + self.vars.reg(self.return_reg) + ";"
            return "return;"
        if row.flow == "call":
            if i in self.indirect:
                return f"{self.vars.reg(self.return_reg,True)} = virtual_call(arg1, {self.indirect[i]} /* slot, other args unknown */);"
            target = identifier(row.reference.rsplit("!", 1)[-1]) if row.reference else (
                f"sub_{row.target:X}" if row.target is not None else f"(*{self.vars.expr(a, i)})")
            api = self.flow.apis.get(i)
            prefix = "" if api and api.result.lower() == "void" else self.vars.reg(self.return_reg, True) + " = "
            return f"{prefix}{target}({self.arguments(i)});"
        if row.flow == "jump":
            return self.jump(i)
        if m in ("cmove","cmovne") and i and i not in self.incoming and len(args)==2:
            prev=self.rows[i-1]
            if (prev.mnemonic in ("add","sub","xor","or","and","inc","dec") and
                    prev.operands.split(",")[0]==a and a in _REG and args[1] in _REG):
                old=self.vars.expr(a,i)
                op="==" if m=="cmove" else "!="
                return f"{self.vars.expr(a,i,True)} = {old} {op} 0 ? {self.vars.expr(args[1],i)} : {old};"
        if m == "cdq":
            return f"{self.vars.expr('edx', i, True)} = (int32_t){self.vars.expr('eax', i)} >> 31;"
        if m == "sar" and len(args) == 2:
            return f"{self.vars.expr(a, i, True)} = (int{self.vars.width(a)}_t){self.vars.expr(a, i)} >> {args[1]};"
        if m in ("nop", "endbr64", "endbr32"):
            return ""
        if self.vars.fp and (row.text in ("push ebp", "push rbp", "pop ebp", "pop rbp",
                                          "mov ebp, esp", "mov rbp, rsp") or m == "leave"):
            return ""
        if m in _OP or m in ("mov","imul","not","neg"):
            after = self.flow.after.get(i, {})
            if a in _REG and i not in self.flow.unreached:
                fact = after.get(_REG[a][0])
                if fact and fact.version == i+1 and fact.value is not None:
                    return f"{self.vars.expr(a, i, True)} = {literal(fact.value)};"
        if m in ("inc", "dec", "not", "neg") and len(args) == 1:
            if a in _REG and a == _REG[a][1] and _REG[a][0] in self.vars.uses:
                lhs = self.vars.expr(a, i, True)
                operation = {"inc": f"{lhs} + 1", "dec": f"{lhs} - 1", "not": f"~{lhs}", "neg":f"-{lhs}"}[m]
                return f"{lhs} = (uint32_t)({operation});"
            lhs = self.vars.expr(a, i, True)
            if m in ("inc", "dec"):
                return lhs + ("++;" if m == "inc" else "--;")
            return f"{lhs} = {'~' if m == 'not' else '-'}{self.vars.expr(a, i)};"
        if len(args) == 2:
            b = args[1]
            lhs = self.vars.expr(a, i, True)
            rhs = self.vars.expr(b, i, address=m == "lea")
            if m == "xor" and a == b and (a in _REG or a in _PARTS):
                return f"{lhs} = 0;"
            if m in _MOVES:
                if m in ("movsx", "movsxd", "movzx"):
                    sign = "u" if m == "movzx" else ""
                    rhs = f"({sign}int{self.vars.width(b)}_t){rhs}"
                if a in _REG and a == _REG[a][1] and _REG[a][0] in self.vars.uses:
                    rhs = f"(uint32_t)({rhs})"
                if rhs.startswith("arg") and rhs[3:].isdigit() and int(rhs[3:]) in self.recovery.pointer and a in _REG:
                    rhs = "(uintptr_t)" + rhs
                return f"{lhs} = {rhs};"
            if m in _OP or m == "imul":
                op = _OP.get(m, "*")
                if a in _REG and a == _REG[a][1] and _REG[a][0] in self.vars.uses:
                    return f"{lhs} = (uint32_t)({lhs} {op} {rhs});"
                if op == "+" and rhs.startswith("-"):
                    return f"{lhs} -= {rhs[1:]};"
                return f"{lhs} {op}= {rhs};"
        if m == "imul" and len(args) == 3:
            return f"{self.vars.expr(a, i, True)} = {self.vars.expr(args[1], i)} * {self.vars.expr(args[2], i)};"
        return f'asm("{row.text}");'

    def jump(self, i):
        row = self.rows[i]
        if i in self.edges:
            self.labels.add(self.edges[i])
            return f"goto loc_{row.target:X};"
        if row.target is not None:
            return f"jump_to(0x{row.target:X});"
        return f'asm("{row.text}");'


    def emit(self, depth, text, *indices):
        self.lines.append((depth, text, indices))

    def emit_switch(self, i, hi, depth):
        dispatch = self.switches[i]
        if dispatch.end > hi:
            return None
        arms = bodies(dispatch, self.rows, self.edges, self.incoming, i, hi)
        key = self.vars.expr(dispatch.selector, i)
        self.emit(depth, f"switch ({key}) {{", *range(i, dispatch.end))
        self.evidence.append((i, key, "switch", f"{len(dispatch.cases)-1} cases from " +
                              ("validated jump table" if dispatch.table else "equality tests")))
        if arms:
            for labels, begin, end in arms:
                for value, src in labels:
                    label = "default:" if value is None else f"case {value}:"
                    self.emit(depth+1, label, src if not dispatch.table else begin)
                for k in range(begin, end+1):
                    if k in self.omit:
                        continue
                    self.emit(depth+2, "break;" if self.rows[k].flow == "jump" else self.statement(k), k)
            after = arms[-1][2]+1
        else:
            for value, dest, src in dispatch.cases:
                label = "default:" if value is None else f"case {value}:"
                self.labels.add(dest)
                self.emit(depth+1, f"{label} goto loc_{self.rows[dest].va:X};", src)
            after = dispatch.end
        self.emit(depth, "}", after-1)
        return after

    def selection(self,i,hi):
        """Fuse a flags producer with its sole adjacent data consumer."""
        if i+1>=hi or i+1 in self.incoming or i+1 in self.omit:return None
        before,row=self.rows[i:i+2]
        move=row.mnemonic.startswith("cmov")
        if not move and not row.mnemonic.startswith("set"):return None
        # Do not consume a compare shared with another condition.
        for nxt in self.rows[i+2:i+34]:
            if ("eflags" in nxt.reads or "rflags" in nxt.reads) or nxt.flow=="branch" or nxt.mnemonic.startswith(("set","cmov")):return None
            if ("eflags" in nxt.writes or "rflags" in nxt.writes) or nxt.flow in ("return","call","stop"):break
            if nxt.flow=="jump":return None
        else:
            if len(self.rows)>i+34:return None
        branch="j"+row.mnemonic[4 if move else 3:]
        if branch not in _PAIR:return None
        dest,_,src=row.operands.partition(", ")
        # A memory CMOV reads the source even if the predicate is false.
        if move and (dest not in _REG or src not in _REG):return None
        if not move and dest not in _PARTS:return None
        if before.mnemonic not in ("cmp","test"):return None
        test,indices=self.condition(i+1,branch=branch)
        if len(indices)!=2:return None
        if move:
            yes=self.vars.expr(src,i+1)
            no=self.vars.expr(dest,i+1)
            value=f"{test} ? {yes} : {no}"
        else:
            value=f"({test})"
        lhs=self.vars.expr(dest,i+1,True)
        return f"{lhs} = {value};"

    def region(self, lo, hi, depth=1, skip_loop=None):
        i = lo
        while i < hi:
            row = self.rows[i]
            if i in self.omit or (row.mnemonic == "int3" and i and (i-1 in self.omit or self.rows[i-1].flow == "return") and i not in self.incoming):
                i += 1
                continue
            if row.flow=="jump" and self.edges.get(i)==i+1 and i not in self.incoming:
                i+=1
                continue
            selection=self.selection(i,hi)
            if selection:
                self.emit(depth,selection,i,i+1)
                i+=2
                continue
            if row.mnemonic=="cmp" and i+2<hi and i+1 not in self.incoming and i+2 not in self.incoming:
                lea,cmov = self.rows[i+1:i+3]
                dest,_,expr = lea.operands.partition(", ")
                left,_,bound = row.operands.partition(", ")
                branch = "j"+cmov.mnemonic[4:]
                if (lea.mnemonic=="lea" and cmov.mnemonic.startswith("cmov") and branch in _PAIR
                        and cmov.operands==f"{dest}, {left}" and left in _REG and dest in _REG
                        and _REG[dest]!=_REG[left] and re.fullmatch(r"0x[0-9a-f]+|\d+",bound)
                        and self.vars.width(left)==self.vars.width(dest)):
                    x = self.vars.expr(left,i)
                    t = "uint" if branch in ("ja","jae","jb","jbe") else "int"
                    test = f"({t}{self.vars.width(left)}_t){x} {_PAIR[branch]} {bound}"
                    alt = self.vars.expr(expr,i+1,address=True)
                    self.emit(depth,f"{self.vars.expr(dest,i+2,True)} = {test} ? {x} : {alt};",i,i+1,i+2)
                    i += 3
                    continue
            if i in self.switches:
                after = self.emit_switch(i, hi, depth)
                if after is not None:
                    i = after
                    continue
            # Optimized pre-test loops jump forward to a comparison whose
            # conditional back edge reaches the instruction after the jump.
            check = self.edges.get(i, -1)
            if (depth < 24 and row.flow == "jump" and i + 1 < check < hi - 1
                    and self.edges.get(check+1) == i+1 and self.rows[check+1].flow == "branch"
                    and self.incoming[check] == [i] and check+1 not in self.incoming):
                cond, sources = self.condition(check+1)
                if sources[0] == check:
                    self.emit(depth, "while (" + cond + ") {", i, *sources)
                    self.region(i+1, check, depth+1)
                    self.emit(depth, "}", check-1)
                    i = check+2
                    continue
            # A conditional latch can be rendered as do/while. Keep comparisons
            # inside the same region and never consume an externally targeted latch.
            latch = next((k for k in reversed(self.loops.get(i, ()))
                          if k < hi and k != skip_loop and k not in self.incoming
                          and (k-1 == i or k-1 not in self.incoming)), None)
            if depth < 24 and latch is not None:
                cond, sources = self.condition(latch)
                self.emit(depth, "do {", i)
                self.region(i, sources[0], depth+1, latch)
                self.emit(depth, "} while (" + cond + ");", *sources)
                i = latch + 1
                continue
            # Pair compare/test with the adjacent consumer only when no other edge
            # enters the conditional branch.
            branch = i
            if row.mnemonic in ("cmp", "test") and i+1 < hi and self.rows[i+1].flow == "branch":
                _, pair = self.condition(i+1)
                if len(pair) == 2:
                    branch = i+1
            if self.rows[branch].flow != "branch":
                self.emit(depth, self.statement(i), i)
                i += 1
                continue
            cond, src = self.condition(branch, True)
            if src[0] < i:
                # A region boundary separated the producer from the consumer.
                cond, src = f"!({self.rows[branch].mnemonic}_condition)", (branch,)
            target = self.edges.get(branch, -1)
            if depth < 24 and branch + 1 < target <= hi:
                end = target - 1
                tail = self.edges.get(end, -1) if self.rows[end].flow == "jump" else -1
                if tail == i and end not in self.incoming:
                    self.emit(depth, "while (" + cond + ") {", *src)
                    self.region(branch+1, end, depth+1)
                    self.emit(depth, "}", end)
                    i = target
                    continue
                if target < tail <= hi and end not in self.incoming:
                    self.emit(depth, "if (" + cond + ") {", *src)
                    self.region(branch+1, end, depth+1)
                    self.emit(depth, "} else {", end)
                    self.region(target, tail, depth+1)
                    self.emit(depth, "}", tail-1)
                    i = tail
                    continue
                self.emit(depth, "if (" + cond + ") {", *src)
                self.region(branch+1, target, depth+1)
                self.emit(depth, "}", end)
                i = target
                continue
            test, pair = self.condition(branch)
            if pair[0] < i:
                test, pair = self.rows[branch].mnemonic + "_condition", (branch,)
            self.emit(depth, f"if ({test}) {self.jump(branch)}", *pair)
            i = branch+1

    def typed_sum(self):
        # A small straight-line expression pass. Track register versions, so
        # reusing an argument register never changes an earlier array index.
        if not self.recovery.pointer or len(self.rows) > 48 or self.edges or self.nested or self.indirect:
            return None
        values = {full: (f"arg{num}", ()) for full,num in self.vars.inputs.items()}
        terms = []
        saved = []
        for i, row in enumerate(self.rows):
            dst, _, src = row.operands.partition(", ")
            op = row.mnemonic
            if row.flow == "return":
                if saved or len(terms) < 2 or any(r.mnemonic not in ("nop","int3") for r in self.rows[i+1:]):
                    return None
                used = [k for _,indices in terms for k in indices]
                if any(used.count(k) != 1 for k,raw in self.recovery.accesses):
                    return None
                if any(text in {f"arg{n}" for n in self.recovery.pointer} for text,_ in terms):
                    return None
                # A line per term keeps field-to-instruction navigation intact.
                lines = []
                for n, (value, origins) in enumerate(terms):
                    prefix = "return " if n == 0 else "     + "
                    end = n+1 == len(terms)
                    lines.append((1, prefix + value + (";" if end else ""), origins + ((i,) if end else ())))
                return lines
            if op == "push" and dst in ("esi", "edi", "ebx"):
                saved.append(dst)
                continue
            if op == "pop" and saved and saved[-1] == dst:
                saved.pop()
                continue
            if op not in ("mov","movsx","movzx","add") or dst not in _REG or dst != _REG[dst][1]:
                return None
            if terms and (op != "add" or dst != "eax"):
                return None
            if op == "add" and (dst != "eax" or src == "eax"):
                return None
            origins = (i,)
            if src in _REG:
                value, prev = values.get(_REG[src][0], (None, ()))
                if not value:
                    return None
                origins = prev + origins
            elif (i,src) in self.recovery.accesses:
                access = self.recovery.accesses[i,src]
                idx = None
                if access.index:
                    if access.index not in _REG:
                        return None
                    idx, prev = values.get(_REG[access.index][0], (None, ()))
                    if not idx or not re.fullmatch(r"arg\d+", idx):
                        return None
                    origins = prev + origins
                value = self.recovery.memory(src, i, lambda r: idx)
                if not value:
                    return None
                if op in ("movzx","movsx"):
                    value = f"({'u' if op=='movzx' else ''}int{access.size*8}_t){value}"
            else:
                mem = _MEM.fullmatch(src)
                num = self.recovery.stack_arg(mem[2],i) if mem else None
                if not num or op != "mov" or mem[1] != "dword":
                    return None
                value = f"arg{num}"
            if op == "add":
                if not terms:
                    if "rax" not in values:
                        return None
                    terms.append(values["rax"])
                terms.append((value,origins))
            else:
                values[_REG[dst][0]] = (value,origins)
        return None

    def simplify(self):
        expression = None if self.edit and self.edit.result.lower()=="void" else self.typed_sum()
        if expression:
            self.lines = expression
            return
        # Pure additions of unsigned fields have no intervening stores or calls.
        # Keep one line per load so the original address correspondence survives.
        visible = [(d,t,idx) for d,t,idx in self.lines if t]
        if (self.nested and not self.labels and not self.edges and 3<=len(visible)<=10
                and visible[-1][1]=="return result;" and self.vars.types.get("result")==32):
            terms = []
            for n,(depth,text,indices) in enumerate(visible[:-1]):
                prefix = "result = " if not n else "result += "
                rhs = text[len(prefix):-1]
                if (depth!=1 or not text.startswith(prefix)
                        or not re.fullmatch(r"arg\d+(?:->field_[a-f0-9]+){1,2}",rhs)
                        or "dword ptr" not in self.rows[indices[-1]].operands):
                    break
                last = n==len(visible)-2
                terms.append((1,("return " if not n else "     + ")+rhs+(";" if last else ""),
                              indices+(visible[-1][2] if last else ())))
            if len(terms)==len(visible)-1:
                self.lines = terms
                return
        # Fold a single-use assignment into an immediately following return.
        # Avoid labels, calls and alternate paths into the return.
        cleaned = []
        for depth, text, sources in self.lines:
            if text == "return result;" and cleaned and sources[0] not in self.incoming:
                prev_depth, previous, prev_sources = cleaned[-1]
                if (prev_depth == depth and previous.startswith("result = ") and
                        prev_sources[-1]+1 == sources[0] and prev_sources[0] not in self.labels
                        and self.rows[prev_sources[-1]].flow == "fallthrough"
                        and "result" not in previous[9:] and self.rows[prev_sources[-1]].mnemonic in _MOVES | {"imul"}):
                    cleaned.pop()
                    text = "return " + previous[9:]
                    sources = prev_sources + sources
            cleaned.append((depth, text, sources))
        self.lines = cleaned

    def render(self):
        if not self.rows:
            return Source("", (), ())
        self.region(0, len(self.rows))
        self.simplify()
        def parameter(name, bits):
            number = int(name[3:])
            if number in self.param_types:
                return f"{self.param_types[number]} {name}"
            return self.recovery.parameter(number, bits)
        params = ", ".join(parameter(name,bits) for name,bits in
                           sorted(self.vars.params.items(), key=lambda item:int(item[0][3:])))
        result = next(iter(self.small_returns)) if len(self.small_returns) == 1 else self.vars.types.get("result")
        kind = f"uint{result}_t" if self.has_result and result else "void"
        if self.flow.return_type and (not self.small_returns or min(self.small_returns) >= 32):
            kind = "void" if self.flow.return_type == "VOID" else self.flow.return_type
        if self.edit:
            kind = self.edit.result
            params = ", ".join(self.edit.args) or "void"
            self.evidence.insert(0,(0,self.name,kind,"Analyst prototype override"))
        lines = [f"{kind} {self.name}({params})", "{"]
        reverse = [0, 0]
        if self.recovery.layouts:
            lines = [text for text,_ in self.recovery.layouts] + [""] + lines
            reverse = [i for _,i in self.recovery.layouts] + [0] + reverse
        mapping = [None] * len(self.rows)
        groups = defaultdict(list)
        used = set(re.findall(r"\b\w+\b", " ".join(line[1] for line in self.lines)))
        for name, width in self.vars.types.items():
            if name in used:
                groups[width].append(name)
        for width, names in groups.items():
            for n in range(0, len(names), 4):
                lines.append(f"    uint{width}_t " + ", ".join(names[n:n+4]) + ";")
                reverse.append(0)
        if groups:
            lines.append("")
            reverse.append(0)
        for depth, statement, indices in self.lines:
            if indices[0] in self.labels:
                lines.append("    " * (depth-1) + f"loc_{self.rows[indices[0]].va:X}: ;")
                reverse.append(indices[0])
                self.labels.remove(indices[0])
            if not statement:
                continue
            for index in indices:
                if mapping[index] is None or (statement != "do {" and statement != "}"):
                    mapping[index] = len(lines)
            lines.append("    " * depth + statement)
            reverse.append(indices[-1])
        lines.append("}")
        reverse.append(len(self.rows)-1)
        next_line = len(lines)-1
        for i in reversed(range(len(mapping))):
            if mapping[i] is None:
                mapping[i] = next_line
            next_line = mapping[i]
        facts = tuple(self.flow.facts)
        if self.flow.limited:
            facts = ((0, "Limit", "Analysis incomplete", "Register convergence budget reached"),)
        return Source("\n".join(lines), tuple(reverse), tuple(mapping), tuple(self.evidence),
                      facts, frozenset(self.flow.unreached), tuple(self.flow.links))


def decompile(rows, arch, name, image=None):
    from . import arm, structured
    decoder=None
    if arch in arm.MODES:
        from .arm_source import render
        source=render(rows,arch,name,image)
        if rows and rows[0].va in getattr(image,"prototype_edits",{}):return source
    else:
        decoder=Decompiler(rows, arch, name, image)
        source=decoder.render()
    from . import leaf_types
    summary=leaf_types.summarize(rows,arch,decoder.recovery.abi if decoder and not decoder.edit else None)
    if summary:return leaf_types.render(summary,source,rows,name)
    recovered=structured.recover(source,rows,decoder)
    if recovered is not source:return recovered
    from .scalars import clean
    return clean(source,rows)

