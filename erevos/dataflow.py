"""Bounded integer register SSA over a function's decoded instruction graph."""
from collections import defaultdict, deque
from dataclasses import dataclass
import re
from .recovery import base
from .winapi import lookup

_FULL = set("rax rbx rcx rdx rsi rdi r8 r9 r10 r11 r12 r13 r14 r15".split())
_VOLATILE = ("rax","rcx","rdx","r8","r9","r10","r11")
_REG = re.compile(r"(?:[er](?:[abcd]x|[sd]i)|r(?:[89]|1[0-5])d?)$")
_NUM = re.compile(r"-?(?:0x[0-9a-f]+|\d+)$")


def width(reg):
    return 64 if reg in _FULL else 32


def literal(n):
    return str(n) if n < 10 else hex(n)


@dataclass(frozen=True)
class Fact:
    version: int = 0  # positive = write, negative = phi, zero = entry value
    value: int | None = None
    bits: int = 0


ENTRY = Fact()


def version(reg, fact):
    v = fact.version
    return f"{reg}.{v}" if v >= 0 else f"{reg}.phi{-v}"


def operand(name, state):
    if _NUM.fullmatch(name):
        return int(name, 0)
    if not _REG.fullmatch(name):
        return None
    fact = state.get(base(name), ENTRY)
    if fact.value is not None:
        return fact.value & ((1 << width(name))-1)


def compute(row, state):
    dst, _, src = row.operands.partition(", ")
    if not _REG.fullmatch(dst):
        return None
    op = row.mnemonic
    mask = (1 << width(dst))-1
    if op in ("xor", "sub") and dst == src:
        return 0
    x, y = operand(dst, state), operand(src, state)
    if op in ("mov","movabs") and y is not None:
        return y & mask
    if op in ("and","imul") and y == 0:
        return 0
    if op == "or" and y is not None and (y & mask) == mask:
        return mask
    if x is None:
        return None
    if op == "inc": return (x+1) & mask
    if op == "dec": return (x-1) & mask
    if op == "neg": return (-x) & mask
    if op == "not": return ~x & mask
    if y is None:
        return None
    if op == "add": return (x+y) & mask
    if op == "sub": return (x-y) & mask
    if op == "imul": return (x*y) & mask
    if op == "and": return x & y & mask
    if op == "or": return (x|y) & mask
    if op == "xor": return (x^y) & mask
    if op == "shl": return (x << (y & (width(dst)-1))) & mask
    if op == "shr": return x >> (y & (width(dst)-1))
    count = y & (width(dst)-1)
    if op == "sar":
        signed = x if x <= mask//2 else x-mask-1
        return (signed >> count) & mask
    if op == "rol": return ((x << count) | (x >> (width(dst)-count))) & mask
    if op == "ror": return ((x >> count) | (x << (width(dst)-count))) & mask


def transfer(row, i, state, wide, sysv=False):
    result = state.copy()
    dst = row.operands.split(",")[0]
    for reg in row.writes:
        root = base(reg)
        if root in _FULL:
            whole = bool(_REG.fullmatch(reg))
            value = compute(row, state) if reg == dst and whole else None
            result[root] = Fact(i+1, value, width(reg) if whole else 0)
    if row.flow == "call":
        for reg in (_VOLATILE+("rdi","rsi") if sysv else _VOLATILE) if wide else _VOLATILE[:3]:
            result[reg] = Fact(i+1)
    return result


def decide(prev, jump, state):
    a, _, b = prev.operands.partition(", ")
    if prev.mnemonic not in ("cmp","test") or not _REG.fullmatch(a):
        return None
    x, y = operand(a, state), operand(b, state)
    if x is None or y is None:
        return None
    size = 1 << width(a)
    y %= size
    if prev.mnemonic == "test":
        x, y = x & y, 0
        if jump not in ("je","jne"):
            return None
    if jump in ("jl","jle","jg","jge"):
        x = x-size if x >= size//2 else x
        y = y-size if y >= size//2 else y
    return {"je":x==y,"jne":x!=y,"jl":x<y,"jle":x<=y,"jg":x>y,"jge":x>=y,
            "jb":x<y,"jbe":x<=y,"ja":x>y,"jae":x>=y}.get(jump)


class RegisterFlow:
    def __init__(self, rows, edges, switches, wide, image=None, frame=None, signatures=None):
        self.links = []
        self.frame = frame
        self.rows = rows
        self.before, self.after, self.decisions = {}, {}, {}
        self.facts, self.unreached = [], set()
        self.apis = {}
        self.return_type = None
        self.limited = False
        self.wide = wide
        if not rows:
            return
        successors = {}
        parents = defaultdict(set)
        table_data = set()
        for start, dispatch in switches.items():
            if dispatch.table:
                lo, hi = dispatch.table
                table_data.update(i for i,r in enumerate(rows) if lo <= r.va < hi)
                successors[dispatch.end-1] = {d for _, d, _ in dispatch.cases}
        for i, row in enumerate(rows):
            if row.flow == "call" and image:
                api = lookup(image.imports.get(row.target)) or (signatures or {}).get(row.target)
                if api:
                    self.apis[i] = api
            dests = successors.setdefault(i, set())
            if i in edges:
                dests.add(edges[i])
            if row.flow in ("fallthrough","branch","call") and i+1 < len(rows):
                dests.add(i+1)
            for dest in dests:
                parents[dest].add(i)
        # A proven constant edge can remove an impossible phi input. Solve
        # again with fewer edges, keeping the original convergence budget.
        self._solve(successors, parents, edges, table_data, image, len(rows)*24+64, 0)

    def _solve(self, successors, parents, edges, table_data, image, budget, depth):
        rows, frame, wide = self.rows, self.frame, self.wide
        self.before, self.after = {0:{}}, {}
        queue = deque([0])
        removed = False
        while queue:
            i = queue.popleft()
            budget -= 1
            if budget < 0:
                self.limited = True
                self.before.clear()
                self.after.clear()
                return
            outgoing = transfer(rows[i], i, self.before[i], wide,getattr(image,"is_sysv",False))
            if frame:
                frame.update(rows[i],i,self.before[i],outgoing,Fact,operand)
            if self.after.get(i) == outgoing:
                continue
            self.after[i] = outgoing
            for dest in successors[i]:
                prior = self.before.get(dest)
                if prior is None:
                    self.before[dest] = outgoing
                else:
                    merged = prior.copy()
                    for reg in prior.keys() | outgoing.keys():
                        old, new = prior.get(reg, ENTRY), outgoing.get(reg, ENTRY)
                        if old == new:
                            continue
                        # Only actual joins get phi definitions. On a single edge
                        # replace the old snapshot when a loop reaches a fixpoint.
                        if len(parents[dest]) == 1 and dest != 0:
                            merged = outgoing
                            break
                        merged[reg] = Fact(old.version if old.version == new.version else -dest-1,
                                           old.value if old.value == new.value else None,
                                           old.bits if old.bits == new.bits else 0)
                    if merged == prior:
                        continue
                    self.before[dest] = merged
                queue.append(dest)
        for i, row in enumerate(rows):
            if i in self.before and i and row.flow == "branch" and i in edges and parents[i] == {i-1}:
                outcome = decide(rows[i-1], row.mnemonic, self.before[i-1])
                if outcome is not None:
                    self.decisions[i] = outcome
                    dead = i+1 if outcome else edges[i]
                    if depth < 4 and edges[i] != i+1 and dead in successors[i]:
                        successors[i].remove(dead)
                        parents[dead].discard(i)
                        removed = True
        if removed:
            return self._solve(successors, parents, edges, table_data, image, budget, depth+1)
        live = set()
        work = [0]
        while work:
            i = work.pop()
            if i in live:
                continue
            live.add(i)
            if i in self.decisions:
                dest = edges[i] if self.decisions[i] else i+1
                if dest < len(rows):
                    work.append(dest)
            else:
                work.extend(successors[i])
        self.unreached = set(range(len(rows))) - live - table_data
        self._describe(parents, live)

    def _describe(self, parents, live):
        returns = []
        for i, row in enumerate(self.rows):
            if i in self.unreached:
                if i-1 not in self.unreached:
                    end = i+1
                    while end in self.unreached:
                        end += 1
                    self.facts.append((i, "No path", f"{end-i} instruction(s)", "No edge from entry in this local graph"))
                continue
            if i not in live:
                continue
            state = self.before[i]
            for reg, fact in sorted(state.items()):
                if fact.version == -i-1:
                    for p in sorted(parents[i]):
                        if p in self.after:
                            incoming = self.after[p].get(reg, ENTRY)
                            self._link(i, reg, incoming, "phi")
                    args = {version(reg, self.after[p].get(reg, ENTRY)) for p in parents[i] if p in self.after}
                    if i == 0:
                        args.add(version(reg, ENTRY))
                    self.facts.append((i, "Merge", version(reg,fact), "φ(" + ", ".join(sorted(args)) + ")"))
            if i in self.decisions:
                self.facts.append((i, "Branch", "Taken" if self.decisions[i] else "Fall through", row.text))
            if i in self.apis:
                api = self.apis[i]
                self.facts.append((i, "Local call" if api.header in ("analyst","inferred") else "Windows API", api.name, api.text))
            if row.flow == "return":
                f = state.get("rax", ENTRY)
                api = self.apis.get(f.version-1)
                returns.append(api.result if api else (f"uint{f.bits}_t" if f.bits else None))
                self.facts.append((i, "Return", returns[-1] or "Unknown", version("rax",f)))
            reads = sorted({base(r) for r in row.reads if base(r) in _FULL})
            if self.frame:
                for op in row.operands.split(", "):
                    slot = self.frame.access.get((i,op))
                    if slot and not (row.mnemonic=="mov" and row.operands.startswith(op+", ")):
                        reads.append(slot)
                        self.facts.append((i,"Stack read",version(slot,state.get(slot,ENTRY)),row.text))
            if row.flow == "return" and "rax" in state and "rax" not in reads:
                reads.append("rax")
            if row.mnemonic in ("xor","sub") and len(set(row.operands.split(", "))) == 1:
                reads = []
            for reg in reads:
                self._link(i, reg, state.get(reg, ENTRY), "read")
            inputs = ", ".join(version(reg,state.get(reg,ENTRY)) for reg in reads)
            for reg, fact in self.after[i].items():
                if fact.version != i+1 or (row.flow == "call" and reg != "rax"):
                    continue
                suffix = " = "+literal(fact.value) if fact.value is not None else ""
                kind = "Stack write" if self.frame and reg in self.frame.offset else "Constant" if suffix else "Definition"
                self.facts.append((i, kind, version(reg,fact)+suffix,
                                   row.text + (f"   ←   {inputs}" if inputs else "")))
        if returns and len(set(returns)) == 1:
            self.return_type = returns[0]

    def _link(self, use, reg, fact, kind):
        if fact.version:
            self.links.append((abs(fact.version)-1, use, version(reg, fact), kind))

    def constant(self, i, reg):
        return operand(reg, self.before.get(i, {})) if i not in self.unreached else None

