"""Entry-relative stack identities for conservative stack SSA."""
from collections import defaultdict
import re

SLOT = re.compile(r"(?:(byte|word|dword|qword) ptr )?\[([re][bs]p)(?: ([+-]) (0x[\da-f]+|\d+))?\]$")
SIZE = {"byte":1,"word":2,"dword":4,"qword":8}


class Frame:
    def __init__(self, rows, states, wide, sysv=False):
        self.access = {}
        self.names = {}
        self.sizes = {}
        self.evidence = []
        self.hide = set()
        self.unsafe = set()
        self.wide = wide
        self.states = states
        self.offset = {}
        self.blocked = set()
        uses = defaultdict(list)
        for i,state in sorted(states.items()):
            row = rows[i]
            for op in row.operands.split(", "):
                match = SLOT.fullmatch(op)
                if not match:
                    continue
                size, reg, sign, val = match.groups()
                origin = state.get("sp" if reg.endswith("sp") else "frame")
                if origin is None or reg.startswith("r") != wide:
                    continue
                off = int(val or "0",0) * (-1 if sign=="-" else 1)
                address = origin + off
                home = wide and not sysv and 8 <= address < 40
                if (address >= 0 and not home) or address < -0x100000 or address < state.get("sp",address):
                    continue
                width = SIZE.get(size,0)
                if address+width>(40 if home else 0):
                    continue
                name = f"local_{-off:x}" if reg.endswith("bp") and off<0 else f"stack_{off:x}" if off>=0 else f"local_{-address:x}"
                if home:
                    name = f"home_{address:x}"
                uses[address].append((i,op,name,width))
        previous = None
        for address,entries in sorted(uses.items()):
            sizes = {e[3] for e in entries if e[3]}
            if not sizes:
                continue
            self.sizes[address] = max(sizes)
            if len(sizes)>1:
                self.blocked.add(address)
            if previous is not None and address < previous+self.sizes[previous]:
                self.blocked.update((previous,address))
            if previous is None or address+self.sizes[address] >= previous+self.sizes[previous]:
                previous = address
        for address,entries in uses.items():
            if address in self.blocked or address not in self.sizes or len(self.offset)>=64:
                self.unsafe.update((i,op.split("[",1)[1][:-1]) for i,op,_,_ in entries)
                continue
            name = next((e[2] for e in entries if e[2].startswith("local_")),entries[0][2])
            if name in self.offset:
                name += f"_at_{-address:x}"
            self.offset[name] = address
            for i,op,_,size in entries:
                self.names[i,op.split("[",1)[1][:-1]] = name
                if size:
                    self.access[i,op] = name
            self.evidence.append((entries[0][0],name,f"uint{self.sizes[address]*8}_t",
                                  f"Entry SP {address:+#x} · {len(entries)} references"))
        # Suppress only a matched fixed allocation with no unmodeled SP accesses.
        sp = "rsp" if wide else "esp"
        if rows and rows[0].operands.startswith(sp+", ") and rows[0].mnemonic=="sub":
            amount = rows[0].operands.split(", ")[1]
            exits = [i for i in states if rows[i].flow=="return"]
            if exits and all(i and rows[i-1].text==f"add {sp}, {amount}" and states[i].get("sp")==0 for i in exits):
                candidates = {0,*(i-1 for i in exits)}
                if all(i in candidates or sp not in r.operands or
                       any((i,op) in self.access for op in r.operands.split(", "))
                       for i,r in enumerate(rows)):
                    self.hide = candidates

    def update(self, row, i, state, result, fact, operand):
        if not self.offset:
            return
        dst, _, src = row.operands.partition(", ")
        key = self.access.get((i,dst))
        if row.mnemonic=="mov" and key:
            bits = self.sizes[self.offset[key]]*8
            value = operand(src,state)
            result[key] = fact(i+1, None if value is None else value & ((1<<bits)-1),bits)
        elif row.flow=="call" or row.memory_write or row.mnemonic in ("push","pop","leave","enter","syscall","sysenter"):
            for name in self.offset:
                result.pop(name,None)
        elif row.mnemonic=="mov" and (i,src) in self.access:
            source = state.get(self.access[i,src])
            if source and source.value is not None and dst in row.writes:
                from .recovery import base
                reg = base(dst)
                written = result.get(reg)
                if written and written.bits==source.bits:
                    result[reg] = fact(i+1,source.value,source.bits)

