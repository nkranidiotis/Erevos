
"""Static decoding, instruction lifting and evidence anchored to PE addresses."""

from bisect import bisect_right
from collections import defaultdict, deque, OrderedDict
from dataclasses import dataclass
import hashlib
import itertools

import capstone
from . import arm
from capstone.x86_const import X86_OP_IMM, X86_OP_MEM, X86_OP_REG, X86_REG_RIP

MAX_LISTING_BYTES = 8192
MAX_INDEX_BYTES = 2 * 1024 * 1024
MAX_INDEX_ENTRIES = 1400
MAX_KNOWN_FUNCTIONS = 12000

_CONDITIONS = {
    "je": "ZF == 1", "jne": "ZF == 0",
    "jb": "CF == 1", "jae": "CF == 0",
    "jbe": "CF == 1 || ZF == 1", "ja": "CF == 0 && ZF == 0",
    "js": "SF == 1", "jns": "SF == 0",
    "jl": "SF != OF", "jge": "SF == OF",
    "jle": "ZF == 1 || SF != OF", "jg": "ZF == 0 && SF == OF",
    "jo": "OF == 1", "jno": "OF == 0",
}
_TERMINATORS = frozenset(("branch", "jump", "return", "stop"))


@dataclass(frozen=True,slots=True)
class Instruction:
    va: int
    offset: int
    raw: bytes
    mnemonic: str
    operands: str
    pseudo: str
    flow: str
    target: int | None
    reference: str
    data_reference: int | None
    reads: tuple = ()
    writes: tuple = ()
    memory_write: bool = False

    @property
    def text(self):
        return f"{self.mnemonic} {self.operands}".rstrip()


@dataclass(frozen=True)
class Block:
    start: int
    end: int
    successors: tuple[int, ...]


@dataclass(frozen=True)
class SectionDelta:
    name: str
    status: str
    reference: str
    candidate: str


@dataclass(frozen=True)
class Comparison:
    reference: str
    candidate: str
    identical: bool
    sections: tuple[SectionDelta, ...]
    metrics: tuple[tuple[str, int, int, int, float | None], ...]


class Decoder:
    def __init__(self, image):
        self.image = image
        self.is_arm = image.arch in arm.MODES
        modes = {"x64": (capstone.CS_ARCH_X86, capstone.CS_MODE_64),
                 "x86": (capstone.CS_ARCH_X86, capstone.CS_MODE_32), **arm.MODES}
        self.md = capstone.Cs(*modes[image.arch])
        self.alignment = {"ARM64":4,"ARMv7":2,"ARM32":4}.get(image.arch,1)
        self.md.detail = True
        self.mode_map=getattr(image,"arm_modes",{})
        self.mode_starts=sorted(self.mode_map)
        self.engines={image.arch:self.md}
        for mode in set(self.mode_map.values())-{"data",image.arch}:
            engine=capstone.Cs(*arm.MODES[mode])
            engine.detail=True
            self.engines[mode]=engine
        self.register_names={}
        self.strings = {hit.va: hit.text for hit in image.strings()}
        self.names = {va: f"sub_{va:X}" for va in image.unwind if self.is_code(va)}

        self.names.update({va: name for va, name in image.exports.items() if self.is_code(va)})
        if image.entry and self.is_code(image.entry):
            self.names.setdefault(image.entry, "entry_point")
        for va in getattr(image,"function_starts",()):
            if len(self.names)>=MAX_KNOWN_FUNCTIONS:break
            if va not in self.names and self.is_code(va):self.names[va]=f"sub_{va:X}"
        self.starts = sorted(self.names)
        self.inbound = defaultdict(set)
        self.index_limited = False
        self.cache=OrderedDict()
        self.cached_rows=0

    def mode_at(self,va):
        i=bisect_right(self.mode_starts,va)
        return self.mode_map[self.mode_starts[i-1]] if i else self.image.arch

    def is_code(self, va):
        section = self.image.section_at(va)
        mode=self.mode_at(va)
        align={"ARM32":4,"ARMv7":2}.get(mode,self.alignment)
        return bool(section and section.executable and mode!="data" and va%align==0)

    def range_size(self, va, limit=MAX_LISTING_BYTES):
        section = self.image.section_at(va)
        if not self.is_code(va):
            return 0
        section_end = self.image.image_base + section.rva + section.mapped_size
        boundary = min(section_end, self.image.unwind.get(va, section_end))
        marker=bisect_right(self.mode_starts,va)
        if marker<len(self.mode_starts):boundary=min(boundary,self.mode_starts[marker])
        after = bisect_right(self.starts, va)
        if after < len(self.starts):
            boundary = min(boundary, self.starts[after])
        return min(boundary - va, limit)

    def containing(self, va):
        index = bisect_right(self.starts, va)
        return self.starts[index - 1] if index else va

    def index(self):
        """Discover additional direct-call entries and index decoded references."""
        queue = deque(self.starts)
        if self.image.entry in self.names:
            queue.remove(self.image.entry)
            queue.appendleft(self.image.entry)
        visited = set()
        decoded_bytes = 0
        while queue and len(visited) < MAX_INDEX_ENTRIES and decoded_bytes < MAX_INDEX_BYTES:
            start = queue.popleft()
            if start in visited:
                continue
            visited.add(start)
            cap = min(self.range_size(start, 2048), MAX_INDEX_BYTES - decoded_bytes)
            data = self.image.bytes_at(start, cap)
            decoded_bytes += len(data)
            pending = []
            if not data:continue
            for ins in self.engines[self.mode_at(start)].disasm(data, start):
                flow = self._flow(ins)
                target = self._branch_target(ins) if flow in {"call", "jump", "branch"} else None
                if target is not None:
                    self.inbound[target].add((ins.address, flow))
                    if flow == "call" and target not in self.names and len(self.names) < MAX_KNOWN_FUNCTIONS and self.is_code(target):
                        self.names[target] = f"sub_{target:X}"
                        pending.append(target)
                if flow == "fallthrough":
                    address = self._string_reference(ins)
                    if address is not None:
                        self.inbound[address].add((ins.address, "string"))
                if flow == "stop" or ins.address == start and flow == "return":
                    break
            if pending:
                self.starts = sorted(self.names)
                queue.extend(pending)
        self.index_limited = bool(queue)

    def _string_reference(self, ins):
        if self.is_arm:
            if ins.mnemonic == "adr" and ins.operands[-1].type == capstone.CS_OP_IMM:
                address = arm.target(ins,self.image.arch)
                if address in self.strings:
                    return address
            return None
        if ins.mnemonic in ("lea", "mov", "push"):
            for operand in ins.operands:
                address = operand.imm if operand.type == X86_OP_IMM else self._memory_target(ins, operand)
                if address in self.strings:
                    return address
        return None

    def _memory_target(self, ins, operand):
        if operand.type != X86_OP_MEM or operand.mem.index or operand.mem.segment:
            return None
        if operand.mem.base == X86_REG_RIP:
            return ins.address + ins.size + operand.mem.disp
        if not operand.mem.base:
            return operand.mem.disp & ((1 << (8 * self.image.pointer_size)) - 1)
        return None

    def _branch_target(self, ins):
        if self.is_arm:
            return arm.target(ins,self.image.arch)
        if len(ins.operands) == 1:
            operand = ins.operands[0]
            if operand.type == X86_OP_IMM:
                return operand.imm
            slot = self._memory_target(ins, operand)
            if slot in self.image.imports:
                return slot
        return None

    def _flow(self, ins):
        if self.is_arm:
            return arm.flow(ins)
        groups=ins.groups
        if capstone.CS_GRP_RET in groups:
            return "return"
        if capstone.CS_GRP_CALL in groups:
            return "call"
        if capstone.CS_GRP_JUMP in groups or ins.mnemonic.startswith("loop"):
            return "jump" if ins.mnemonic in ("jmp", "ljmp") else "branch"
        if ins.mnemonic in ("int3", "ud2", "hlt"):
            return "stop"
        return "fallthrough"

    def listing(self, va, limit=MAX_LISTING_BYTES):
        size=self.range_size(va,limit)
        key=(va,size)
        if key in self.cache:
            cached,labels=self.cache.pop(key)
            if all(self.names.get(addr)==value for addr,value in labels.items()):
                self.cache[key]=(cached,labels)
                return cached
            self.cached_rows-=len(cached)
        data = self.image.bytes_at(va, size)
        raw_offset = self.image.offset(va)
        rows = []
        if not data:return ()
        engine=self.engines[self.mode_at(va)]
        names=self.register_names
        def register(reg):
            if reg not in names:names[reg]=engine.reg_name(reg)
            return names[reg]
        for ins in engine.disasm(data, va):
            flow = self._flow(ins)
            target = self._branch_target(ins) if flow in ("call", "jump", "branch") else None
            linked = self.image.imports.get(target)
            label = linked.label if linked else self.names.get(target, "")
            data_reference = self._string_reference(ins) if flow == "fallthrough" else None
            if data_reference is not None:
                label = self.strings[data_reference][:100]
            lift_label = linked.symbol if linked else label
            pseudo = self._lift(ins, flow, target, lift_label if target is not None else "")
            try:
                reads, writes = ins.regs_access()
            except capstone.CsError:
                reads, writes = (), ()
            if self.image.arch=="ARM64" and ins.mnemonic in ("cmp","cmn","tst"):
                # These aliases discard the integer result. Only flags are written.
                reads=tuple(dict.fromkeys([*reads,*(op.reg for op in ins.operands if op.type==capstone.CS_OP_REG)]))
                writes=tuple(reg for reg in writes if ins.reg_name(reg)=="nzcv")
            if self.is_arm and ins.mnemonic in ("cbz","cbnz","tbz","tbnz"):
                # Capstone 5 sometimes reports a flag read for register-only tests.
                reads = tuple(r for r in reads if ins.reg_name(r) not in ("nzcv","cpsr","apsr"))
            rows.append(Instruction(ins.address, raw_offset + ins.address - va, bytes(ins.bytes),
                                    ins.mnemonic, ins.op_str, pseudo, flow, target, label, data_reference,
                                    tuple(map(register, reads)), tuple(map(register, writes)),
                                    any(op.type==capstone.CS_OP_MEM and op.access & capstone.CS_AC_WRITE for op in ins.operands)))
            if flow == "stop":
                break
        result=tuple(rows)
        if 0<len(rows)<=4096:
            labels={r.target:self.names.get(r.target) for r in rows if r.target is not None}
            self.cache[key]=(result,labels)
            self.cached_rows+=len(rows)
            while self.cached_rows>4096 or len(self.cache)>96:
                self.cached_rows-=len(self.cache.popitem(last=False)[1][0])
        return result

    def _lift(self, ins, flow, target, label):
        if self.is_arm:
            return arm.lift(ins,flow,target,label,self.image.arch)
        mnemonic = ins.mnemonic
        operands = ins.op_str
        target_text = label or (f"loc_{target:X}" if target is not None else f"*({operands})")
        if flow == "return":
            return f"return; /* {mnemonic} {operands} */".replace("  ", " ") if operands or mnemonic != "ret" else "return;"
        if flow == "call":
            return f"call {target_text};"
        if flow == "jump":
            return f"goto {target_text};"
        if flow == "branch":
            condition = _CONDITIONS.get(mnemonic, mnemonic + "_condition")
            return f"if ({condition}) goto {target_text};"
        if flow == "stop":
            return f"{mnemonic}();"
        lhs, comma, rhs = operands.partition(", ")
        if mnemonic == "mov" and comma:
            return f"{lhs} = {rhs};"
        if mnemonic == "lea" and comma:
            return f"{lhs} = address({rhs});"
        if mnemonic in ("cmp", "test") and comma:
            operator = "-" if mnemonic == "cmp" else "&"
            return f"flags = {lhs} {operator} {rhs};"
        if mnemonic == "xor" and len(ins.operands) == 2:
            first, second = ins.operands
            if first.type == second.type == X86_OP_REG and first.reg == second.reg:
                return f"{lhs} = 0; /* update flags */"
        operators = {"add": "+", "sub": "-", "and": "&", "or": "|", "xor": "^"}
        if mnemonic in operators and comma:
            return f"{lhs} {operators[mnemonic]}= {rhs}; /* update flags */"
        if mnemonic in ("push", "pop") and operands:
            return f"{operands} = pop();" if mnemonic == "pop" else f"push({operands});"
        if mnemonic == "nop":
            return "nop();"
        return f"asm({mnemonic} {operands});" if operands else f"asm({mnemonic});"

    @staticmethod
    def blocks(rows):
        if not rows:
            return ()
        instructions = {row.va for row in rows}
        leaders = {rows[0].va}
        for row in rows:
            next_va = row.va + len(row.raw)
            if row.flow in ("branch", "jump") and row.target in instructions:
                leaders.add(row.target)
            if row.flow in _TERMINATORS and next_va in instructions:
                leaders.add(next_va)
        blocks = []
        for _group, group in itertools.groupby(_tag_rows(rows, leaders), key=lambda entry: entry[0]):
            block_rows = [entry[1] for entry in group]
            first, last = block_rows[0], block_rows[-1]
            end = last.va + len(last.raw)
            successors = ()
            if last.flow in ("branch", "jump") and last.target is not None:
                successors = (last.target,)
            if last.flow in ("branch", "fallthrough", "call") and end in instructions and end not in successors:
                successors += (end,)
            blocks.append(Block(first.va, end, successors))
        return tuple(blocks)


def _tag_rows(rows, leaders):
    leader = rows[0].va
    for row in rows:
        if row.va in leaders:
            leader = row.va
        yield leader, row


def compare_images(reference, candidate):
    def sections(image):
        counts = defaultdict(int)
        result = {}
        for sec in image.sections:
            counts[sec.name] += 1
            result[sec.name, counts[sec.name]] = sec
        return result

    left, right = sections(reference), sections(candidate)
    deltas = []
    for key in dict.fromkeys((*left, *right)):
        old, new = left.get(key), right.get(key)
        name = f"{key[0]} ({key[1]})" if key[1] > 1 else key[0]
        if old is None:
            status = "Added"
        elif new is None:
            status = "Removed"
        elif len(reference.section_bytes(old)) != old.raw_size or len(candidate.section_bytes(new)) != new.raw_size:
            status = "Partial bytes"
        elif hashlib.sha256(reference.section_bytes(old)).digest() != hashlib.sha256(candidate.section_bytes(new)).digest():
            status = "Changed"
        elif old != new:
            status = "Layout changed"
        else:
            status = "Identical"
        left_label = f"RVA {old.rva:X}, {old.raw_size:,} B" if old else "—"
        right_label = f"RVA {new.rva:X}, {new.raw_size:,} B" if new else "—"
        deltas.append(SectionDelta(name, status, left_label, right_label))

    def measure(label, left_values, right_values):
        shared = len(left_values & right_values)
        union = len(left_values | right_values)
        return label, shared, len(left_values - right_values), len(right_values - left_values), shared / union if union else None

    imports = measure("Imports", {row.label.casefold() for row in reference.imports.values()},
                      {row.label.casefold() for row in candidate.imports.values()})
    left_strings, right_strings = {row.text for row in reference.strings()}, {row.text for row in candidate.strings()}
    string_label = "Strings (limited)" if reference.strings_limited or candidate.strings_limited else "Strings"
    return Comparison(reference.sha256, candidate.sha256, reference.sha256 == candidate.sha256, tuple(deltas),
                      (imports, measure(string_label, left_strings, right_strings)))
