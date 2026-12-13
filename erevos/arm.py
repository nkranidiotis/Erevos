"""Windows ARM64 and ARMNT Thumb-2. Keep unknown operations explicit."""
import re
import capstone as cs
from capstone.arm_const import ARM_CC_AL, ARM_CC_INVALID

MODES = {"ARM32": (cs.CS_ARCH_ARM,cs.CS_MODE_ARM), "ARM64": (cs.CS_ARCH_ARM64, cs.CS_MODE_ARM),
         "ARMv7": (cs.CS_ARCH_ARM, cs.CS_MODE_THUMB)}


def flow(ins):
    m = ins.mnemonic.removesuffix(".w")
    if m in ("brk", "bkpt", "udf", "hlt"):
        return "stop"
    if m in ("ret", "retaa", "retab") or (m == "bx" and ins.op_str == "lr"):
        return "return"
    if m == "pop" and "pc" in ins.op_str:
        return "return"
    if m == "mov" and ins.op_str == "pc, lr":
        return "return"
    if ins.group(cs.CS_GRP_CALL):
        return "call"
    if ins.group(cs.CS_GRP_JUMP) or m in ("cbz","cbnz","tbz","tbnz","tbb","tbh"):
        return "jump" if m in ("b","br","bx","tbb","tbh") else "branch"
    if m == "ldr" and ins.op_str.startswith("pc,"):
        return "jump"
    return "fallthrough"


def target(ins,arch):
    ops = ins.operands
    if ops and ops[-1].type == cs.CS_OP_IMM and not ins.mnemonic.startswith("ldr"):
        return ops[-1].imm & ((1 << 64)-1 if arch == "ARM64" else 0xffffffff)
    return None


def lift(ins, kind, dest, label, arch):
    m = ins.mnemonic.removesuffix(".w")
    args = ins.op_str.replace("#","").split(", ")
    raw = f"asm({ins.mnemonic} {ins.op_str});"
    if kind == "return":
        return "return;" if m in ("ret","bx","mov") and ins.op_str in ("","lr","pc, lr") else raw + " /* return */"
    if kind == "stop":
        return raw
    if kind in ("branch","call","jump"):
        pointer = f"loc_{dest:X}" if dest is not None else f"*{args[0]}"
        if m in ("tbb","tbh","ldr"):
            return raw
        if kind == "call":
            return f"call {label or pointer};"
        if kind == "jump":
            return f"goto {pointer};"
        if m in ("cbz","cbnz"):
            cond = f"{args[0]} {'==' if m=='cbz' else '!='} 0"
        elif m in ("tbz","tbnz"):
            cond = f"bit({args[0]}, {args[1]}) {'==' if m=='tbz' else '!='} 0"
        elif m.startswith("b") and dest is not None:
            cond = "flags_" + m[1:].lstrip(".")
        else:
            return raw
        return f"if ({cond}) goto {pointer};"
    if arch != "ARM64" and ins.cc not in (ARM_CC_INVALID, ARM_CC_AL):
        return raw
    shift=re.fullmatch(r"([xwr]\d+), ([xwr]\d+), ([xwr]\d+), (lsl|lsr) #(\d+)",ins.op_str)
    op={"add":"+","sub":"-","eor":"^","orr":"|","and":"&","rsb":"-"}.get(m)
    if op and shift:
        dest,first,second,how,bits=shift.groups()
        shifted=f"({second} {'<<' if how=='lsl' else '>>'} {bits})"
        if m=="rsb":first,shifted=shifted,first
        return f"{dest} = {first} {op} {shifted};"
    if m in ("madd","msub") and len(args)==4 and all(re.fullmatch(r"[wx](?:\d+|zr)",a) for a in args):
        d,a,b,c=["0" if x.endswith("zr") else x for x in args]
        if d!="0":return f"{d} = {c} {'+' if m=='madd' else '-'} {a} * {b};"
    if m in ("ldr","str","ldp","stp"):
        access = re.fullmatch(r"([xwr]\d+|[wx]zr)(?:, ([xwr]\d+))?, \[(sp|[xr]\d+)(?:, #(-?(?:0x[\da-f]+|\d+)))?\](!)?(?:, #(-?(?:0x[\da-f]+|\d+)))?", ins.op_str)
        if access:
            first, second, base, displacement, pre, post = access.groups()
            regs = ", ".join(filter(None,(first,second)))
            width = 64 if first.startswith("x") else 32
            suffix = ("_pair" if second else "") + str(width)
            if first.endswith("zr"):
                if m!="str":return raw
                regs="0"
            address = base
            before = after = ""
            if displacement:
                offset = int(displacement,0)
                address = f"{base} {'+' if offset>=0 else '-'} {abs(offset)}"
                if pre:
                    before, address = f"{base} = {address}; ", base
            if post:
                after = f" {base} += {int(post,0)};"
            action = f"{regs} = load{suffix}({address});" if m.startswith("l") else f"store{suffix}({address}, {regs});"
            return before + action + after
    if m == "nop":
        return "/* nop */"
    if not all(re.fullmatch(r"-?\w+", a) for a in args):
        return raw
    args = ["0" if a in ("wzr","xzr") else a for a in args]
    if args[0] in ("0","pc"):
        return raw
    if m in ("cmp","tst","cmn") and len(args)==2:
        return f"flags = {m}({args[0]}, {args[1]});"
    if m in ("mov","movs","adr","adrp") and len(args)==2:
        value = args[1]
    else:
        ops = {"add":"+","sub":"-","mul":"*","and":"&","orr":"|","eor":"^","lsl":"<<","lsr":">>"}
        op = ops.get(m.removesuffix("s"))
        if not op or len(args) not in (2,3):
            return raw
        value = f"{args[-2]} {op} {args[-1]}"
    if m.endswith("s"):
        return f"{args[0]}, flags = {m}({', '.join(args[1:] if len(args)==3 or m=='movs' else args)});"
    return f"{args[0]} = {value};"


def render(rows,arch,name):
    from .decompile import Source, identifier
    if not rows:
        return Source("",(),())
    labels = {r.target for r in rows if r.flow in ("branch","jump")}
    lines = [f"/* {arch} register lift · ABI types unknown */",f"{identifier(name)}() {{"]
    reverse = [0,0]
    mapping, facts = [], []
    for i,r in enumerate(rows):
        if r.va in labels:
            lines.append(f"loc_{r.va:X}:")
            reverse.append(i)
        mapping.append(len(lines))
        lines.append("    "+r.pseudo)
        reverse.append(i)
        for action, regs in (("Read",r.reads),("Write",r.writes)):
            if regs:
                facts.append((i,action,", ".join(regs),r.text))
    lines.append("}")
    reverse.append(len(rows)-1)
    return Source("\n".join(lines),tuple(reverse),tuple(mapping),flow=tuple(facts))

