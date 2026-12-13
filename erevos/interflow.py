"""Static interprocedural must-values. No sample execution or external resolution."""
from collections import defaultdict, deque
from dataclasses import dataclass, replace
import re

from .frame import SLOT,SIZE
from .recovery import base,SYSV
from .winapi import lookup
from .research import web_slots,posix_name

MAX_ARGUMENTS=8
MAX_STEPS=400_000
MAX_BINDINGS=8192
NUMBER=re.compile(r"#?(-?(?:0x[\da-f]+|\d+))$")
ARM_SLOT=re.compile(r"([xwr]\d+), \[sp(?:, #(-?(?:0x[\da-f]+|\d+)))?\]$")
ELF_ARGS={"open":("path","flags"),"openat":("dirfd","path","flags"),"fopen":("path","mode"),
          "read":("fd","buffer","size"),"write":("fd","buffer","size"),"getaddrinfo":("node","service","hints","result"),
          "connect":("fd","address","length"),"socket":("domain","type","protocol"),"dlopen":("path","flags")}


@dataclass(frozen=True)
class Value:
    kind:str
    data:object
    origin:int|None=None
    bits:int=64
    delta:int=0

    def display(self):
        if self.kind=="param":
            return f"arg{self.data+1}"+(f" {self.delta:+d}" if self.delta else "")
        if self.kind=="api":return self.data+"()"
        if self.kind=="string":return repr(self.data)
        return hex(self.data)


def sized(value,bits):
    if value is None or value.bits<=bits:return value
    if value.kind in ("string","api"):return None
    if value.kind=="param":return replace(value,bits=bits,delta=normalize(value.delta,bits))
    return replace(value,data=value.data&((1<<bits)-1),bits=bits)


def normalize(n,bits):
    high=1<<(bits-1)
    return (n+high)%(high*2)-high


def offset_value(v,delta,bits,site):
    if not v:return None
    if not delta:return sized(v,bits)
    if v.kind=="int":return Value("int",(v.data+delta)&((1<<bits)-1),site,bits)
    if v.kind=="param" and v.bits>=bits:
        return replace(v,delta=normalize(v.delta+delta,bits),bits=bits,origin=site)
    return None


def bind(value,actual):
    if value is None or value.kind!="param":return value
    return offset_value(actual[value.data],value.delta,value.bits,value.origin)


@dataclass(frozen=True)
class Binding:
    site:int
    target:int
    role:str
    expression:str
    origin:int|None
    bits:int


@dataclass(frozen=True)
class Call:
    site:int
    target:int
    args:tuple
    result:Value|None
    tail:bool


def parameters(image,api):
    if image.format=="PE":
        proto=lookup(api)
        return proto.args if proto else web_slots(api)
    return ELF_ARGS.get(posix_name(api),())


class Engine:
    def __init__(self,decoder,index):
        self.decoder=decoder
        self.image=decoder.image
        self.profiles={p.va:p for p in index.entries}
        arch=self.image.arch
        self.arm=arch.startswith("ARM")
        self.size=8 if arch in ("ARM64","x64") else 4
        self.bits=8*self.size
        self.returns={}
        self.calls={}
        self.reads={}
        self.steps=0
        self.limited=index.limited or any(p.bounded for p in index.entries)
        if self.arm:
            self.regs=tuple(f"x{i}" for i in range(8)) if self.size==8 else ("r0","r1","r2","r3")
            self.ret=self.regs[0]
            self.volatile=set(f"x{i}" for i in range(19)) if self.size==8 else {*self.regs,"r12","ip","lr"}
            self.shadow=0
        else:
            sysv=self.image.format!="PE"
            self.regs=() if self.size==4 else SYSV if sysv else ("rcx","rdx","r8","r9")
            self.ret="rax"
            self.volatile={*self.regs,"rax","rcx","rdx","r10","r11"}
            self.shadow=32 if self.size==8 and not sysv else 0
        self.entry={"sp":0}
        for i in range(MAX_ARGUMENTS):
            key=self.regs[i] if i<len(self.regs) else self.stack_key(0,i,True)
            self.entry[key]=Value("param",i,bits=self.bits)

    def stack_key(self,sp,i,entry):
        return sp+self.shadow+(i-len(self.regs)+int(entry and not self.arm))*self.size

    def key(self,r):
        if self.arm:return "x"+r[1:] if r.startswith("w") else r
        return base(r)

    def width(self,r):
        if self.arm:return 32 if r.startswith("w") else self.bits
        if self.size==4:return 32 if r.startswith("e") else 0
        if r==base(r):return 64
        return 32 if r.startswith("e") or r.endswith("d") else 0

    def slot(self,operand,state):
        m=SLOT.fullmatch(operand)
        if not m or SIZE.get(m[1])!=self.size:return None
        start=state.get("sp" if m[2].endswith("sp") else "fp")
        if start is None:return None
        return start+int(m[4] or "0",0)*(-1 if m[3]=="-" else 1)

    def read(self,s,operand,site):
        if operand in ("xzr","wzr"):return Value("int",0,site,self.width(operand))
        n=NUMBER.fullmatch(operand)
        if n:return Value("int",int(n[1],0)&((1<<self.bits)-1),site,self.bits)
        if "[" in operand:return s.get(self.slot(operand,s))
        if operand in ("sp","fp"):return None
        width=self.width(operand)
        return sized(s.get(self.key(operand)),width) if width else None

    @staticmethod
    def clear_slots(s):
        for key in list(s):
            if isinstance(key,int):del s[key]

    def transfer(self,r,s):
        out=s.copy()
        dst,_,src=r.operands.partition(", ")
        op=r.mnemonic.removesuffix(".w")
        sp=s.get("sp")
        key=self.key(dst)
        for reg in r.writes:
            out.pop(self.key(reg),None)
            if reg in ("rbp","ebp"):out.pop("fp",None)
            if reg in ("rsp","esp","sp"):out.pop("sp",None)
        if op in ("add","sub") and dst in ("rsp","esp","sp"):
            n=NUMBER.fullmatch(src.removeprefix("sp, "))
            if n and sp is not None:out["sp"]=sp+int(n[1],0)*(1 if op=="add" else -1)
            else:out.pop("sp",None)
            return out
        if not self.arm and op=="mov" and dst in ("rbp","ebp") and src in ("rsp","esp"):
            if sp is not None:out["fp"]=sp
            return out
        if not self.arm and op in ("push","pop") and sp is not None:
            if op=="pop" and dst in ("esp","rsp"):
                out.pop("sp",None)
                self.clear_slots(out)
                return out
            if op=="push":
                out["sp"]=sp-self.size
                v=self.read(s,dst,r.va)
                if r.data_reference in self.decoder.strings and NUMBER.fullmatch(dst):
                    v=Value("string",self.decoder.strings[r.data_reference][:160],r.va,self.bits)
                out.pop(out["sp"],None)
                if v and len(out)<100:out[out["sp"]]=v
            else:
                out["sp"]=sp+self.size
                if sp in s and self.width(dst)==self.bits:out[key]=s[sp]
                out.pop(sp,None)
            return out
        arm_slot=ARM_SLOT.fullmatch(r.operands) if self.arm and op in ("ldr","str") else None
        if op=="str" or (not self.arm and op=="mov" and "[" in dst):
            offset=(sp+int(arm_slot[2] or "0",0) if arm_slot and sp is not None and
                    self.width(dst)==self.bits else None) if self.arm else self.slot(dst,s)
            if offset is None or offset%self.size:
                self.clear_slots(out)
            else:
                v=self.read(s,dst if self.arm else src,r.va)
                out.pop(offset,None)
                if v and len(out)<100:out[offset]=v
            return out
        if r.memory_write or (self.arm and op.startswith("st")):self.clear_slots(out)
        if dst not in r.writes or key in ("fp","sp","rsp","esp"):return out
        bits=self.width(dst)
        if not bits:return out
        v=None
        if r.data_reference in self.decoder.strings and (op in ("lea","adr") or
                op in ("mov","movabs") and NUMBER.fullmatch(src)):
            v=Value("string",self.decoder.strings[r.data_reference][:160],r.va,self.bits)
        elif op in ("mov","movabs"):v=self.read(s,src,r.va)
        elif arm_slot and sp is not None and bits==self.bits:v=s.get(sp+int(arm_slot[2] or "0",0))
        elif op in ("xor","sub") and dst==src:v=Value("int",0,r.va,bits)
        elif op=="lea" and not self.arm:
            m=re.fullmatch(r"\[(\w+)(?: ([-+]) (0x[\da-f]+|\d+))?\]",src)
            if m:
                delta=int(m[3] or "0",0)*(-1 if m[2]=="-" else 1)
                v=offset_value(self.read(s,m[1],r.va),delta,bits,r.va)
        elif op in ("inc","dec"):
            v=offset_value(self.read(s,dst,r.va),1 if op=="inc" else -1,bits,r.va)
        elif op in ("add","sub","xor","eor","and","or","orr"):
            parts=src.split(", ")
            if len(parts)==1:parts.insert(0,dst)
            if len(parts)==2:
                x,y=(self.read(s,o,r.va) for o in parts)
                if x and y and x.kind==y.kind=="int":
                    a,b=x.data,y.data
                    result={"add":a+b,"sub":a-b,"xor":a^b,"eor":a^b,"and":a&b,"or":a|b,"orr":a|b}[op]
                    v=Value("int",result&((1<<bits)-1),r.va,bits)
                elif y and y.kind=="int" and op in ("add","sub"):
                    v=offset_value(x,y.data if op=="add" else -y.data,bits,r.va)
                elif y and y.kind=="int" and y.data==0 and op!="and":v=x
        v=sized(v,bits)
        if v:out[key]=v
        return out

    def call(self,r,s,tail):
        args=[s.get(reg) for reg in self.regs]
        sp=s.get("sp")
        for i in range(len(args),MAX_ARGUMENTS):
            args.append(s.get(self.stack_key(sp,i,tail)) if sp is not None else None)
        api=self.image.imports.get(r.target)
        v=bind(self.returns.get(r.target),args)
        if api:
            proto=lookup(api) if self.image.format=="PE" else None
            if (proto and proto.result.lower()!="void") or (web_slots(api) and api.symbol in
                    ("InternetOpenUrlA","InternetOpenUrlW","WinHttpConnect","WinHttpOpenRequest")):
                v=Value("api",api.symbol,r.va,self.bits)
        return Call(r.va,r.target,tuple(args),v,tail)

    def solve(self,p):
        rows=p.rows
        positions={r.va:i for i,r in enumerate(rows)}
        state={0:self.entry}
        todo=deque([0])
        calls={}
        exits={}
        incomplete=p.bounded
        steps=0
        while todo:
            i=todo.popleft()
            steps+=1
            self.steps+=1
            if steps>len(rows)*18+32 or self.steps>MAX_STEPS:
                self.limited=True
                return (),None,set()
            r=rows[i]
            s=state[i]
            if r.flow=="return":
                exits[i]=s.get(self.ret)
                continue
            tail=r.flow=="jump" and r.target not in positions and (r.target in self.profiles or r.target in self.image.imports)
            if r.flow=="call" or tail:
                if r.target not in self.profiles and r.target not in self.image.imports:self.limited=True
                call=self.call(r,s,tail)
                if r.target in self.profiles or r.target in self.image.imports:calls[i]=call
                if tail:
                    exits[i]=call.result
                    continue
                out={k:v for k,v in s.items() if not isinstance(k,int) and k not in self.volatile}
                if self.image.arch=="x86":out.pop("sp",None)
                if call.result:out[self.ret]=call.result
            else:
                out=self.transfer(r,s)
            dests=[]
            if r.flow in ("branch","jump"):
                if r.target in positions:dests.append(positions[r.target])
                else:
                    incomplete=True
                    self.limited=True
            if r.flow in ("fallthrough","branch","call"):
                if i+1<len(rows):dests.append(i+1)
                else:incomplete=True
            for j in dests:
                if j in state:
                    old=state[j]
                    joined={k:v for k,v in old.items() if out.get(k)==v}
                    if joined==old:continue
                    state[j]=joined
                else:state[j]=out
                todo.append(j)
        values=set(exits.values())
        ret=next(iter(values)) if not incomplete and len(values)==1 else None
        used=set()
        for i,s in state.items():
            r=rows[i]
            if r.flow!="fallthrough" or (r.mnemonic in ("xor","sub") and r.operands.partition(", ")[0]==r.operands.partition(", ")[2]):continue
            for reg in r.reads:
                v=s.get(self.key(reg))
                if isinstance(v,Value) and v.kind=="param":used.add(v.data)
            if not self.arm:
                for n,part in enumerate(r.operands.split(", ")):
                    if n==0 and r.mnemonic=="mov":continue
                    if "[" in part:
                        v=s.get(self.slot(part,s))
                        if v and v.kind=="param":used.add(v.data)
        if ret and ret.kind=="param":used.add(ret.data)
        return tuple(calls[k] for k in sorted(calls)),ret,used

    def run(self):
        parents=defaultdict(set)
        for p in self.profiles.values():
            for r in p.rows:
                if r.flow in ("call","jump") and r.target in self.profiles:parents[r.target].add(p.va)
        todo=deque(self.profiles)
        queued=set(todo)
        while todo:
            va=todo.popleft()
            queued.remove(va)
            self.calls[va],ret,self.reads[va]=self.solve(self.profiles[va])
            if self.steps>MAX_STEPS:
                # A stale return summary could taint dependent callers.
                self.calls.clear()
                self.returns.clear()
                self.limited=True
                break
            if ret!=self.returns.get(va):
                self.returns[va]=ret
                for caller in sorted(parents[va]-queued):
                    queued.add(caller)
                    todo.append(caller)
        self.bindings()

    def bindings(self):
        # Propagate demand back through wrappers, including untouched ABI slots.
        demand=defaultdict(set)
        pending=deque()
        for root,sites in self.calls.items():
            for call in sites:
                api=self.image.imports.get(call.target)
                if api:self.reads[call.target]=set(range(min(MAX_ARGUMENTS,len(parameters(self.image,api)))))
                for i,v in enumerate(call.args):
                    if v and v.kind=="param":demand[call.target,i].add((root,v.data))
        for va,used in self.reads.items():
            pending.extend((va,n) for n in used)
        while pending:
            for va,i in demand[pending.popleft()]:
                if i not in self.reads[va]:
                    self.reads[va].add(i)
                    pending.append((va,i))
        rows=defaultdict(list)
        count=0
        for root,sites in self.calls.items():
            for call in sites:
                values=[(f"arg{i+1}",call.args[i]) for i in sorted(self.reads.get(call.target,()))]
                values.append(("return",call.result))
                for role,v in values:
                    if not v:continue
                    if count>=MAX_BINDINGS:
                        self.limited=True
                        break
                    rows[root].append(Binding(call.site,call.target,role,v.display(),v.origin,v.bits))
                    count+=1
        self.image.bindings=dict(rows)
        incoming=defaultdict(list)
        for caller,bindings in rows.items():
            for fact in bindings:
                if fact.target in self.profiles:incoming[fact.target].append((caller,fact))
        self.image.incoming_bindings=dict(incoming)

