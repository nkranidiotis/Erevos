from dataclasses import replace
from types import SimpleNamespace
import pytest
from test_evidence import function,row
from erevos.paths import prepare
from erevos.pe import Import
from erevos.fingerprints import Index

SINK=0x900000

def analyze(*profiles,arch="x64",fmt="PE"):
    api=Import(SINK,"kernel32.dll","CreateFileW") if fmt=="PE" else Import(SINK,"ELF","open")
    image=SimpleNamespace(arch=arch,format=fmt,imports={SINK:api})
    d=SimpleNamespace(image=image,strings={90:"notes.txt",91:"other.txt"},names={})
    idx=Index(profiles,False,arch,"")
    prepare(d,idx)
    return image


def mov(va,dst,src):
    return row(va,"mov",f"{dst}, {src}",writes=(dst,))


def string(va,dst="rcx",ref=90):
    return row(va,"lea",dst+", [rip + 8]",writes=(dst,),ref=ref)


def br(va,target,flow="branch"):
    return replace(row(va,"jne" if flow=="branch" else "jmp",target=target),flow=flow)


def ret(va):
    return replace(row(va,"ret"),flow="return")


def call(va,target=SINK):
    return row(va,"call",target=target)


def test_deep_chain_and_recursion():
    ps=[function(10,string(10),call(11,20),ret(12))]
    for n in range(20,1200,10):
        ps.append(function(n,call(n,n+10),ret(n+1)))
    ps.append(function(1200,call(1200),call(1201,20),ret(1202)))
    im=analyze(*ps)
    fact,=im.paths[10]
    assert len(fact.sites)==120 and fact.value=="notes.txt" and fact.origin==10
    assert len(set(fact.functions))==len(fact.functions)
    assert not im.paths_limited


@pytest.mark.parametrize("conflict",[True,False])
def test_local_join_and_agreement(conflict):
    p=function(10,string(10),br(11,14),string(12,ref=91) if conflict else row(12,"nop"),
               br(13,15,"jump"),row(14,"nop"),call(15),ret(16))
    assert analyze(p).paths[10][0].value==("" if conflict else "notes.txt")


def test_only_reachable_calls():
    p=function(10,br(10,12,"jump"),call(11),string(12),call(13),ret(14))
    fact,=analyze(p).paths[10]
    assert fact.sites==(13,) and fact.value=="notes.txt"


@pytest.mark.parametrize("order",[False,True])
def test_return_through_wrappers_then_call(order):
    a=function(10,string(10,"rdx"),call(11,20),mov(12,"rcx","rax"),call(13),ret(14))
    b=function(20,mov(20,"rcx","rdx"),call(21,30),ret(22))
    c=function(30,mov(30,"rax","rcx"),ret(31))
    im=analyze(*((c,b,a) if order else (a,b,c)))
    assert im.paths[10][0].value=="notes.txt"
    assert any(v.site==11 and v.role=="return" and v.origin==10 for v in im.bindings[10])
    assert any(v.role=="arg1" and v.expression=="arg2" for v in im.bindings[20])


def test_constant_return_after_add_and_arg_reorder():
    a=function(10,mov(10,"edx","41"),call(11,20),ret(12))
    b=function(20,mov(20,"ecx","edx"),call(21,30),ret(22))
    c=function(30,row(30,"lea","eax, [rcx + 1]",writes=("eax",)),ret(31))
    assert any(v.expression=="0x2a" and v.role=="return" for v in analyze(a,b,c).bindings[10])


def test_distinct_callers_and_tail_transfer():
    a=function(10,string(10),call(11,30),ret(12))
    b=function(20,string(20,ref=91),call(21,30),ret(22))
    c=function(30,br(30,SINK,"jump"))
    im=analyze(a,b,c)
    assert im.paths[10][0].value=="notes.txt"
    assert im.paths[20][0].value=="other.txt"
    assert not im.paths[30][0].value


def test_return_conflict_and_unknown_call_clobber():
    a=function(10,call(10,20),mov(11,"rcx","rax"),call(12),ret(13))
    b=function(20,br(20,23),string(21,"rax"),ret(22),string(23,"rax",91),ret(24))
    assert not analyze(a,b).paths[10][0].value
    c=function(30,string(30),call(31,None),call(32),ret(33))
    assert not analyze(c).paths[30][0].value


def test_stack_argument_and_spill():
    p=function(10,string(10),mov(11,"qword ptr [rsp + 0x20]","rcx"),call(12,20),ret(13))
    q=function(20,mov(20,"rcx","qword ptr [rsp + 0x28]"),call(21),ret(22))
    assert analyze(p,q).paths[10][0].value=="notes.txt"
    a=function(30,string(30),mov(31,"qword ptr [rsp + 8]","rcx"),mov(32,"rcx","qword ptr [rsp + 8]"),call(33),ret(34))
    assert analyze(a).paths[30][0].value=="notes.txt"


def test_x86_pushed_value():
    p=function(10,row(10,"push","0x1000",ref=90),call(11,20),ret(12))
    q=function(20,mov(20,"eax","dword ptr [esp + 4]"),row(21,"push","eax"),call(22),ret(23))
    assert analyze(p,q,arch="x86").paths[10][0].value=="notes.txt"


@pytest.mark.parametrize("arch,reg,other",[("x64","rdi","rsi"),("ARM64","x0","x1"),("ARMv7","r0","r1")])
def test_nonwindows_abi(arch,reg,other):
    literal=string(10,other) if arch=="x64" else row(10,"adr",other+", #0x1000",writes=(other,),ref=90)
    p=function(10,literal,call(11,20),ret(12))
    q=function(20,mov(20,reg,other),call(21),ret(22))
    assert analyze(p,q,arch=arch,fmt="ELF").paths[10][0].value=="notes.txt"


def test_loop_drops_disagreeing_value():
    p=function(10,string(10),br(11,14),string(12,ref=91),br(13,11,"jump"),call(14),ret(15))
    assert not analyze(p).paths[10][0].value


def test_partial_index_is_visible():
    p=function(10,*(call(i) for i in range(10,50)),ret(50))
    im=analyze(p)
    assert im.paths_limited and len(im.paths[10])==32


def test_return_of_import_is_forwarded_without_claiming_literal():
    p=function(10,call(10,20),mov(11,"rcx","rax"),call(12),ret(13))
    q=function(20,string(20),call(21),ret(22))
    im=analyze(p,q)
    assert any(v.site==12 and v.role=="arg1" and v.expression=="CreateFileW()" and v.origin==21 for v in im.bindings[10])
    assert not next(f for f in im.paths[10] if f.sites==(12,)).value


def test_partial_register_cannot_forward_a_pointer():
    p=function(10,string(10),call(11,20),mov(12,"rcx","rax"),call(13),ret(14))
    q=function(20,mov(20,"eax","ecx"),ret(21))
    assert not analyze(p,q).paths[10][0].value


def test_truncated_return_never_used():
    p=function(10,call(10,20),mov(11,"rcx","rax"),call(12),ret(13))
    q=replace(function(20,string(20,"rax"),ret(21)),bounded=True)
    im=analyze(p,q)
    assert im.paths_limited and not im.paths[10][0].value


def test_conservative_stack_alias():
    p=function(10,string(10),mov(11,"qword ptr [rsp + 8]","rcx"),
               mov(12,"byte ptr [rsp + 9]","al"),mov(13,"rcx","qword ptr [rsp + 8]"),call(14),ret(15))
    assert not analyze(p).paths[10][0].value
