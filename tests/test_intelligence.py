from types import SimpleNamespace
import pytest
from test_evidence import function
from test_interflow import string,mov,call,ret,br
from erevos.pe import Import,StringHit
from erevos.fingerprints import Index
from erevos.paths import prepare
from erevos.research import RuleHit,RuleResult,Technique
from erevos.intelligence import assess,android,LIMIT
from erevos.triage import Finding


def sample(imports,*profiles):
    image=SimpleNamespace(arch="x64",format="PE",pointer_size=8,
        imports={i:Import(i,*entry) for i,entry in enumerate(imports,100)},
        triage={"limited":False,"rows":[]},local_profiles={p.va:p for p in profiles})
    hit=StringHit(90,800,"https://docs.example.invalid/help","ascii")
    image.strings=lambda:(hit,)
    d=SimpleNamespace(image=image,strings={90:hit.text,91:"notes.txt"},names={})
    prepare(d,Index(profiles,False,"x64",""))
    return image


WEB=[("wininet.dll","InternetOpenUrlA"),("wininet.dll","InternetReadFile")]


@pytest.mark.parametrize("linked",[True,False])
def test_handle_and_literal(linked):
    p=function(10,string(10,"rdx"),call(11,100),mov(12,"rcx","rax" if linked else "0"),call(13,101),ret(14))
    report=assess(sample(WEB,p))
    assert any(l.basis=="Argument" and any(e.space=="file" and e.address==800 for e in l.evidence) for l in report.leads)
    assert ("docs.example.invalid" in report.summary)
    flows=[l for l in report.leads if l.basis=="Data flow"]
    assert bool(flows)==linked
    if linked:assert [e.address for e in flows[0].evidence][:2]==[11,13]


def test_import_without_code_and_fake_module():
    image=sample(WEB+[("custom.dll","InternetReadFile"),("winhttp.dll","InternetOpenUrlA")])
    image.triage["rows"]=[Finding("Network","URL","https://sample.invalid","ascii",12)]
    r=assess(image)
    assert [l.basis for l in r.leads]==["Context","Import only","Import only"]
    assert not assess(sample([("custom.dll","InternetOpenUrlA")])).leads
    assert "unverified" in r.scope


def test_separate_functions_and_branches():
    imports=[("kernel32.dll","WriteFile"),("kernel32.dll","CreateProcessW")]
    a=function(10,call(10,100),ret(11))
    b=function(20,call(20,101),ret(21))
    assert all(l.basis=="Call site" for l in assess(sample(imports,a,b)).leads)
    c=function(10,br(10,13),call(11,100),ret(12),call(13,101),ret(14))
    lead=assess(sample(imports,c)).leads[0]
    assert lead.basis=="Same function" and "exclusive" in lead.caveat


def test_wrapper_dedup_without_mixing_callers():
    a=function(10,string(10,"rdx"),call(11,30),ret(12))
    b=function(20,string(20,"rdx",91),call(21,30),ret(22))
    c=function(30,call(30,100),ret(31))
    d=function(40,call(40,10),ret(41))
    args=[l for l in assess(sample(WEB,a,b,c,d)).leads if l.basis=="Argument"]
    assert [l.functions for l in args]==[(10,30),(20,30)]
    assert "notes.txt" not in args[0].explanation and "docs.example" not in args[1].explanation


def test_rule_overlap_and_partial():
    im=sample([])
    im.triage["rows"]=[Finding("Network","URL","https://example.invalid","Hex · ascii token",101)]
    hits=(RuleHit("Other","x","$a",99,2),RuleHit("Here","x","$b",100,2))
    t=Technique("T1071.001","Web Protocols",(("test",12),))
    report=assess(im,RuleResult(2,hits,("x",),True),(t,))
    assert [e.detail for e in report.leads[0].evidence]==["https://example.invalid","Here"]
    assert any(l.category=="ATT&CK" and l.basis=="Context" for l in report.leads)
    assert "Partial YARA results" in report.limits
    im.triage["rows"]*=200
    assert len(assess(im).leads)==LIMIT and "Lead limit reached" in assess(im).limits


def test_no_false_android_grant():
    package=SimpleNamespace(rows=[("Permissions","CAMERA","android.permission.CAMERA","manifest")])
    assert android(package)[0][1]=="Scope"
    package.rows.append(("Methods","open","android.hardware.Camera","classes.dex"))
    assert "No call or grant verified" in android(package)[0][3]



@pytest.mark.parametrize("linked",[True,False])
def test_three_api_chain(linked):
    p=function(10,string(10,"rdx"),call(11,100),mov(12,"rcx","rax"),call(13,101),
               mov(14,"rcx","rax" if linked else "0"),call(15,102),ret(16))
    imports=[("winhttp.dll",symbol) for symbol in ("WinHttpConnect","WinHttpOpenRequest","WinHttpSendRequest")]
    report=assess(sample(imports,p))
    assert ("connection and request handles" in report.summary)==linked
    if linked:assert [e.address for e in report.leads[0].evidence[:3]]==[11,13,15]
