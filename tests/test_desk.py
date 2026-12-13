from types import SimpleNamespace
import json
from erevos.cases import Cases
from erevos.brief import markup
from erevos.dataflow import compute, Fact
from test_core import _source64


def test_pruned_input_no_longer_poisons_join():
    src=_source64("31c0 83f800 7405 b801000000 83c002 c3")
    assert 3 in src.unreached and "result = 2;" in src.text
    assert (0,4,"rax.1","read") in src.links
    assert not any(a==3 for a,*_ in src.links)


def test_live_phi_has_both_sources():
    src=_source64("89c8 85d2 7405 b801000000 83c002 c3")
    assert {a for a,b,v,k in src.links if k=="phi" and b==4}=={0,3}
    assert not src.unreached


def test_shift_sign_rotate_and_mask():
    def op(name,src="1"):
        return compute(SimpleNamespace(mnemonic=name,operands="eax, "+src),{"rax":Fact(1,0x80000001,32)})
    assert op("sar")==0xc0000000
    assert op("rol")==3
    assert op("ror","33")==0xc0000000
    assert op("and","0")==0


def test_hash_isolation_and_note_preservation(tmp_path):
    db=Cases(tmp_path/"local.db")
    for sha in ("a","b"):
        sample=SimpleNamespace(name="same.dll",sha256=sha*64)
        db.save("Round 1",sample,dict(address=2**64-1,name="check"),sha+" note")
        db.save("Round 1",sample,dict(address=2**64-1,name="updated"))
    assert len(db.search("round 1"))==2
    assert db.search("a note")[0]["digest"]=="a"*64
    assert db.search("b note")[0]["summary"]["name"]=="updated"


def test_html_escapes_all_user_text():
    html=markup(dict(file="<img>",format="A&B",sha256="0",overview="<script>",functions=[]))
    assert "<img>" not in html and "&lt;script&gt;" in html and "A&amp;B" in html


def test_batch_continues_after_bad_input(tmp_path,capsys):
    from erevos.cli import main
    from test_core import _fixture_64
    path=tmp_path/"toy.dll"
    path.write_bytes(_fixture_64().data)
    assert main([str(tmp_path/"absent"),str(path)])==1
    out=capsys.readouterr()
    assert "absent" in out.err and json.loads(out.out)["file"]=="toy.dll"
    args=[str(path),"--out",str(tmp_path),"--html"]
    assert main(args)==0 and main(args)==1
    assert len(list(tmp_path.glob("*.html")))==1

def test_reference_and_call_evidence():
    from erevos.explain import explain
    from erevos.decompile import Source
    from erevos.analysis import Instruction
    rows=[Instruction(1,0,b"","call","","","call",None,"",None),
          Instruction(2,1,b"","lea","","","fallthrough",None,"hello",42)]
    decoder=SimpleNamespace(names={1:"example"},image=SimpleNamespace(imports={}))
    summary=explain(decoder,1,rows,Source("",(),()))
    assert summary["edges"][1]["destination"]==42
    assert "1 unresolved call site" in summary["limits"]
    assert summary["basis"]=="Partial"


def test_sdk_cli_shared_case(tmp_path):
    from erevos.cli import main
    from erevos.sdk import analyze
    from test_core import _fixture_64
    sample=tmp_path/"named.dll"
    sample.write_bytes(_fixture_64().data)
    report=analyze(sample)
    address=report["functions"][0]["address"]
    db=tmp_path/"cases.db"
    assert main([str(sample),"--address",hex(address),"--case","review","--db",str(db),"--out",str(tmp_path)])==0
    saved=Cases(db).search("review")[0]
    assert saved["address"]==address and saved["digest"]==report["sha256"]
    assert saved["summary"]["purpose"]==report["functions"][0]["purpose"]
