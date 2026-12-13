from threading import Event
from pathlib import Path
import pytest
from erevos.apk import Package
from erevos import plugins
from erevos.plugins import Snapshot,query,read_script


@pytest.fixture
def data():
    return Snapshot(Package("demo.apk","0"*64,"org.example",
                     [("Permissions","demo","A","Manifest"),("Network","URL","sample.invalid","DEX")],[]),{})


def test_library_and_param(data):
    for path in Path("assets/plugins").glob("*.sql"):
        result=query(data,read_script(path))
        assert result["schema"]=="erevos.query.v1"
    result=query(data,read_script("assets/plugins/Network evidence.sql"),"sample")
    assert result["rows"]==[(None,"URL","sample.invalid","DEX")]
    assert query(data,"SELECT value FROM android WHERE value=:term","' OR 1=1 --")["rows"]==[]


@pytest.mark.parametrize("sql",[
    "DELETE FROM sample", "UPDATE sample SET name='x'", "DROP TABLE sample",
    "PRAGMA database_list","ATTACH ':memory:' AS other","SELECT * FROM sqlite_master",
    "SELECT load_extension('unavailable')","SELECT randomblob(10)",
    "SELECT * FROM sample; SELECT * FROM android",
    "WITH RECURSIVE seq(n) AS (SELECT 1 UNION ALL SELECT n+1 FROM seq) SELECT * FROM seq",
    "SELECT x'FF'", "SELECT 1e999", "SELECT " + ", ".join(["1"]*25),
])
def test_query_boundaries(data,sql):
    with pytest.raises(ValueError):query(data,sql)
    assert query(data,"SELECT name FROM sample")["rows"]==[("demo.apk",)]


def test_limits(data,tmp_path):
    p=tmp_path/"large.sql"
    p.write_bytes(b" "*20000)
    with pytest.raises(ValueError):read_script(p)
    with pytest.raises(ValueError):query(data,"select :term","a"*257)
    data.image.rows*=520
    result=query(data,"SELECT * FROM android")
    assert result["limited"] and len(result["rows"])==1000
    stop=Event()
    stop.set()
    with pytest.raises(ValueError,match="cancelled"):query(data,"SELECT * FROM android",cancel=stop)


def test_cli_continues_after_bad_input(data,monkeypatch,capsys):
    import json,sys
    monkeypatch.setattr(sys,"argv",["plugins","assets/plugins/Sample overview.sql","missing","demo"])
    def analyze(file):
        if file=="missing":raise OSError("no input")
        return data
    monkeypatch.setattr(plugins,"analyze",analyze)
    assert plugins.main()==1
    bad,good=map(json.loads,capsys.readouterr().out.splitlines())
    assert bad["error"]=="no input" and good["rows"][0][1]=="APK"

