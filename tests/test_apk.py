import json
import zipfile
import pytest
from types import SimpleNamespace
from erevos import apk,local_ai
from erevos.package_ui import report

XML=b"""<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="test.demo">
<uses-permission android:name="android.permission.CAMERA"/>
<application><service android:name=".Sync" android:exported="false"/></application></manifest>"""


def write(tmp_path,entries):
    path=tmp_path/"test.apk"
    with zipfile.ZipFile(path,"w",compression=zipfile.ZIP_DEFLATED) as z:
        for name,value in entries:
            z.writestr(name,value)
    return path


def test_apk_inventory(tmp_path):
    path=write(tmp_path,[("AndroidManifest.xml",XML),("lib/arm64-v8a/libsample.so",b""),
                         ("classes.dex",b"short"),("classes2.dex",b"invalid"),("../unused",b"")])
    before=path.read_bytes()
    package=apk.analyze(path)
    assert package.package=="test.demo"
    assert len(package.warnings)==2
    assert ("Components","service",".Sync","exported = false") in package.rows
    assert any(r[1]=="arm64-v8a" for r in package.rows)
    assert not (tmp_path.parent/"unused").exists()
    assert path.read_bytes()==before
    assert json.loads(report(package,"json"))["sha256"]==package.sha256
    summary=local_ai.evidence(SimpleNamespace(image=package))
    assert summary["selected_permissions"]==["CAMERA"]
    assert summary["explicitly_exported"]==0 and "test.demo" not in json.dumps(summary)


@pytest.mark.parametrize("entries",[
    [("empty",b"")],
    [("AndroidManifest.xml",b"\x03\0\x08\0\x08\0\0\0")],
    [("AndroidManifest.xml",b"<!DOCTYPE x><manifest package='x'/>")],
    [("AndroidManifest.xml",b" "* (4*1024*1024+1))]])
def test_bad_manifest(tmp_path,entries):
    with pytest.raises(ValueError):
        apk.analyze(write(tmp_path,entries))


def test_ai_local_models_only(monkeypatch):
    from bridge import ollama_chat
    def request(route,payload=None):
        if route=="tags":
            return {"models":[{"name":"test","size":3000000},{"name":"remote:cloud","size":3000000}]}
        assert route=="chat" and payload["model"]=="test" and not payload["stream"]
        return {"message":{"content":"Triage"}}
    monkeypatch.setattr(ollama_chat,"request",request)
    assert ollama_chat.ask("test",{},"review",[])=="Triage"
    with pytest.raises(ValueError):
        ollama_chat.ask("remote:cloud",{},"review",[])


def test_duplicate_names(tmp_path):
    with pytest.warns(UserWarning):
        path=write(tmp_path,[("AndroidManifest.xml",XML),("AndroidManifest.xml",XML)])
    with pytest.raises(ValueError,match="Duplicate"):
        apk.analyze(path)
