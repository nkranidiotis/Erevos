"""Headless workspace lifecycle and queued replacement checks."""
import gc,tempfile,time,weakref
from pathlib import Path
from PyQt6.QtWidgets import QApplication
from PyQt6.QtCore import Qt,QEvent
from PyQt6.QtTest import QTest
from erevos import workspace,project
from erevos.studio import Desktop
import psutil

app=QApplication([])
assert app.platformName()=="offscreen"
app.setApplicationName("ErevosSoakTest")
proc=psutil.Process()


def drain():
    end=time.monotonic()+80
    while any(w.jobs.jobs for w in host.windows()):
        assert time.monotonic()<end
        QTest.qWait(20)
    QTest.qWait(50)


def cycle():
    host.open_paths([Path("build")/name for name in paths])
    drain()
    assert len(host.windows())==12
    refs=[]
    for w in host.windows():
        assert w.image and w.decoder and not w.jobs.loading
        refs.append(weakref.ref(w.image))
        for va in w.decoder.starts[:4]:assert w.go(va)
    for w in host.windows():host.remove(w)
    host.blank()
    host.timer.stop()
    return refs


def release():
    for _ in range(3):
        app.sendPostedEvents(None,QEvent.Type.DeferredDelete)
        QTest.qWait(30)
        gc.collect()


paths=["x86_64.so","aarch64.so","thumb.so","x86.so","x86_64.dylib","aarch64.dylib",
       "engine.dll","aarch64.dll","thumb.dll","layout-x64.dll","layout-x86.dll","arm.so"]
with tempfile.TemporaryDirectory() as tmp:
    root=Path(tmp)
    workspace.AnnotationStore=lambda sha:project.AnnotationStore(sha,root)
    host=Desktop(root/"session.erevos")
    host.setAttribute(Qt.WidgetAttribute.WA_DontShowOnScreen)
    host.show()
    w=host.tabs.currentWidget()
    w.jobs.pool.setMaxThreadCount(1)
    executed=[]
    received=[]
    for i in range(100):
        w.jobs.load_latest(lambda i=i:executed.append(i) or i,lambda v,e:received.append((v,e)))
    drain()
    assert executed==[0,99] and received==[(99,"")],(executed,received)
    w.jobs.load_latest(lambda:1/0,lambda v,e:received.append((v,e)))
    drain()
    assert received[-1][1] and not w.jobs.loading
    del w
    for i in range(2):
        refs=cycle()
        release()
        retained=sum(r() is not None for r in refs)
        print("cycle",i+1,"retained images",retained,"RSS MiB",round(proc.memory_info().rss/2**20,1),flush=True)
        assert not retained
    assert host.close()
print("PASS 24 tab lifecycles, 100 replacements coalesced, worker error recovery")

