"""Exercise the packaged application without a desktop session or network."""
from pathlib import Path
import tempfile
import time
from PyQt6.QtCore import Qt
from .studio import Desktop
from .researcher import Researcher
from .desk import Desk
from . import workspace,project


def smoke(app,paths):
    if app.platformName()!="offscreen" or not 1<=len(paths)<=8:
        return 2
    with tempfile.TemporaryDirectory() as tmp:
        root=Path(tmp)
        workspace.AnnotationStore=lambda sha:project.AnnotationStore(sha,root)
        h=Desktop(root/"smoke.erevos")
        h.setAttribute(Qt.WidgetAttribute.WA_DontShowOnScreen)
        h.show()
        h.open_paths(paths)
        deadline=time.monotonic()+120
        while any(w.jobs.jobs for w in h.windows()):
            app.processEvents()
            if time.monotonic()>deadline:
                return 3
            time.sleep(.015)
        if len(h.windows())!=len(paths):
            return 4
        for w in h.windows():
            if not w.image:
                return 5
            if w.decoder:
                if w.research.rule_result is None or not w.model.rows or not w.source.text:
                    return 6
                desk=Desk(w)
                if not desk.summary["instructions"]:
                    return 7
                desk.close()
            elif not w.package_view:
                return 8
        Researcher(h).close()
        return 0
