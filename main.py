
"""Entry point for the standalone EREVOS workbench."""

import sys
import os
from erevos import __version__

from PyQt6.QtWidgets import QApplication

from erevos.studio import Desktop


def main():
    check=sys.argv[1:2]==["--self-test"]
    if check:
        os.environ.update(QT_QPA_PLATFORM="offscreen",QT_OPENGL="software")
    app = QApplication(sys.argv[:1] if check else sys.argv)
    app.setApplicationVersion(__version__)
    if check:
        from erevos.selftest import smoke
        return smoke(app,sys.argv[2:])
    app.setApplicationName("Erevos")
    app.setOrganizationName("ErevosWorkbench")
    window = Desktop()
    window.show()
    window.start(sys.argv[1:])
    return app.exec()


if __name__ == "__main__":
    sys.exit(main())
