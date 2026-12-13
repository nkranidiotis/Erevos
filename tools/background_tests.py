"""Run local checks serially with offscreen Qt and no child consoles."""
import argparse
import os
from pathlib import Path
import subprocess
import sys

ROOT=Path(__file__).resolve().parents[1]
FLAGS=getattr(subprocess,"CREATE_NO_WINDOW",0)|getattr(subprocess,"BELOW_NORMAL_PRIORITY_CLASS",0)
CHECKS=("layout","functions","engine","workspace","triage","intelligence","arch","parity","apk","portable","plugins","classes","types","interflow","nested","stress","soak","release","oracle")
PROBE="""from PyQt6.QtWidgets import QApplication,QDialog
app=QApplication([])
assert app.platformName()=='offscreen', app.platformName()
dialog=QDialog()
dialog.show()
app.processEvents()
assert dialog.isVisible()
print('PASS offscreen Qt',app.platformName())
dialog.close()
"""


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("checks",nargs="*",help="probe, unit, matrix or check_<name>.py suffix")
    args=parser.parse_args()
    checks=args.checks or ["unit",*CHECKS,"measure","matrix"]
    env=dict(os.environ,QT_QPA_PLATFORM="offscreen",QT_OPENGL="software",EREVOS_SCREENSHOTS="",EREVOS_TEST_OLLAMA="",
             PYTHONUTF8="1",PYTHONPATH=os.pathsep.join(map(str,(ROOT/"build/deps",ROOT))))
    commands={"unit":[["-m","pytest","-q","-p","no:cacheprovider","--tb=short"]],
              "probe":[["-c",PROBE]],
              "matrix":[["tests/check_corpus.py","build/background-matrix.csv"],
                        ["tests/check_values.py","build/background-matrix.json"]]}
    commands["measure"]=[["tests/measure.py","build/background-measure.json"]]
    commands["values"]=commands["matrix"][1:]
    commands.update({key:[[f"tests/check_{key}.py"]] for key in CHECKS})
    for key in checks:
        if key not in commands:parser.error(f"Unknown check {key}")
    (ROOT/"build").mkdir(exist_ok=True)
    with (ROOT/"build/background-tests.log").open("w",encoding="utf-8") as log:
        for key in dict.fromkeys(["probe",*checks]):
            for command in commands[key]:
                print(key,file=log,flush=True)
                try:
                    result=subprocess.run([sys.executable,"-B","-u",*command],env=env,cwd=ROOT,
                        creationflags=FLAGS,stdout=log,stderr=subprocess.STDOUT,stdin=subprocess.DEVNULL,timeout=420)
                except subprocess.TimeoutExpired:
                    print(f"TIMEOUT {key} after 420 seconds",file=log)
                    return 124
                if result.returncode:return result.returncode
        print("PASS background checks",file=log)
    return 0


if __name__=="__main__":
    raise SystemExit(main())

