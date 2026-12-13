"""Offline SDK declarations. Match the import module as well as the symbol."""
from dataclasses import dataclass
import json
from pathlib import Path
import sys

_ROOT = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parents[1]))
CATALOG = json.loads((_ROOT/"assets"/"prototypes.json").read_text(encoding="utf-8"))


@dataclass(frozen=True)
class Prototype:
    name: str
    result: str
    args: tuple
    header: str

    @property
    def text(self):
        return f"{self.result} {self.name}({', '.join(self.args) or 'void'})"


def lookup(api):
    if not api:
        return None
    entry = CATALOG.get(api.symbol)
    if entry is None:
        return None
    modules, result, args, header = entry
    lib = api.library.lower().removesuffix(".dll")
    if lib not in modules.split() and not lib.startswith(("api-ms-win-", "ext-ms-win-")):
        return None
    return Prototype(api.symbol, result, tuple(args.split(", ")) if args else (), header)

