"""Analyst-approved, function-scoped names for reconstructed variables."""
from dataclasses import replace
import re

TOKEN = re.compile(r'\b(?:arg\d+|result|v_\w+|local_[\da-f]+|home_[\da-f]+|stack_[\da-f]+)\b')
LEX = re.compile(r'".*?"|/\*.*?\*/|\b\w+\b')
RESERVED = set("auto break case char const continue default do double else enum extern float for goto if inline int long register restrict return short signed sizeof static struct switch typedef union unsigned void volatile while asm".split())


def apply_aliases(source, aliases):
    if not aliases:
        return source
    def rename(m):
        key = m[0]
        return aliases.get(key,key) if TOKEN.fullmatch(key) and source.text[m.end():m.end()+1] != "(" else key
    return replace(source,text=LEX.sub(rename,source.text))


def allowed(name):
    return bool(re.fullmatch(r"[a-zA-Z_][a-zA-Z_0-9]{0,79}", name)) and name not in RESERVED


def variable_options(source):
    hints = {}
    for _,key,kind,note in source.evidence:
        if not TOKEN.fullmatch(key):
            continue
        if note.startswith("Passed unchanged") and allowed(note.split()[-1]):
            hints[key] = (note.split()[-1], note)
        elif kind.startswith("struct "):
            hints[key] = ("record_"+key[3:], note)
        elif note.startswith("array"):
            hints[key] = ("items_"+key[3:], note)
    for name in re.findall(r"\[(arg\d+)\]", source.text):
        hints.setdefault(name, ("index_"+name[3:], "Used as an array index"))
    for name in re.findall(r"switch \((arg\d+|v_\w+|result)\)", source.text):
        hints.setdefault(name, ("selector", "Controls switch dispatch"))
    names = {m[0] for m in LEX.finditer(source.text) if TOKEN.fullmatch(m[0]) and source.text[m.end():m.end()+1] != "("}
    return [(key, *hints.get(key, ("","Manual local alias"))) for key in sorted(names,key=lambda x:(x not in hints,x))]

