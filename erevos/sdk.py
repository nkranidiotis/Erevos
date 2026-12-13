"""Shared static analysis API. No GUI or model initialization."""
from pathlib import Path
from . import managed, apk, signatures, paths, triage
from .analysis import Decoder
from .objects import vtables
from .fingerprints import build_index
from .insights import entropy_rows
from .research import attack_candidates, scan
from .native import open_native
from .decompile import decompile

def load(path,member=None,digest=None):
    if member:
        image=managed.member(path,member,digest)
    elif Path(path).suffix.lower()==".apk":
        return (apk.analyze(path),)
    elif Path(path).suffix.lower()==".dex":
        return (managed.dex_file(path),)
    else:
        image=open_native(path)
    image.vtables = vtables(image) if image.format=="PE" else ()
    from .classes import recover
    image.classes=recover(image)
    decoder = Decoder(image)
    for cls,addr,methods,delta in image.vtables:
        for i,va in enumerate(methods):
            if va not in image.exports and va != image.entry:
                decoder.names[va] = f"{cls}_virtual_{i}"
    decoder.starts = sorted(decoder.names)
    decoder.index()
    candidates = attack_candidates(image) if image.format=="PE" else ()
    try:
        yara_result, error = scan(image), ""
    except Exception as exc:
        yara_result, error = None, str(exc)
    inventory = paths.prepare(decoder,build_index(decoder))
    signatures.prepare(image,inventory)
    entropy = tuple(entropy_rows(image))
    image.triage = triage.analyze(image, entropy)
    from .intelligence import assess
    image.assessment=assess(image,yara_result,candidates)
    image.assessed_rules=yara_result
    return image, decoder, candidates, yara_result, error, entropy, inventory



from .explain import explain
from .cases import Cases


def function(result, address):
    """Explain one indexed native function at an absolute virtual address."""
    image,decoder=result[:2]
    if address not in decoder.names or not decoder.is_code(address):
        raise ValueError(f"No indexed function at {address:#x}")
    rows=decoder.listing(address)
    source=decompile(rows,decoder.mode_at(address),decoder.names[address],image)
    return dict(explain(decoder,address,rows,source),code=source.text)


def summarize(result, limit=8, address=None):
    image=result[0]
    report=dict(file=image.name,sha256=image.sha256,functions=[],warnings=[])
    if len(result)==1:
        if address is not None:
            raise ValueError("Function addresses require native input")
        report.update(format="APK/DEX",package=image.package,rows=image.rows[:500],
                      warnings=image.warnings,total_rows=len(image.rows))
        return report
    decoder=result[1]
    if result[4]:
        report["warnings"].append(result[4])
    starts=[a for a in decoder.starts if decoder.is_code(a)]
    report.update(format=image.format,architecture=image.arch,overview=image.assessment.summary,
                  total_functions=len(starts),scope=image.assessment.scope,
                  indicators=[item.columns() for item in image.triage["rows"][:500]])
    report["warnings"].extend(image.assessment.limits)
    for va in ([address] if address is not None else starts[:max(0,min(limit,100))]):
        report["functions"].append(function(result,va))
    return report


def analyze(path, limit=8, address=None):
    return summarize(load(Path(path)),limit,address)
