"""Static evidence only. Keep the provenance of each finding visible."""
from collections import Counter
from math import log2
from .research import capability


def findings(decoder):
    image = decoder.image
    results = []
    for api in image.imports.values():
        effect = capability(api)
        if not effect:
            continue
        category, explanation = effect
        calls = sorted(va for va, kind in decoder.inbound.get(api.va, ()) if kind == "call")
        source = f"{len(calls)} call site{'s' if len(calls) != 1 else ''}" if calls else "Import only"
        results.append((category, explanation, api.symbol, source, calls[0] if calls else api.va))
    return sorted(results, key=lambda x: (x[3] == "Import only", x[0] == "Loader", x[0], x[2]))


def describe(image, rows, blocks):
    calls = [r for r in rows if r.flow == "call"]
    apis = [image.imports[r.target] for r in calls if r.target in image.imports]
    categories = list(dict.fromkeys(effect[0] for api in apis if (effect := capability(api))))
    if rows:
        indirect=[f.category for f in getattr(image,"paths",{}).get(rows[0].va,()) if len(f.sites)>1]
        categories.extend(cat+" (via calls)" for cat in dict.fromkeys(indirect) if cat not in categories)
    strings = sum(r.data_reference is not None for r in rows)
    stats = "   /   ".join(f"{n} {label}" + ("" if n==1 else "s")
                           for n,label in ((len(blocks),"block"),(len(calls),"call"),(strings,"string ref")))
    return stats + "\n" + ("Potential activity · " + ", ".join(categories) if categories
                            else "No classified API calls in this listing.")


def entropy_rows(image):
    # Limit work even when section ranges overlap in malformed files.
    for sec in image.sections:
        if not sec.raw_offset or not sec.raw_size:
            continue
        data = image.data[sec.raw_offset:sec.raw_offset + min(sec.raw_size, 262144)]
        if data:
            value = -sum(p * log2(p) for p in (n / len(data) for n in Counter(data).values()))
            yield sec.name, abs(value), len(data), sec.raw_offset

