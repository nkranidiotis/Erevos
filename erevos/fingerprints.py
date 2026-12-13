"""Read-only fingerprints of bounded decoded listings and cautious one-to-one pairing."""
from collections import Counter, defaultdict
from dataclasses import dataclass
from difflib import SequenceMatcher
from hashlib import sha256
import re

MAX_FUNCTIONS = 1500
MAX_ROWS = 60000


@dataclass(frozen=True)
class Profile:
    va: int
    name: str
    export: str
    arch: str
    rows: tuple
    digest: str
    normalized: str
    tokens: tuple
    features: frozenset
    suggestion: str
    reason: str
    bounded: bool


@dataclass(frozen=True)
class Index:
    entries: tuple
    limited: bool
    arch: str
    sha: str


@dataclass(frozen=True)
class Pair:
    left: Profile | None
    right: Profile | None
    status: str
    basis: str
    score: float | None = None


def suggest(rows, image):
    direct = [r for r in rows if r.flow in ("call","jump") and r.target in image.imports]
    symbols = list(dict.fromkeys(image.imports[r.target].symbol for r in direct))
    if not symbols:
        return "", "No named import calls in the listing"
    if len(symbols) > 3 or len(rows) > 120:
        return "", f"Mixed evidence · {len(symbols)} different imports, {len(rows)} instructions"
    clean = [re.sub("[^A-Za-z0-9_]", "_", n)[:36] for n in symbols]
    where = f"VA {direct[0].va:X}"
    if len(symbols) == 1:
        thunk = len(rows) <= 3 and direct[0].flow == "jump" and all(
            r is direct[0] or r.mnemonic in ("nop","endbr64","endbr32","int3") for r in rows)
        prefix = "thunk_" if thunk else "calls_" if direct[0].flow == "call" else "references_"
        return prefix + clean[0], f"{image.imports[direct[0].target].label} · {where}"
    if all(r.flow == "call" for r in direct) and len(symbols) == 2:
        return "calls_" + "_and_".join(clean), f"Both imports referenced · {where}, {direct[-1].va:X}"
    return "", "Multiple import roles · review manually"


def profile(decoder, start, rows=None):
    image = decoder.image
    rows = decoder.listing(start) if rows is None else rows
    if not rows:
        return None
    end = rows[-1].va + len(rows[-1].raw)
    bounded = end < start+decoder.range_size(start, 1 << 30) and rows[-1].flow != "stop"
    if len(rows)>1 and rows[-1].mnemonic == "int3" and rows[-2].flow in ("return","jump"):
        rows = rows[:-1]
    positions = {r.va:i for i,r in enumerate(rows)}
    tokens, shapes = [], []
    for r in rows:
        value = r.operands
        if r.target in image.imports:
            value = image.imports[r.target].label.lower()
        elif r.target in positions:
            value = f"block_{positions[r.target]}"
        elif r.target is not None and r.flow in ("call","jump","branch"):
            value = image.exports.get(r.target, "external_target")
        elif r.data_reference is not None:
            value = "string_" + sha256(decoder.strings[r.data_reference].encode()).hexdigest()
        elif "[rip " in value:
            value = re.sub(r"\[rip [+-] (?:0x[\da-f]+|\d+)\]", "[rip+offset]", value)
        tokens.append(f"{r.mnemonic} {value}".strip())
        shapes.append(r.mnemonic if r.target not in image.imports else tokens[-1])
    raw = sha256(b"".join(r.raw for r in rows)).hexdigest()
    norm = sha256((image.arch+"\n"+"\n".join(tokens)).encode()).hexdigest()
    features = frozenset(zip(shapes,shapes[1:],shapes[2:]))
    name, why = suggest(rows,image)
    if start in image.exports or bounded:
        name, why = "", "Named export" if start in image.exports else "Partial listing"
    return Profile(start,decoder.names.get(start,f"sub_{start:X}"),image.exports.get(start,""),image.arch,
                   rows,raw,norm,tuple(tokens),features,name,why,bounded)


def build_index(decoder):
    starts = list(decoder.starts)
    starts.sort(key=lambda va:(va != decoder.image.entry, va not in decoder.image.exports, va))
    items, used = [], 0
    limited = decoder.index_limited or len(starts)>MAX_FUNCTIONS
    for start in starts[:MAX_FUNCTIONS]:
        item = profile(decoder,start)
        if item is None:
            limited = True
            continue
        if used+len(item.rows)>MAX_ROWS:
            limited = True
            break
        items.append(item)
        used += len(item.rows)
        limited |= item.bounded
    return Index(tuple(items),limited,decoder.image.arch,decoder.image.sha256)


def similarity(a,b):
    if a.arch != b.arch:
        return None
    if a.normalized == b.normalized:
        return 1.0
    count = max(len(a.rows),len(b.rows))
    ratio = min(len(a.rows),len(b.rows))/count
    overlap = sum((Counter(a.tokens) & Counter(b.tokens)).values()) / count
    if not a.features or not b.features:
        return overlap
    shingles = len(a.features & b.features)/len(a.features | b.features)
    return min(.99, .55*shingles + .35*overlap + .10*ratio)


def match(left,right):
    a = {p.va:p for p in left.entries}
    b = {p.va:p for p in right.entries}
    pairs = []
    same_arch = left.arch == right.arch

    def link(x,y,basis):
        old,new = a.pop(x),b.pop(y)
        if not same_arch:
            status = "Cross-arch"
        elif old.bounded or new.bounded:
            status = "Partial"
        elif old.digest == new.digest and old.normalized == new.normalized:
            status = "Exact"
        elif old.normalized == new.normalized:
            status = "Normalized"
        else:
            status = "Changed"
        pairs.append(Pair(old,new,status,basis,similarity(old,new)))

    def unique(key, why):
        aa,bb = defaultdict(list),defaultdict(list)
        for group,source in ((aa,a),(bb,b)):
            for va,p in source.items():
                k = key(p)
                if k:
                    group[k].append(va)
        for k, entries in aa.items():
            if len(entries)==1 and len(bb.get(k,()))==1:
                link(entries[0],bb[k][0],why)

    if left.sha == right.sha:
        unique(lambda p:p.va,"Same image / address")
    unique(lambda p:p.export,"Unique export")
    if same_arch:
        unique(lambda p:None if p.bounded else (p.digest,p.normalized),"Unique bytes + structure")
        unique(lambda p:None if p.bounded else p.normalized,"Unique normalized hash")
        # Use uncommon three-instruction sequences to bound candidate expansion.
        bins = defaultdict(list)
        for y,p in b.items():
            if not p.bounded and len(p.rows)>=8:
                for f in p.features:
                    bins[f].append(y)
        forward,reverse = defaultdict(list),defaultdict(list)
        for x,p in a.items():
            if p.bounded or len(p.rows)<8:
                continue
            votes = Counter(y for f in p.features if len(bins.get(f,()))<=24 for y in bins.get(f,()))
            if len(votes)>96:
                continue
            for y,n in votes.items():
                if n<3 or p.export and b[y].export and p.export != b[y].export:
                    continue
                score = similarity(p,b[y])
                if score >= .60:
                    forward[x].append((score,y))
                    reverse[y].append((score,x))

        def best(options):
            ranked = sorted(options, reverse=True)
            if not ranked or ranked[0][0]<.78:
                return None
            if len(ranked)>1 and ranked[0][0]-ranked[1][0]<.10:
                return None
            return ranked[0][1]
        for x,opts in forward.items():
            y = best(opts)
            if y is not None and best(reverse[y]) == x:
                link(x,y,"Mutual similarity · tentative")
    for group,other,side in ((a,b,"Reference only"),(b,a,"Candidate only")):
        hashes = {p.normalized for p in other.values()}
        for p in group.values():
            reason = "Ambiguous fingerprint" if p.normalized in hashes else "No reliable pair"
            pairs.append(Pair(p if group is a else None,p if group is b else None,side,reason))
    order = ["Changed","Normalized","Partial","Reference only","Candidate only","Cross-arch","Exact"]
    return tuple(sorted(pairs,key=lambda p:(order.index(p.status),(p.left or p.right).va)))


def alignment(pair):
    old = pair.left
    new = pair.right
    a = old.tokens if old else ()
    b = new.tokens if new else ()
    for op, i, j, k, l in SequenceMatcher(None,a,b,autojunk=True).get_opcodes():
        for offset in range(max(j-i,l-k)):
            x = old.rows[i+offset] if offset<j-i else None
            y = new.rows[k+offset] if offset<l-k else None
            mode = "new" if x is None else "old" if y is None else "changed" if op!="equal" else (
                "bytes" if x.raw != y.raw else "same")
            yield mode,x,y

