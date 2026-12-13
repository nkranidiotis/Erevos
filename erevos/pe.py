
"""Bounds-checked, read-only PE32 and PE32+ parser."""

from dataclasses import dataclass
import hashlib
from .fileio import read_bounded
from bisect import bisect_right
from pathlib import Path
import re
import struct

MAX_IMAGE_BYTES = 128 * 1024 * 1024
MAX_IMPORTS = 16384
MAX_STRINGS = 8000
MAX_STRING_BYTES = 32 * 1024 * 1024
EXECUTABLE = 0x20000000
_ASCII = re.compile(rb"[\x20-\x7e][\x20-\x7e]{4,}")
_WIDE = re.compile(rb"[\x20-\x7e]\x00(?:[\x20-\x7e]\x00){4,1023}")


class PEError(ValueError):
    """The input is unsupported or lacks the bytes required by a PE header."""


@dataclass(frozen=True)
class Section:
    name: str
    rva: int
    virtual_size: int
    raw_offset: int
    raw_size: int
    mapped_size: int
    flags: int

    @property
    def executable(self):
        return bool(self.flags & EXECUTABLE)


@dataclass(frozen=True)
class Import:
    va: int
    library: str
    symbol: str

    @property
    def label(self):
        return f"{self.library}!{self.symbol}"


@dataclass(frozen=True,slots=True)
class StringHit:
    va: int
    offset: int
    text: str
    encoding: str


@dataclass(frozen=True)
class PEImageInfo:
    name: str
    arch: str
    image_base: int
    entry: int
    size: int
    sha256: str


def read_image(path):
    return read_bounded(path,MAX_IMAGE_BYTES,"Input exceeds the 128 MiB analysis limit.",PEError)


def wide_spans(data,start,end):
    # Bound regex backtracking memory even for megabytes of uninterrupted UTF-16.
    while (m:=_WIDE.search(data,start,end)):
        left,start=m.span()
        while m.end()-m.start()==2048 and (part:=_WIDE_MORE.match(data,start,end)):
            m=part
            start=m.end()
        yield left,start


_WIDE_MORE=re.compile(rb"(?:[\x20-\x7e]\x00){1,1024}")


class PEImage:
    format = 'PE'
    is_sysv = False
    @classmethod
    def open(cls, path):
        path = Path(path)
        return cls(read_image(path), path.name)

    def __init__(self, data, name):
        self.data = bytes(data)
        if self.data[:2] != b"MZ":
            raise PEError("The file has no DOS executable signature.")
        (pe,) = self._unpack("<I", 0x3c)
        if pe < 0x40 or self.data[pe:pe + 4] != b"PE\x00\x00":
            raise PEError("The file has no PE signature at the declared offset.")
        machine, count, self.timestamp, _, _, opt_size, self.characteristics = self._unpack("<HHIIIHH", pe + 4)
        opt = pe + 24
        opt_end = opt + opt_size
        if opt_end > len(self.data):
            raise PEError("The PE optional header is truncated.")
        self.machine = machine
        magic, = self._unpack("<H", opt)
        if machine in (0x14c, 0x1c4) and magic == 0x10b:
            self.arch, self.pointer_size, self._ptr = ("ARMv7" if machine == 0x1c4 else "x86"), 4, "<I"
            base_offset, dir_offset = 28, 96
        elif machine in (0x8664, 0xaa64) and magic == 0x20b:
            self.arch, self.pointer_size, self._ptr = ("ARM64" if machine == 0xaa64 else "x64"), 8, "<Q"
            base_offset, dir_offset = 24, 112
        else:
            raise PEError(f"Unsupported PE machine or header (0x{machine:04X}, 0x{magic:04X}).")
        if opt_size < dir_offset:
            raise PEError("The PE optional header omits required fields.")
        self.image_base, = self._unpack(self._ptr, opt + base_offset)
        self.entry_rva, = self._unpack("<I", opt + 16)
        if self.arch == "ARMv7":
            self.entry_rva &= ~1  # Thumb code pointers carry a state bit.
        self.entry = self.image_base + self.entry_rva if self.entry_rva else 0
        self.image_size, headers = self._unpack("<II", opt + 56)
        self.header_size = min(headers, len(self.data))
        self.subsystem, self.dll_flags = self._unpack("<HH", opt + 68)
        declared, = self._unpack("<I", opt + dir_offset - 4)
        dirs = min(declared, (opt_size - dir_offset) // 8, 16)
        self.directories = tuple(self._unpack("<II", opt + dir_offset + index * 8) for index in range(dirs))
        if count > 96:
            raise PEError("The image exceeds the Windows loader's 96-section limit.")
        if opt_end + count * 40 > len(self.data):
            raise PEError("The PE section table is truncated.")
        self.sections = tuple(self._section(opt_end + index * 40) for index in range(count))
        self._index_sections()
        self.name = name
        self.sha256 = hashlib.sha256(self.data).hexdigest()
        self.info = PEImageInfo(name, self.arch, self.image_base, self.entry, len(self.data), self.sha256)
        self.imports = self._imports()
        self.exports = self._exports()
        self.unwind = self._unwind()
        self._strings = None
        self.strings_limited = False

    def _unpack(self, layout, offset):
        size = struct.calcsize(layout)
        if offset < 0 or offset + size > len(self.data):
            raise PEError("A required PE field lies outside the file.")
        return struct.unpack_from(layout, self.data, offset)

    def _section(self, offset):
        name, virtual, rva, raw_size, raw_at, _, _, _, _, flags = self._unpack("<8sIIIIIIHHI", offset)
        mapped = max(0, min(virtual or raw_size, raw_size, len(self.data) - raw_at)) if raw_at else 0
        return Section(name.split(b"\0", 1)[0].decode("ascii", "replace") or "(unnamed)",
                       rva, virtual, raw_at, raw_size, mapped, flags)

    def directory(self, index):
        return self.directories[index] if index < len(self.directories) else (0, 0)

    def _index_sections(self):
        ordered=sorted((s for s in self.sections if s.mapped_size),key=lambda s:s.rva)
        # Keep file order semantics on ambiguous overlapping ranges.
        if any(a.rva+a.mapped_size>b.rva for a,b in zip(ordered,ordered[1:])):
            self._starts=None
            return
        self._starts=tuple(s.rva for s in ordered)
        self._ordered=tuple(ordered)

    def section_at(self, va):
        rva = va - self.image_base
        if getattr(self,"_starts",None) is not None:
            i=bisect_right(self._starts,rva)-1
            if i<0:return None
            section=self._ordered[i]
            return section if rva<section.rva+section.mapped_size else None
        return next((sec for sec in self.sections if sec.rva <= rva < sec.rva + sec.mapped_size), None)

    def _range(self, va):
        rva = va - self.image_base
        if va < self.image_base:
            return None
        section = self.section_at(va)
        if section:
            start = section.raw_offset + rva - section.rva
            return start, section.raw_offset + section.mapped_size
        if rva < self.header_size:
            return rva, self.header_size
        return None

    def offset(self, va):
        region = self._range(va)
        return region[0] if region else None

    def va_at_offset(self, offset):
        if not 0 <= offset < len(self.data):
            return None
        for sec in self.sections:
            if sec.raw_offset <= offset < sec.raw_offset + sec.mapped_size:
                return self.image_base + sec.rva + offset - sec.raw_offset
        return self.image_base + offset if offset < self.header_size else None

    def bytes_at(self, va, length):
        region = self._range(va)
        if region is None or length <= 0:
            return b""
        start, end = region
        return self.data[start:min(start + length, end)]

    def _record(self, rva, layout):
        size = struct.calcsize(layout)
        data = self.bytes_at(self.image_base + rva, size)
        return struct.unpack(layout, data) if len(data) == size else None

    def _cstring(self, rva):
        if not rva:
            return ""
        raw = self.bytes_at(self.image_base + rva, 1024)
        name, zero, _ = raw.partition(b"\0")
        return name.decode("ascii", "replace") if zero else ""

    def _thunks(self, library, table, iat, limit, value_base):
        ordinal_flag = 1 << (8 * self.pointer_size - 1)
        for index in range(limit):
            delta = index * self.pointer_size
            row = self._record(table + delta, self._ptr)
            if not row or not row[0]:
                break
            value = row[0]
            symbol = f"#{value & 0xFFFF}" if value & ordinal_flag else self._cstring(value - value_base + 2)
            yield Import(self.image_base + iat + delta, library, symbol) if symbol else None

    def _imports(self):
        result = {}
        remaining = MAX_IMPORTS
        for directory_index, size, layout in ((1, 20, "<5I"), (13, 32, "<8I")):
            rva, declared = self.directory(directory_index)
            if not rva or declared < size:
                continue
            for index in range(min(declared // size, 2048)):
                row = self._record(rva + index * size, layout)
                if not row or not any(row):
                    break
                value_base = 0
                if directory_index == 1:
                    by_name, _, _, lib_rva, iat = row
                else:
                    flags, lib_rva, _, iat, by_name, *_ = row
                    if not flags & 1:
                        value_base = self.image_base
                        lib_rva -= self.image_base
                        iat -= self.image_base
                        by_name = by_name - self.image_base if by_name else 0
                library = self._cstring(lib_rva)
                if not library or iat <= 0:
                    continue
                for item in self._thunks(library, by_name or iat, iat, remaining, value_base):
                    if item and self.offset(item.va) is not None:
                        result.setdefault(item.va, item)
                    remaining -= 1
                    if remaining <= 0:
                        return result
        return result

    def _exports(self):
        rva, size = self.directory(0)
        head = self._record(rva, "<IIHHIIIIIII") if size >= 40 else None
        if not head:
            return {}
        _, _, _, _, _, ordinal_base, functions, names, addresses, pointers, ordinals = head
        labels = {}
        for index in range(min(names, MAX_IMPORTS)):
            name = self._record(pointers + index * 4, "<I")
            ordinal = self._record(ordinals + index * 2, "<H")
            if not name or not ordinal:
                break
            label = self._cstring(name[0])
            if label:
                labels[ordinal[0]] = label
        result = {}
        for index in range(min(functions, MAX_IMPORTS)):
            row = self._record(addresses + index * 4, "<I")
            if not row:
                break
            target, = row
            if self.arch == "ARMv7" and target & 1:
                section = self.section_at(self.image_base + (target & ~1))
                if section and section.executable:
                    target &= ~1
            if target and not rva <= target < rva + size and self.offset(self.image_base + target) is not None:
                result[self.image_base + target] = labels.get(index, f"ordinal_{index + ordinal_base}")
        return result

    def _unwind(self):
        rva, size = self.directory(3)
        ends = {}
        if self.arch in ("ARM64", "ARMv7") and rva:
            # Windows ARM runtime function records have two 32-bit words.
            unit = 4 if self.arch == "ARM64" else 2
            for index in range(min(size // 8, 100000)):
                record = self._record(rva + index*8, "<II")
                if not record:
                    break
                begin, info = record
                if unit == 2:
                    begin &= ~1
                if not begin or begin % unit or not info or info & 3 == 3:
                    continue
                if info & 3:
                    length = (info >> 2) & 0x7ff
                else:
                    header = self._record(info, "<I")
                    length = header[0] & 0x3ffff if header else 0
                start = self.image_base + begin
                sec = self.section_at(start)
                end = start + length * unit
                if length and sec and sec.executable and end <= self.image_base + sec.rva + sec.mapped_size:
                    ends[start] = end
        if self.arch == "x64" and rva:
            for index in range(min(size // 12, 100000)):
                row = self._record(rva + index * 12, "<III")
                if not row:
                    break
                start, end, _ = row
                section = self.section_at(self.image_base + start)
                if section and section.executable and start < end <= section.rva + section.mapped_size:
                    ends[self.image_base + start] = self.image_base + end
        return ends

    def strings(self):
        if self._strings is not None:
            return self._strings
        hits = []
        remaining_bytes = MAX_STRING_BYTES
        for sec in self.sections:
            size = min(sec.mapped_size, remaining_bytes)
            data = self.data
            begin,end=sec.raw_offset,sec.raw_offset+size
            remaining_bytes -= size
            self.strings_limited |= size < sec.mapped_size
            for spans, encoding in (((m.span() for m in _ASCII.finditer(data,begin,end)), "ascii"),
                                    (wide_spans(data,begin,end), "utf-16le")):
                for start,stop in spans:
                    if len(hits) >= MAX_STRINGS:
                        self.strings_limited = True
                        break
                    width = 800 if encoding == "utf-16le" else 400
                    text = data[start:min(stop, start + width)].decode(encoding)
                    hits.append(StringHit(self.image_base + sec.rva + start-begin, start, text, encoding))
                if len(hits) >= MAX_STRINGS:
                    break
            if remaining_bytes == 0 or len(hits) >= MAX_STRINGS:
                break
        self.strings_limited |= remaining_bytes == 0
        self._strings = tuple(sorted(hits, key=lambda row: row.offset))
        return self._strings

    def section_bytes(self, section):
        start = section.raw_offset
        return self.data[start:start + section.raw_size] if start else b""
