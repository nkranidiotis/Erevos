
"""Read-only local rule scanning and conservative static evidence summaries."""

from dataclasses import dataclass
from pathlib import Path
import re
import sys

import yara

RULE_FILE = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parents[1])) / "assets" / "triage.yar"
MAX_RESULT_ROWS = 300


@dataclass(frozen=True)
class RuleHit:
    name: str
    source: str
    identifier: str
    offset: int | None
    size: int | None


@dataclass(frozen=True)
class RuleResult:
    matches: int
    hits: tuple[RuleHit, ...]
    sources: tuple[str, ...]
    limited: bool


@dataclass(frozen=True)
class Technique:
    id: str
    label: str
    evidence: tuple[tuple[str, int], ...]


_WIN_API = {
    "CreateFileW": ("Filesystem", "Can open or create a file or device."),
    "CreateFileA": ("Filesystem", "Can open or create a file or device."),
    "WriteFile": ("Filesystem", "Can write bytes to an open handle."),
    "ReadFile": ("Filesystem", "Can read bytes from an open handle."),
    "CreateProcessW": ("Process", "Can start a new process."),
    "CreateProcessA": ("Process", "Can start a new process."),
    "RegSetValueExW": ("Registry", "Can set a registry value."),
    "RegSetValueExA": ("Registry", "Can set a registry value."),
    "RegQueryValueExW": ("Registry", "Can query a registry value."),
    "RegQueryValueExA": ("Registry", "Can query a registry value."),
    "CreateServiceW": ("Service", "Can register a Windows service."),
    "CreateServiceA": ("Service", "Can register a Windows service."),
    "StartServiceW": ("Service", "Can request that a Windows service starts."),
    "StartServiceA": ("Service", "Can request that a Windows service starts."),
    "LoadLibraryW": ("Loader", "Can load a module by name."),
    "LoadLibraryA": ("Loader", "Can load a module by name."),
    "GetProcAddress": ("Loader", "Can resolve an exported entry point."),
    "WinHttpConnect": ("Network", "Can select an HTTP server and port."),
    "WinHttpOpenRequest": ("Network", "Can prepare an HTTP request."),
    "WinHttpReceiveResponse": ("Network", "Can wait for HTTP response headers."),
    "WinHttpReadData": ("Network", "Can receive an HTTP response body."),
    "InternetOpenUrlA": ("Network", "Can open a URL with WinINet."),
    "InternetOpenUrlW": ("Network", "Can open a URL with WinINet."),
    "InternetReadFile": ("Network", "Can read data from a WinINet handle."),
    "DeleteFileW": ("Filesystem", "Can request deletion of a file."),
    "DeleteFileA": ("Filesystem", "Can request deletion of a file."),
    "CreateDirectoryW": ("Filesystem", "Can create a directory."),
    "CreateDirectoryA": ("Filesystem", "Can create a directory."),
    "CreateNamedPipeW": ("IPC", "Can create a named pipe for interprocess communication."),
    "CreateNamedPipeA": ("IPC", "Can create a named pipe for interprocess communication."),
    "RegCreateKeyExW": ("Registry", "Can open or create a registry key."),
    "RegCreateKeyExA": ("Registry", "Can open or create a registry key."),
    "WinHttpSendRequest": ("Network", "Can send an HTTP request."),
    "HttpSendRequestW": ("Network", "Can send an HTTP request."),
    "HttpSendRequestA": ("Network", "Can send an HTTP request."),
}

_SYSTEM_LIBRARIES = frozenset(("kernel32.dll", "kernelbase.dll", "advapi32.dll", "sechost.dll", "wininet.dll", "winhttp.dll"))
_RUN_KEY = re.compile(r"\\currentversion\\run(?:once)?(?:\\|$)", re.IGNORECASE)


# Only argument positions used by the static pass, not complete SDK declarations.
WEB_SLOTS={
    "InternetOpenUrlA":("session","url"),"InternetOpenUrlW":("session","url"),
    "InternetReadFile":("request","buffer","length"),
    "WinHttpConnect":("session","server","port"),
    "WinHttpOpenRequest":("connection","verb","object"),
    "WinHttpSendRequest":("request",),"WinHttpReceiveResponse":("request",),
    "WinHttpReadData":("request","buffer","length"),
    "HttpSendRequestA":("request",),"HttpSendRequestW":("request",),
}


def web_slots(api):
    module="winhttp" if api.symbol.startswith("WinHttp") else "wininet"
    if api.library.lower().removesuffix(".dll")==module:return WEB_SLOTS.get(api.symbol,())
    return ()


def posix_name(api):
    library=api.library.casefold()
    if library=='elf':return api.symbol.split("@")[0]
    if library.rsplit("/",1)[-1] in ("libsystem.b.dylib","libsystem.dylib"):
        return api.symbol.removeprefix("_")
    return ""


def capability(import_row):
    library = import_row.library.casefold()
    if symbol:=posix_name(import_row):
        return {
            "open":("Filesystem","May open a file descriptor."),
            "openat":("Filesystem","May open a file relative to a directory."),
            "fopen":("Filesystem","May open a file stream."),
            "read":("I/O","May read from a descriptor."),
            "write":("I/O","May write to a descriptor."),
            "getaddrinfo":("Network","May resolve a host or service."),
            "connect":("Network","May connect a socket to a peer."),
            "socket":("Network","May create a socket."),
            "dlopen":("Loader","May load a shared object."),
        }.get(symbol)
    if import_row.symbol in WEB_SLOTS:
        return _WIN_API.get(import_row.symbol) if web_slots(import_row) else None
    if library in _SYSTEM_LIBRARIES or library.startswith("api-ms-win-"):
        return _WIN_API.get(import_row.symbol)
    return None


def scan(image, paths=None):
    files = tuple(dict.fromkeys(Path(path).resolve() for path in (paths or (RULE_FILE,))))
    if len(files) > 30:
        raise ValueError("Select up to 30 local YARA rule files at a time.")
    namespaces = {f"set_{i}": path for i, path in enumerate(files)}
    rules = yara.compile(filepaths={key: str(path) for key, path in namespaces.items()}, includes=False)
    return _matches(image,rules,namespaces)


def scan_source(image, name, source):
    """Scan only the reviewed in-memory rule. Never follow include paths."""
    rules=yara.compile(sources={"review":source},includes=False)
    return _matches(image,rules,{"review":Path(name)})


def _matches(image,rules,namespaces):
    matches = rules.match(data=image.data, timeout=8)
    hits = []
    limited = False
    for match in matches:
        source = namespaces[match.namespace].name
        has_hit = False
        for matched in match.strings:
            for instance in matched.instances:
                has_hit = True
                if len(hits) >= MAX_RESULT_ROWS:
                    limited = True
                    break
                hits.append(RuleHit(match.rule, source, matched.identifier, instance.offset, instance.matched_length))
            if limited:
                break
        if limited or len(hits) >= MAX_RESULT_ROWS and not has_hit:
            limited = True
            break
        if not has_hit:
            hits.append(RuleHit(match.rule, source, "", None, None))
    return RuleResult(len(matches), tuple(hits), tuple(path.name for path in namespaces.values()), limited)


def attack_candidates(image):
    supported = [row for row in image.imports.values() if capability(row)]
    service = [row for row in supported if row.symbol.startswith(("CreateService", "StartService"))]
    registry = [row for row in supported if row.symbol.startswith("RegSetValueEx")]
    web = [row for row in supported if row.symbol in ("WinHttpSendRequest", "HttpSendRequestA", "HttpSendRequestW")]
    candidates = []
    if any(row.symbol.startswith("CreateService") for row in service):
        candidates.append(Technique("T1543.003", "Windows Service", tuple((row.label, row.va) for row in service[:8])))
    run_keys = [hit for hit in image.strings() if _RUN_KEY.search(hit.text)][:5]
    if registry and run_keys:
        evidence = tuple((row.label, row.va) for row in registry[:4]) + tuple((hit.text, hit.va) for hit in run_keys)
        candidates.append(Technique("T1547.001", "Registry Run Keys / Startup Folder", evidence))
    urls = [hit for hit in image.strings() if hit.text.lower().startswith(("http://", "https://"))][:5]
    if web and urls:
        evidence = tuple((row.label, row.va) for row in web[:4]) + tuple((hit.text, hit.va) for hit in urls)
        candidates.append(Technique("T1071.001", "Web Protocols", evidence))
    return tuple(candidates)
