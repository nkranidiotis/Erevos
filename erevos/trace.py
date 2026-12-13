
"""Replay a recorded timeline linked to the exact PE SHA-256."""

from dataclasses import dataclass
import json
from .fileio import read_bounded
import re


class TraceError(ValueError):
    """The recording cannot be loaded as provided."""


@dataclass(frozen=True)
class Event:
    time_ms: int
    source: str
    event: str
    rva: int | None
    registers: tuple[tuple[str, str], ...]


@dataclass(frozen=True)
class Trace:
    events: tuple[Event, ...]

    @classmethod
    def open(cls, path, sha256):
        raw=read_bounded(path,8*1024*1024,"Recording exceeds the 8 MiB replay limit.",TraceError)
        try:
            return cls.parse(raw.decode("utf-8-sig"), sha256)
        except UnicodeError as exc:
            raise TraceError("Recording must be UTF-8.") from exc

    @classmethod
    def parse(cls, text, sha256):
        try:
            payload = json.loads(text)
        except (ValueError, RecursionError) as exc:
            raise TraceError(f"Invalid trace JSON: {exc}") from exc
        if not isinstance(payload, dict) or payload.get("schema") != "erevos.trace.v1":
            raise TraceError("Expected an erevos.trace.v1 recording.")
        if str(payload.get("sample_sha256", "")).lower() != sha256.lower():
            raise TraceError("Recording SHA-256 does not match the loaded sample.")
        records = payload.get("events")
        if not isinstance(records, list) or not 1 <= len(records) <= 20000:
            raise TraceError("Recording must contain 1 to 20,000 events.")
        events = []
        previous = -1
        for row in records:
            if not isinstance(row, dict):
                raise TraceError("Every event must be an object.")
            time_ms = row.get("time_ms")
            if type(time_ms) is not int or not 0 <= time_ms <= 10**12 or time_ms < previous:
                raise TraceError("Events must be in time order with nonnegative milliseconds.")
            previous = time_ms
            rva = row.get("rva")
            if isinstance(rva, str) and re.fullmatch(r"(?:0x)?[0-9a-f]{1,8}", rva, re.IGNORECASE):
                rva = int(rva, 16)
            if rva is not None and (type(rva) is not int or not 0 <= rva <= 0xFFFFFFFF):
                raise TraceError("An event RVA is invalid.")
            source, event = row.get("source"), row.get("event")
            if not all(isinstance(value, str) and value.strip() for value in (source, event)):
                raise TraceError("Every event needs a source and an event name.")
            registers = row.get("registers", {})
            if not isinstance(registers, dict) or len(registers) > 80:
                raise TraceError("Event registers must be an object with at most 80 entries.")
            values = []
            for name, value in registers.items():
                if not re.fullmatch(r"[a-zA-Z][a-zA-Z0-9]{0,15}", name):
                    raise TraceError("An event register name is invalid.")
                if type(value) is int and 0 <= value < 1 << 64:
                    value = f"0x{value:X}"
                if not isinstance(value, str) or not re.fullmatch(r"0x[0-9a-f]{1,32}", value, re.IGNORECASE):
                    raise TraceError("Register values must be nonnegative integers or hexadecimal strings.")
                values.append((name.lower(), value))
            events.append(Event(time_ms, source[:80], event[:400], rva, tuple(values)))
        return cls(tuple(events))
