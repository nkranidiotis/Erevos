"""The bridge consumes only a single explicitly pinned, bounded export."""
import hashlib
import json
from pathlib import Path

FIELDS = ("sample_summary", "analysis_findings", "iocs", "yara_results",
          "mitre_findings", "evidence_summary", "case_notes", "report")
LIMIT = 256 * 1024


def read(path, digest):
    path = Path(path)
    if not path.name.endswith(".erevos-ai.json") or not path.is_file() or path.is_symlink():
        raise ValueError("Select an EREVOS AI export.")
    with path.open("rb") as stream:
        raw = stream.read(LIMIT+1)
    if len(raw)>LIMIT or hashlib.sha256(raw).hexdigest()!=digest:
        raise ValueError("Export changed. Create a new client configuration.")
    doc=json.loads(raw)
    if set(doc)!={"schema",*FIELDS} or doc["schema"]!="erevos.review.v1":
        raise ValueError("Invalid snapshot format.")
    return doc
