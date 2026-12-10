"""Check requirement files against a local clone of OpenSSF malicious-packages (OSV JSON).

Offline on purpose: clone https://github.com/ossf/malicious-packages and point --db at its
`osv/malicious/pypi` directory (or any directory of OSV JSON files). Blocking happens before
download; this tool only answers "is this name on the known-malicious list?".
"""
from __future__ import annotations

import json
import re
from pathlib import Path

_REQ = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*(?:(==|~=|>=|<=|!=|>|<)\s*([^\s;,#]+))?")


def normalize(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()  # PEP 503


def parse_requirements(text: str):
    """Yield (normalized_name, pinned_version_or_None, purl)."""
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip()
        if not line or line.startswith(("-", "git+", "http")):
            continue
        m = _REQ.match(line)
        if not m:
            continue
        name = normalize(m.group(1))
        version = m.group(3) if m.group(2) == "==" else None
        yield name, version, f"pkg:pypi/{name}" + (f"@{version}" if version else "")


def load_malicious(db_dir) -> dict[str, list[str]]:
    """normalized package name -> list of advisory ids."""
    out: dict[str, list[str]] = {}
    for f in Path(db_dir).rglob("*.json"):
        try:
            doc = json.loads(f.read_text(encoding="utf-8"))
        except Exception:
            continue
        for aff in doc.get("affected") or []:
            pkg = aff.get("package") or {}
            if (pkg.get("ecosystem") or "").lower() == "pypi" and pkg.get("name"):
                out.setdefault(normalize(pkg["name"]), []).append(doc.get("id", f.stem))
    return out


def check(requirements_text: str, db: dict[str, list[str]]):
    return [(purl, db[name]) for name, _v, purl in parse_requirements(requirements_text) if name in db]
