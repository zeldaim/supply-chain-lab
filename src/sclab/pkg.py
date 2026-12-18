"""Check requirement files against a local clone of OpenSSF malicious-packages (OSV JSON).

Offline on purpose: clone https://github.com/ossf/malicious-packages and point --db at its
`osv/malicious/pypi` directory (or any directory of OSV JSON files). Blocking happens before
download; this tool only answers "is this name on the known-malicious list?".

Fail closed: a --db that does not exist or holds no PyPI records is an error, not "0 hits".
Lines that cannot be checked by name (VCS/URL installs, editable installs, unreadable includes)
are reported instead of being skipped silently.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path

_REQ = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*(?:(==|~=|>=|<=|!=|>|<)\s*([^\s;,#]+))?")
_INCLUDE = re.compile(r"^(?:-r|--requirement|-c|--constraint)(?:\s+|=)(\S+)")
MAX_INCLUDE_DEPTH = 10


class DatabaseError(Exception):
    """The malicious-package database is missing or empty."""


def normalize(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()  # PEP 503


@dataclass
class Parsed:
    packages: list = field(default_factory=list)   # (normalized_name, pinned_version_or_None, purl)
    unchecked: list = field(default_factory=list)  # (source, line, reason)


def parse_requirements(text: str):
    """Yield (normalized_name, pinned_version_or_None, purl) for name-based lines of one file."""
    yield from _parse(text, None, Parsed(), 0).packages


def parse_file(path) -> Parsed:
    """Parse a requirements file, following -r/-c includes relative to the including file."""
    path = Path(path)
    return _parse(path.read_text(encoding="utf-8"), path, Parsed(), 0, seen={path.resolve()})


def _parse(text: str, source, out: Parsed, depth: int, seen=None) -> Parsed:
    src = str(source) if source else "<text>"
    for raw in text.splitlines():
        line = raw.split(" #", 1)[0].split("\t#", 1)[0].strip()
        if not line or line.startswith("#"):
            continue
        inc = _INCLUDE.match(line)
        if inc:
            if source is None:
                out.unchecked.append((src, line, "include not followed (no base path)"))
                continue
            target = (Path(source).parent / inc.group(1)).resolve()
            if depth >= MAX_INCLUDE_DEPTH or target in seen:
                out.unchecked.append((src, line, "include loop or too deep"))
                continue
            try:
                seen.add(target)
                _parse(target.read_text(encoding="utf-8"), target, out, depth + 1, seen)
            except OSError as exc:
                out.unchecked.append((src, line, f"include unreadable ({type(exc).__name__})"))
            continue
        if line.startswith(("-e", "--editable")):
            out.unchecked.append((src, line, "editable install: not checked by name"))
            continue
        if line.startswith("-"):
            continue  # pip options such as --hash, --index-url
        if re.match(r"^(git|hg|svn|bzr)\+|^[a-z]+://", line) or line.startswith((".", "/")):
            out.unchecked.append((src, line, "VCS/URL/path install: not checked by name"))
            continue
        m = _REQ.match(line)
        if not m:
            out.unchecked.append((src, line, "unrecognized line"))
            continue
        name = normalize(m.group(1))
        version = m.group(3) if m.group(2) == "==" else None
        out.packages.append((name, version, f"pkg:pypi/{name}" + (f"@{version}" if version else "")))
    return out


def load_malicious(db_dir) -> dict[str, list[str]]:
    """normalized package name -> list of advisory ids. Withdrawn advisories are skipped."""
    root = Path(db_dir)
    if not root.is_dir():
        raise DatabaseError(f"--db {db_dir} is not a directory")
    out: dict[str, list[str]] = {}
    for f in root.rglob("*.json"):
        try:
            doc = json.loads(f.read_text(encoding="utf-8"))
        except Exception:
            continue
        if doc.get("withdrawn"):
            continue
        for aff in doc.get("affected") or []:
            pkg = aff.get("package") or {}
            if (pkg.get("ecosystem") or "").lower() == "pypi" and pkg.get("name"):
                out.setdefault(normalize(pkg["name"]), []).append(doc.get("id", f.stem))
    if not out:
        raise DatabaseError(f"--db {db_dir} holds no PyPI malicious-package records (wrong directory?)")
    return out


def check(requirements_text: str, db: dict[str, list[str]]):
    return [(purl, db[name]) for name, _v, purl in parse_requirements(requirements_text) if name in db]


def check_parsed(parsed: Parsed, db: dict[str, list[str]]):
    return [(purl, db[name]) for name, _v, purl in parsed.packages if name in db]
