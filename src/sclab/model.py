"""Static pre-load inspection of model artifacts. Nothing here ever unpickles or imports the target.

Checks
  * pickle streams (raw files and inside .pt/.pth/.bin/.ckpt zip archives): opcodes are read with
    pickletools.genops; GLOBAL/STACK_GLOBAL targets are compared with a deny list.
  * safetensors: header sanity only (this format cannot carry code).
  * model directories: bundled *.py and config.json `auto_map` mean loading needs
    trust_remote_code=True, i.e. arbitrary code from the repo.

Limits (be honest in a triage context): a static opcode scan can be evaded by exotic pickle
constructs and is not a guarantee. Treat "no findings" as "no known-bad pattern", and prefer
safetensors plus an isolated, offline environment for anything untrusted.
"""
from __future__ import annotations

import json
import pickletools
import struct
import zipfile
from dataclasses import dataclass
from io import BytesIO
from pathlib import Path

# module -> None (whole module denied) or set of denied names
DENY = {
    "os": None, "posix": None, "nt": None, "subprocess": None, "pty": None,
    "socket": None, "shutil": None, "ctypes": None, "runpy": None, "pickle": None,
    "marshal": None, "webbrowser": None, "multiprocessing": None, "asyncio": None,
    "importlib": None, "sys": None, "requests": None, "urllib": None, "http": None,
    "builtins": {"eval", "exec", "compile", "__import__", "open", "input", "getattr", "setattr"},
    "__builtin__": {"eval", "exec", "compile", "__import__", "open", "execfile", "getattr"},
    "numpy.testing._private.utils": {"runstring"},
    "torch.hub": {"load", "download_url_to_file"},
}
PICKLE_SUFFIXES = {".pkl", ".pickle", ".pt", ".pth", ".bin", ".ckpt"}
STRING_OPS = {"SHORT_BINUNICODE", "BINUNICODE", "BINUNICODE8", "UNICODE", "SHORT_BINSTRING", "BINSTRING", "STRING"}
MAX_PICKLE_BYTES = 2 * 1024**3


@dataclass(frozen=True)
class Finding:
    severity: str  # CRITICAL | HIGH | INFO
    path: str
    message: str


def _denied(module: str, name: str) -> bool:
    for mod, names in DENY.items():
        if module == mod or module.startswith(mod + "."):
            return names is None or name in names
    return False


def scan_pickle_bytes(data: bytes, label: str) -> list[Finding]:
    findings: list[Finding] = []
    strings: list[str] = []
    memo: dict = {}
    last_str = None
    try:
        for op, arg, _pos in pickletools.genops(BytesIO(data)):
            n = op.name
            if n in STRING_OPS and isinstance(arg, str):
                strings.append(arg)
                last_str = arg
            elif n in ("MEMOIZE",) and last_str is not None:
                memo[len(memo)] = last_str
            elif n in ("BINGET", "LONG_BINGET", "GET") and arg in memo:
                strings.append(memo[arg])
            elif n in ("BINPUT", "LONG_BINPUT", "PUT") and last_str is not None:
                memo[arg] = last_str
            elif n == "GLOBAL" and isinstance(arg, str):
                mod, _, name = arg.partition(" ")
                if _denied(mod, name):
                    findings.append(Finding("CRITICAL", label, f"pickle imports {mod}.{name} (code execution on load)"))
            elif n == "STACK_GLOBAL" and len(strings) >= 2:
                mod, name = strings[-2], strings[-1]
                if _denied(mod, name):
                    findings.append(Finding("CRITICAL", label, f"pickle imports {mod}.{name} (code execution on load)"))
    except Exception as exc:  # malformed or non-pickle data
        findings.append(Finding("INFO", label, f"could not fully parse pickle stream ({type(exc).__name__}); result is partial"))
    return findings


def scan_safetensors(path: Path) -> list[Finding]:
    try:
        size = path.stat().st_size
        with path.open("rb") as fh:
            raw = fh.read(8)
            if len(raw) < 8:
                return [Finding("HIGH", str(path), "safetensors file too short")]
            (hlen,) = struct.unpack("<Q", raw)
            if hlen > size - 8 or hlen > 100 * 1024 * 1024:
                return [Finding("HIGH", str(path), "safetensors header length is inconsistent with file size")]
            json.loads(fh.read(hlen).decode("utf-8"))
    except Exception as exc:
        return [Finding("HIGH", str(path), f"safetensors header invalid: {type(exc).__name__}")]
    return []


def scan_file(path: Path) -> list[Finding]:
    suffix = path.suffix.lower()
    label = str(path)
    if suffix == ".safetensors":
        return scan_safetensors(path)
    if suffix not in PICKLE_SUFFIXES:
        return []
    if path.stat().st_size > MAX_PICKLE_BYTES:
        return [Finding("INFO", label, "file too large to scan, skipped")]
    if zipfile.is_zipfile(path):
        out: list[Finding] = []
        with zipfile.ZipFile(path) as zf:
            for member in zf.namelist():
                if member.endswith(".pkl"):
                    out += scan_pickle_bytes(zf.read(member), f"{label}::{member}")
        return out
    data = path.read_bytes()
    if suffix in {".pkl", ".pickle"} or data[:1] == b"\x80":
        return scan_pickle_bytes(data, label)
    return []


def scan_dir_metadata(root: Path) -> list[Finding]:
    out: list[Finding] = []
    for py in sorted(root.rglob("*.py")):
        out.append(Finding("HIGH", str(py), "bundled Python file: loading with trust_remote_code=True would execute it"))
    cfg = root / "config.json"
    if cfg.is_file():
        try:
            if "auto_map" in json.loads(cfg.read_text(encoding="utf-8")):
                out.append(Finding("HIGH", str(cfg), "config.json has auto_map: model needs trust_remote_code=True (remote code)"))
        except Exception:
            out.append(Finding("INFO", str(cfg), "config.json unreadable"))
    return out


def scan_path(target) -> list[Finding]:
    p = Path(target)
    if p.is_file():
        return scan_file(p)
    findings: list[Finding] = []
    for f in sorted(p.rglob("*")):
        if f.is_file():
            findings += scan_file(f)
    findings += scan_dir_metadata(p)
    return findings
