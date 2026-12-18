"""Static pre-load inspection of model artifacts. Nothing here ever unpickles or imports the target.

Checks
  * pickle streams, found by content rather than file name: raw pickles, every member of a zip
    archive (.pt/.pth/.bin/.ckpt/.npz/...), gzip/bz2/xz-compressed pickles (joblib, .pkl.gz) and the
    pickle payload of object-dtype .npy arrays. Opcodes are read with pickletools.genops and a
    small stack simulator resolves the operands of STACK_GLOBAL, including ones fetched from the memo.
    Every import (GLOBAL, INST, STACK_GLOBAL) must be on an allowlist: denied imports are CRITICAL,
    anything else not on the allowlist is HIGH, and an import that cannot be resolved statically is HIGH.
  * zip polyglots: a file that is a valid zip but does not start with a zip header is also scanned
    as a raw pickle, because loaders such as torch.load decide by the leading bytes.
  * safetensors: header sanity only (this format cannot carry code).
  * model directories: bundled *.py and config.json `auto_map` mean loading needs
    trust_remote_code=True, i.e. arbitrary code from the repo.

Fail closed: a pickle that cannot be parsed is a HIGH finding, not a pass.

Limits (be honest in a triage context): a static opcode scan can still be evaded by constructs it does
not model, and an allowlisted callable can be misused in ways no allowlist captures. Treat "no findings"
as "no known-bad pattern", and prefer safetensors plus an isolated, offline environment for anything
untrusted.
"""
from __future__ import annotations

import bz2
import gzip
import io
import json
import lzma
import pickletools
import struct
import zipfile
from dataclasses import dataclass
from pathlib import Path

# module -> None (whole module) or set of names. Denied imports are reported as CRITICAL.
DENY = {
    "os": None, "posix": None, "nt": None, "subprocess": None, "_posixsubprocess": None, "pty": None,
    "socket": None, "shutil": None, "ctypes": None, "runpy": None, "pickle": None, "_pickle": None,
    "marshal": None, "webbrowser": None, "multiprocessing": None, "asyncio": None,
    "importlib": None, "sys": None, "requests": None, "urllib": None, "http": None,
    "timeit": None, "pydoc": None, "profile": None, "cProfile": None, "pdb": None, "bdb": None,
    "code": None, "codeop": None, "trace": None, "pip": None, "venv": None, "ensurepip": None,
    "builtins": {"eval", "exec", "compile", "__import__", "open", "input", "getattr", "setattr", "breakpoint"},
    "__builtin__": {"eval", "exec", "compile", "__import__", "open", "execfile", "getattr", "setattr"},
    "numpy.testing._private.utils": {"runstring"},
    "torch.hub": None,
    "torch.storage": {"_load_from_bytes"},  # nested torch.load
}

# Imports that ordinary checkpoints need. Everything else is HIGH (review, or allow with --allow).
_TORCH_DTYPES = {
    "float16", "float32", "float64", "bfloat16", "half", "float", "double", "complex64", "complex128",
    "int8", "int16", "int32", "int64", "uint8", "bool", "long", "int", "short",
}
_TORCH_STORAGES = {
    f"{k}Storage" for k in ("Float", "Double", "Half", "BFloat16", "Long", "Int", "Short", "Char",
                            "Byte", "Bool", "ComplexFloat", "ComplexDouble", "Untyped")
}
ALLOW = {
    "collections": {"OrderedDict", "defaultdict", "Counter", "deque"},
    "builtins": {"set", "frozenset", "slice", "range", "complex", "bytearray", "bytes", "dict", "list",
                 "tuple", "int", "float", "str", "bool"},
    "__builtin__": {"set", "frozenset", "slice", "complex", "bytearray"},
    "_codecs": {"encode"},
    "copyreg": {"_reconstructor"},
    "copy_reg": {"_reconstructor"},
    "datetime": {"datetime", "date", "time", "timedelta", "timezone"},
    "decimal": {"Decimal"},
    "argparse": {"Namespace"},
    "numpy": {"ndarray", "dtype"},
    "numpy.core.multiarray": {"_reconstruct", "scalar"},
    "numpy._core.multiarray": {"_reconstruct", "scalar"},
    "numpy.dtypes": None,
    "torch": {"Size", "device"} | _TORCH_DTYPES | _TORCH_STORAGES,
    "torch._utils": {
        "_rebuild_tensor", "_rebuild_tensor_v2", "_rebuild_tensor_v3", "_rebuild_parameter",
        "_rebuild_parameter_with_state", "_rebuild_qtensor", "_rebuild_sparse_tensor",
        "_rebuild_nested_tensor", "_rebuild_device_tensor_from_numpy", "_rebuild_meta_tensor_no_storage",
        "_rebuild_wrapper_subclass",
    },
    "torch._tensor": {"_rebuild_from_type_v2"},
}

STRING_OPS = {"SHORT_BINUNICODE", "BINUNICODE", "BINUNICODE8", "UNICODE", "SHORT_BINSTRING", "BINSTRING", "STRING"}
GET_OPS = {"GET", "BINGET", "LONG_BINGET"}
PUT_OPS = {"PUT", "BINPUT", "LONG_BINPUT"}
EXT_OPS = {"EXT1", "EXT2", "EXT4"}
# Extensions that are always worth opening even when the content sniff is inconclusive
# (protocol 0/1 pickles have no magic number).
PICKLE_SUFFIXES = {".pkl", ".pickle", ".pt", ".pth", ".bin", ".ckpt", ".joblib", ".sav", ".p", ".pk", ".npy", ".npz"}
MAX_NESTING = 3

_ZIP_MAGIC = b"PK\x03\x04"
_NPY_MAGIC = b"\x93NUMPY"
_COMPRESSED = ((b"\x1f\x8b", gzip.open), (b"BZh", bz2.open), (b"\xfd7zXZ\x00", lzma.open))


@dataclass(frozen=True)
class Finding:
    severity: str  # CRITICAL | HIGH | INFO
    path: str
    message: str


def _match(table: dict, module: str, name: str) -> bool:
    for mod, names in table.items():
        if module == mod or module.startswith(mod + "."):
            if names is None or name in names:
                return True
    return False


def _check_import(module: str, name: str, label: str, extra_allow=frozenset()) -> Finding | None:
    if _match(DENY, module, name):
        return Finding("CRITICAL", label, f"pickle imports {module}.{name} (code execution on load)")
    if f"{module}.{name}" in extra_allow or _match_exact(ALLOW, module, name):
        return None
    return Finding("HIGH", label, f"pickle imports {module}.{name}, which is not on the allowlist "
                                  "(review it; add with --allow if it is expected)")


def _match_exact(table: dict, module: str, name: str) -> bool:
    names = table.get(module, ())
    return names is None or name in names


class _Unknown:
    """A stack value the simulator does not track."""


UNKNOWN = _Unknown()
_MARK = object()


def _scan_one(ops, label, extra_allow, findings) -> None:
    """Simulate one pickle (up to STOP).

    The simulator is tolerant on purpose: a stack it cannot follow yields UNKNOWN values (so a later
    STACK_GLOBAL is reported as unresolvable) instead of an exception that would end the scan early
    and leave later imports unchecked. Only opcode decoding errors from genops end a scan.
    """
    stack: list = []
    memo: dict = {}

    def pop():
        return stack.pop() if stack else UNKNOWN

    for op, arg, _pos in ops:
        n = op.name
        if n in STRING_OPS:
            stack.append(arg if isinstance(arg, str) else UNKNOWN)
        elif n == "MEMOIZE":
            memo[len(memo)] = stack[-1] if stack else UNKNOWN
        elif n in PUT_OPS:
            memo[arg] = stack[-1] if stack else UNKNOWN
        elif n in GET_OPS:
            stack.append(memo.get(arg, UNKNOWN))
        elif n == "DUP":
            stack.append(stack[-1] if stack else UNKNOWN)
        elif n in ("GLOBAL", "INST"):
            mod, _, name = str(arg).partition(" ")
            if n == "INST":
                _pop_to_mark(stack)
            f = _check_import(mod, name, label, extra_allow)
            if f:
                findings.append(f)
            stack.append(UNKNOWN)
        elif n == "STACK_GLOBAL":
            name, mod = pop(), pop()
            if isinstance(mod, str) and isinstance(name, str):
                f = _check_import(mod, name, label, extra_allow)
                if f:
                    findings.append(f)
            else:
                findings.append(Finding("HIGH", label, "STACK_GLOBAL with operands that cannot be resolved "
                                                       "statically (possible obfuscated import)"))
            stack.append(UNKNOWN)
        elif n in EXT_OPS:
            findings.append(Finding("HIGH", label, f"{n} imports through the copyreg extension registry, "
                                                   "which cannot be checked statically"))
            stack.append(UNKNOWN)
        else:
            for item in reversed(op.stack_before):
                if item is pickletools.stackslice:
                    _pop_to_mark(stack, keep_mark=True)
                else:
                    pop()  # markobject or a plain value
            for item in op.stack_after:
                stack.append(_MARK if item is pickletools.markobject else UNKNOWN)


def _pop_to_mark(stack: list, keep_mark: bool = False) -> None:
    while stack:
        if stack[-1] is _MARK:
            if not keep_mark:
                stack.pop()
            return
        stack.pop()


def scan_pickle_stream(fh, label: str, extra_allow=frozenset(), sniffed: bool = False) -> list[Finding]:
    """Scan every pickle in a binary stream (loaders such as legacy torch.load read several in a row).

    sniffed=True means the stream was picked only because its first byte looked like a pickle
    (e.g. raw tensor bytes inside a torch zip): if it turns out not to parse and produced no
    findings, it is not reported. Findings made before a parse error are always kept, because a
    real loader executes those opcodes before it reaches the bad byte.
    """
    if not hasattr(fh, "peek"):
        fh = io.BufferedReader(fh)
    findings: list[Finding] = []
    done = 0
    while fh.peek(1)[:1]:
        read = [0]
        before = len(findings)

        def counted():
            for item in pickletools.genops(fh):
                read[0] += 1
                yield item

        try:
            _scan_one(counted(), label, extra_allow, findings)
            done += 1
        except Exception as exc:  # malformed, truncated or non-pickle data
            if done and read[0] == 0:
                # Data after complete pickles that is not itself a pickle (e.g. legacy torch storages).
                findings.append(Finding("INFO", label, f"{done} pickle(s) scanned; trailing data is not a pickle"))
            elif sniffed and not done and len(findings) == before:
                pass  # looked like a pickle by its first byte, but is not one
            else:
                findings.append(Finding("HIGH", label, f"pickle stream could not be parsed ({type(exc).__name__}: "
                                                       f"{exc}); not fully checked, so treated as blocking"))
            break
    return findings


def scan_pickle_bytes(data: bytes, label: str, extra_allow=frozenset()) -> list[Finding]:
    return scan_pickle_stream(io.BytesIO(data), label, extra_allow)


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


def _scan_npy(fh, label, extra_allow) -> list[Finding]:
    head = fh.read(8)
    major = head[6] if len(head) > 6 else 0
    hlen_bytes = fh.read(2 if major == 1 else 4)
    hlen = int.from_bytes(hlen_bytes, "little")
    header = fh.read(hlen).decode("latin-1", "replace")
    if "'O'" in header or '"O"' in header or "|O" in header:
        return [Finding("HIGH", label, "object-dtype .npy: loading needs allow_pickle=True")] + \
            scan_pickle_stream(fh, label, extra_allow)
    return []


def _scan_stream(fh, label: str, suffix: str, extra_allow, depth: int = 0) -> list[Finding]:
    """Dispatch on content. fh is a binary stream positioned at the start."""
    if not hasattr(fh, "peek"):
        fh = io.BufferedReader(fh)
    head = fh.peek(8)[:8]
    if head.startswith(_NPY_MAGIC):
        return _scan_npy(fh, label, extra_allow)
    for magic, opener in _COMPRESSED:
        if head.startswith(magic):
            if depth >= MAX_NESTING:
                return [Finding("HIGH", label, "compressed data nested too deeply; not checked")]
            return _scan_stream(opener(fh), f"{label}::(decompressed)", "", extra_allow, depth + 1)
    if suffix in PICKLE_SUFFIXES:
        return scan_pickle_stream(fh, label, extra_allow)
    if head[:1] == b"\x80":
        return scan_pickle_stream(fh, label, extra_allow, sniffed=True)
    return []


def _scan_zip(path: Path, extra_allow) -> list[Finding]:
    label = str(path)
    out: list[Finding] = []
    with path.open("rb") as raw:
        leading = raw.read(4)
    if leading != _ZIP_MAGIC:
        # Valid zip by its end record, but something else up front: torch.load decides by the leading
        # bytes, so the front may be a legacy pickle that would be loaded instead of the zip.
        out.append(Finding("HIGH", label, "zip polyglot: archive does not start with a zip header; "
                                          "leading bytes scanned as a raw pickle"))
        with path.open("rb") as raw:
            out += scan_pickle_stream(raw, f"{label}::(leading bytes)", extra_allow, sniffed=True)
    try:
        with zipfile.ZipFile(path) as zf:
            for member in zf.namelist():
                if member.endswith("/"):
                    continue
                with zf.open(member) as fh:
                    out += _scan_stream(fh, f"{label}::{member}", Path(member).suffix.lower(), extra_allow)
    except (zipfile.BadZipFile, NotImplementedError, RuntimeError) as exc:
        out.append(Finding("HIGH", label, f"zip archive could not be read ({type(exc).__name__}); not checked"))
    return out


def scan_file(path: Path, extra_allow=frozenset()) -> list[Finding]:
    path = Path(path)
    suffix = path.suffix.lower()
    if suffix == ".safetensors":
        return scan_safetensors(path)
    if zipfile.is_zipfile(path):
        return _scan_zip(path, extra_allow)
    with path.open("rb") as fh:
        return _scan_stream(fh, str(path), suffix, extra_allow)


def is_candidate(path: Path) -> bool:
    """Files that may carry a pickle: by extension, or by content sniffing."""
    path = Path(path)
    if path.suffix.lower() in PICKLE_SUFFIXES:
        return True
    try:
        with path.open("rb") as fh:
            head = fh.read(8)
    except OSError:
        return False
    return head[:1] == b"\x80" or head.startswith((_ZIP_MAGIC, _NPY_MAGIC)) or \
        any(head.startswith(m) for m, _ in _COMPRESSED)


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


def scan_path(target, extra_allow=frozenset()) -> list[Finding]:
    p = Path(target)
    if p.is_file():
        return scan_file(p, extra_allow)
    findings: list[Finding] = []
    for f in sorted(p.rglob("*")):
        if f.is_file():
            findings += scan_file(f, extra_allow)
    findings += scan_dir_metadata(p)
    return findings
