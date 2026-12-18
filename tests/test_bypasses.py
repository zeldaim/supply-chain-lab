"""Bypasses found by attacking the scanner (2026-12-18). Every payload here is built by hand or with
pickle.dumps and is never loaded. Each must block; the benign cases must stay clean."""
import bz2
import gzip
import io
import lzma
import pickle
import struct
import zipfile

import pytest

from sclab import cli, model

EVIL = b"\x80\x02cposix\nsystem\nX\x0a\x00\x00\x00echo pwned\x85R."


def _su(s):
    b = s.encode()
    return b"\x8c" + bytes([len(b)]) + b


def blocks(path, allow=frozenset()):
    return any(f.severity in ("CRITICAL", "HIGH") for f in model.scan_file(path, allow))


def _global_call(mod, name):
    return b"\x80\x02c" + f"{mod}\n{name}\n".encode() + b"X\x01\x00\x00\x00x\x85R."


# 1) callables that execute code but were not on the old deny list
@pytest.mark.parametrize("mod,name", [
    ("timeit", "timeit"), ("pydoc", "pipepager"), ("cProfile", "run"), ("profile", "run"), ("pdb", "run"),
    ("code", "InteractiveInterpreter"), ("_posixsubprocess", "fork_exec"), ("operator", "methodcaller"),
    ("functools", "partial"), ("torch.storage", "_load_from_bytes"), ("some_unknown_pkg", "anything"),
])
def test_imports_outside_allowlist_block(tmp_path, mod, name):
    p = tmp_path / "x.pkl"
    p.write_bytes(_global_call(mod, name))
    assert blocks(p)


def test_unknown_import_can_be_allowed_but_denied_cannot(tmp_path):
    p = tmp_path / "x.pkl"
    p.write_bytes(_global_call("mylib.models", "Net"))
    assert blocks(p)
    assert not blocks(p, frozenset({"mylib.models.Net"}))
    p.write_bytes(_global_call("os", "system"))
    assert blocks(p, frozenset({"os.system"}))


# 2) STACK_GLOBAL operands fetched from the memo after a non-string was memoized
def test_memo_index_drift(tmp_path):
    data = (b"\x80\x04" + b"}" + b"\x94" + b"0" + _su("os") + b"\x94" + _su("system") + b"\x94" + b"0" + b"0"
            + b"h\x01" + b"h\x02" + b"\x93" + _su("echo pwned") + b"\x85" + b"R" + b".")
    p = tmp_path / "memo.pkl"
    p.write_bytes(data)
    assert any(f.severity == "CRITICAL" and "os.system" in f.message for f in model.scan_file(p))


def test_unresolvable_stack_global_blocks(tmp_path):
    # module name produced by a call result, not a literal string
    data = b"\x80\x04" + _global_call("builtins", "str")[2:-1] + _su("system") + b"\x93" + b")R."
    p = tmp_path / "dyn.pkl"
    p.write_bytes(data)
    assert any("cannot be resolved" in f.message for f in model.scan_file(p))


# INST (protocol 0) imports were not checked at all
def test_inst_opcode(tmp_path):
    p = tmp_path / "inst.pkl"
    p.write_bytes(b"(S'echo pwned'\nios\nsystem\n.")
    assert any(f.severity == "CRITICAL" for f in model.scan_file(p))


# 3) raw pickle up front, benign zip appended: torch.load reads the leading bytes
def test_zip_polyglot(tmp_path):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("archive/data.pkl", pickle.dumps([1, 2], protocol=2))
    p = tmp_path / "poly.pt"
    p.write_bytes(EVIL + buf.getvalue())
    assert zipfile.is_zipfile(p)
    msgs = [f.message for f in model.scan_file(p)]
    assert any("polyglot" in m for m in msgs) and any("posix.system" in m for m in msgs)


# 4) detection by content, not by name
def test_zip_member_without_pkl_suffix(tmp_path):
    p = tmp_path / "m.pt"
    with zipfile.ZipFile(p, "w") as zf:
        zf.writestr("archive/data", EVIL)
    assert blocks(p)


@pytest.mark.parametrize("name", ["x.joblib", "x.dat", "x", "weights.model"])
def test_raw_pickle_any_extension(tmp_path, name):
    p = tmp_path / name
    p.write_bytes(EVIL)
    assert blocks(p)


@pytest.mark.parametrize("opener", [gzip.compress, bz2.compress, lzma.compress])
def test_compressed_pickle(tmp_path, opener):
    p = tmp_path / "x.pkl.gz"
    p.write_bytes(opener(EVIL))
    assert blocks(p)


def test_object_npy_and_npz(tmp_path):
    header = b"{'descr': '|O', 'fortran_order': False, 'shape': (1,), }"
    header += b" " * (-(10 + len(header) + 1) % 64) + b"\n"
    npy = b"\x93NUMPY\x01\x00" + struct.pack("<H", len(header)) + header + EVIL
    (tmp_path / "a.npy").write_bytes(npy)
    assert blocks(tmp_path / "a.npy")
    with zipfile.ZipFile(tmp_path / "a.npz", "w") as zf:
        zf.writestr("arr_0.npy", npy)
    assert blocks(tmp_path / "a.npz")


# legacy torch.load reads several pickles in a row
def test_second_pickle_in_stream(tmp_path):
    p = tmp_path / "legacy.pt"
    p.write_bytes(pickle.dumps(119547037146038801333356, protocol=2) + EVIL)
    assert blocks(p)


# 5) fail closed
def test_unparseable_pickle_blocks(tmp_path):
    p = tmp_path / "trunc.pkl"
    p.write_bytes(b"\x80\x02\xff" + EVIL)
    assert blocks(p)


def test_pkg_check_bad_db_is_an_error(tmp_path):
    req = tmp_path / "r.txt"
    req.write_text("evil-pkg==1\n")
    assert cli.main(["pkg", "check", str(req), "--db", str(tmp_path / "missing")]) == 1
    (tmp_path / "empty").mkdir()
    assert cli.main(["pkg", "check", str(req), "--db", str(tmp_path / "empty")]) == 1


# ---- benign files must stay clean ----
def _torch_like_pickle():
    return (b"\x80\x02ccollections\nOrderedDict\nq\x00)Rq\x01X\x01\x00\x00\x00w"
            b"ctorch._utils\n_rebuild_tensor_v2\n(ctorch\nFloatStorage\nX\x01\x00\x00\x000tRs.")


def test_torch_like_checkpoint_is_clean(tmp_path):
    p = tmp_path / "model.pt"
    with zipfile.ZipFile(p, "w") as zf:
        zf.writestr("archive/data.pkl", _torch_like_pickle())
        zf.writestr("archive/data/0", b"\x80" + bytes(range(1, 64)))  # raw tensor bytes that look like a pickle
        zf.writestr("archive/version", b"3\n")
    assert model.scan_file(p) == []


def test_legacy_stream_with_trailing_storage_bytes(tmp_path):
    p = tmp_path / "legacy.pt"
    p.write_bytes(pickle.dumps(1, protocol=2) + _torch_like_pickle() + b"\x00\x01\x02\xff" * 10)
    assert not blocks(p)


def test_large_file_is_streamed_not_skipped(tmp_path, monkeypatch):
    p = tmp_path / "big.pkl"
    p.write_bytes(EVIL)
    assert not hasattr(model, "MAX_PICKLE_BYTES")  # no size cut-off that skips scanning
    assert blocks(p)
