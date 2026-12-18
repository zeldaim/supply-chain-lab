"""Self-check for a supply-chain-lab release.

Runs the behaviours that matter and prints PASS/FAIL for each, so a release can be verified in one
command instead of a long shell one-liner:

    python examples/verify_release.py            # offline behaviour checks (works from a clone or an install)
    python examples/verify_release.py --pypi     # also check PyPI: version matches, files carry provenance

Exit code is 0 only if every selected check passes. All pickle payloads here are built as bytes and
never loaded; the one "malicious" global is `os.system("echo ...")`, which only runs if something
deserializes it - this script never does.
"""
from __future__ import annotations

import argparse
import bz2
import io
import json
import sys
import zipfile
from pathlib import Path

# Allow running straight from a checkout (src/ layout) without installing.
_SRC = Path(__file__).resolve().parent.parent / "src"
if _SRC.is_dir():
    sys.path.insert(0, str(_SRC))

from sclab import __version__, crosscheck, image, model  # noqa: E402

_EVIL = b"\x80\x02cposix\nsystem\nX\x0a\x00\x00\x00echo pwned\x85R."
_results: list[tuple[bool, str]] = []


def check(name: str, passed: bool, detail: str = "") -> None:
    _results.append((passed, name))
    mark = "PASS" if passed else "FAIL"
    print(f"  [{mark}] {name}" + (f" - {detail}" if detail and not passed else ""))


def _blocks(data: bytes, suffix: str, tmp: Path) -> bool:
    p = tmp / f"probe{suffix}"
    p.write_bytes(data)
    return any(f.severity in ("CRITICAL", "HIGH") for f in model.scan_file(p))


def model_checks(tmp: Path) -> None:
    print("model scan (static, nothing is loaded):")
    check("raw malicious pickle (.pkl) is blocked", _blocks(_EVIL, ".pkl", tmp))
    check("bz2-compressed pickle (.joblib) is blocked", _blocks(bz2.compress(_EVIL), ".joblib", tmp))
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("archive/data.pkl", b"\x80\x02]q\x00.")  # benign list
    check("zip polyglot (raw pickle + appended zip) is blocked", _blocks(_EVIL + buf.getvalue(), ".pt", tmp))
    check("benign pickle stays clean (no false positive)",
          not _blocks(b"\x80\x02]q\x00(K\x01K\x02e.", ".pkl", tmp))


def image_checks() -> None:
    print("image analyze (Trivy buckets):")
    data = {"Results": [
        {"Class": "os-pkgs", "Vulnerabilities": [
            {"VulnerabilityID": "C1", "PkgName": "openssl", "InstalledVersion": "1", "FixedVersion": "2", "Severity": "HIGH"}]},
        {"Class": "lang-pkgs", "Vulnerabilities": [
            {"VulnerabilityID": "C2", "PkgName": "jinja2", "InstalledVersion": "1", "FixedVersion": "3.1.5", "Severity": "CRITICAL"}]},
    ]}
    rep = image.analyze(data)
    check("OS package with a fix is rebuild-fixable", rep.rebuild_fixable == 1, f"got {rep.rebuild_fixable}")
    check("app dependency (lang-pkg) is NOT rebuild-fixable", rep.app_fixable == 1 and rep.rebuild_fixable == 1,
          f"app_fixable={rep.app_fixable}, rebuild_fixable={rep.rebuild_fixable}")
    check("app dependency counts as residual (survives a base rebuild)", rep.residual == 1, f"got {rep.residual}")


def crosscheck_checks() -> None:
    print("cross-check (picklescan result interpretation):")
    F, C, I = crosscheck.FLAGGED, crosscheck.CLEAN, crosscheck.INCONCLUSIVE
    summ = "Scanned files: 1\nInfected files: {i}\nSuspicious globals: {s}\nDangerous globals: {d}\n"
    check("a Suspicious global is treated as flagged", crosscheck.parse_picklescan(0, summ.format(i=0, s=1, d=0)) == F)
    check("a parse warning is INCONCLUSIVE, not clean",
          crosscheck.parse_picklescan(0, "WARNING: could not parse x as pickle\n" + summ.format(i=0, s=0, d=0)) == I)
    check("a clean summary is clean", crosscheck.parse_picklescan(0, summ.format(i=0, s=0, d=0)) == C)
    check("a missing engine is INCONCLUSIVE (fail closed)", crosscheck.parse_picklescan(1, "No module named picklescan") == I)


def pypi_checks() -> None:
    import urllib.request
    print("PyPI (network):")
    base = "https://pypi.org"
    try:
        info = json.load(urllib.request.urlopen(f"{base}/pypi/supply-chain-lab/json", timeout=20))
    except Exception as exc:
        check("fetch PyPI metadata", False, str(exc))
        return
    pub = info["info"]["version"]
    check(f"local __version__ ({__version__}) is published on PyPI", pub == __version__ or __version__ in info["releases"],
          f"PyPI latest is {pub}")
    whl = next((u["filename"] for u in info["urls"] if u["filename"].endswith(".whl")), None)
    if not whl:
        check("a wheel is present for the latest version", False)
        return
    try:
        prov = json.load(urllib.request.urlopen(f"{base}/integrity/supply-chain-lab/{pub}/{whl}/provenance", timeout=20))
        p = prov["attestation_bundles"][0]["publisher"]
        ok = p.get("repository") == "zeldaim/supply-chain-lab" and p.get("workflow") == "release.yml"
        check("wheel carries provenance from zeldaim/supply-chain-lab release.yml", ok, json.dumps(p))
    except Exception as exc:
        check("wheel provenance (attestation) is present", False, str(exc))


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Verify a supply-chain-lab release.")
    ap.add_argument("--pypi", action="store_true", help="also run network checks against PyPI")
    args = ap.parse_args(argv)

    print(f"supply-chain-lab {__version__} - release self-check\n")
    tmp = Path(__file__).resolve().parent / "_verify_tmp"
    tmp.mkdir(exist_ok=True)
    try:
        model_checks(tmp)
        image_checks()
        crosscheck_checks()
        if args.pypi:
            pypi_checks()
    finally:
        for f in tmp.glob("*"):
            f.unlink()
        tmp.rmdir()

    passed = sum(1 for ok, _ in _results if ok)
    total = len(_results)
    print(f"\n{passed}/{total} checks passed.")
    return 0 if passed == total else 1


if __name__ == "__main__":
    raise SystemExit(main())
