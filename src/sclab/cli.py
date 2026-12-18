from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import __version__, crosscheck, image, model, pkg


def _cmd_image_analyze(a) -> int:
    rep = image.analyze(image.load(a.report), a.severity)
    print(image.format_report(rep))
    return 0


def _cmd_image_trend(a) -> int:
    reps = [image.analyze(image.load(p), a.severity) for p in a.reports]
    print(image.format_trend(reps))
    return 0


def _cmd_model_scan(a) -> int:
    target = Path(a.path)
    if not target.exists():
        print(f"error: {a.path} not found", file=sys.stderr)
        return 1
    allow = frozenset(a.allow or ())
    findings = model.scan_path(target, allow)
    for f in findings:
        print(f"[{f.severity}] {f.path}: {f.message}")
    bad = [f for f in findings if f.severity in ("CRITICAL", "HIGH")]
    print(f"\n{len(bad)} blocking finding(s), {len(findings) - len(bad)} informational. "
          "Static scan only: no findings is not proof of safety.")
    blocked = bool(bad)
    if a.cross_check:
        rows = crosscheck.run(target, engine_a=lambda p: crosscheck.ours(p, allow))
        print("\n== cross-check: sclab vs picklescan ==")
        print(crosscheck.format_rows(rows))
        blocked = blocked or crosscheck.blocking(rows)
    return 2 if blocked else 0


def _cmd_pkg_check(a) -> int:
    try:
        db = pkg.load_malicious(a.db)
        parsed = pkg.parse_file(a.requirements)
    except (pkg.DatabaseError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    hits = pkg.check_parsed(parsed, db)
    for purl, ids in hits:
        print(f"[CRITICAL] {purl} is on the malicious list ({', '.join(ids)})")
    for source, line, reason in parsed.unchecked:
        print(f"[WARN] not checked: {line!r} in {source} ({reason})")
    print(f"\nchecked {len(parsed.packages)} package line(s) against {len(db)} known-malicious PyPI names; "
          f"{len(hits)} hit(s), {len(parsed.unchecked)} line(s) not checked.")
    if hits:
        return 2
    return 3 if a.strict and parsed.unchecked else 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="sclab", description="Supply-chain triage helpers.")
    p.add_argument("--version", action="version", version=__version__)
    sub = p.add_subparsers(dest="group", required=True)

    img = sub.add_parser("image", help="Trivy JSON analysis").add_subparsers(dest="cmd", required=True)
    for name, fn, help_ in (("analyze", _cmd_image_analyze, "one report"), ("trend", _cmd_image_trend, "several reports over time")):
        s = img.add_parser(name, help=help_)
        s.add_argument("report" if name == "analyze" else "reports", nargs=None if name == "analyze" else "+",
                       help="trivy image --format json output")
        s.add_argument("--severity", nargs="+", default=list(image.DEFAULT_SEVERITIES))
        s.set_defaults(func=fn)

    mdl = sub.add_parser("model", help="static model inspection").add_subparsers(dest="cmd", required=True)
    s = mdl.add_parser("scan", help="scan a file or model directory without loading it")
    s.add_argument("path")
    s.add_argument("--cross-check", action="store_true",
                   help="also run picklescan per file and report where the engines disagree (pip install picklescan)")
    s.add_argument("--allow", action="append", metavar="MODULE.NAME",
                   help="treat this import as expected (repeatable); denied imports cannot be allowed")
    s.set_defaults(func=_cmd_model_scan)

    pk = sub.add_parser("pkg", help="package list checks").add_subparsers(dest="cmd", required=True)
    s = pk.add_parser("check", help="requirements.txt vs local OpenSSF malicious-packages data")
    s.add_argument("requirements")
    s.add_argument("--db", required=True, help="directory of OSV JSON files")
    s.add_argument("--strict", action="store_true",
                   help="exit 3 when some lines could not be checked (VCS/URL/editable installs, unreadable includes)")
    s.set_defaults(func=_cmd_pkg_check)
    return p


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
