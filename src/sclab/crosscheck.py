"""Dual-engine cross-check for pickle-bearing model files.

Mirrors the lesson from the PyPI malware-scan talk: engines miss different things, so a single
verdict is a single point of failure. We run our own static scanner and an external engine
(picklescan) per file and report agreement. Disagreement is a review queue, not a verdict.
"""
from __future__ import annotations

import re
import shutil
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from . import model

# engine verdicts. Three states on purpose: a scan that could not complete is INCONCLUSIVE, never CLEAN.
#   FLAGGED       - at least one detection signal (infected / dangerous / suspicious global)
#   CLEAN         - the file was fully analysed and nothing was found
#   INCONCLUSIVE  - parse failure, unsupported format, or engine error: no verdict, so fail closed
FLAGGED, CLEAN, INCONCLUSIVE = "flagged", "clean", "inconclusive"
ERROR = INCONCLUSIVE  # backward-compatible alias
Engine = Callable[[Path], str]


def ours(path: Path, extra_allow=frozenset()) -> str:
    findings = model.scan_file(path, extra_allow)
    return FLAGGED if any(f.severity in ("CRITICAL", "HIGH") for f in findings) else CLEAN


_SUMMARY = re.compile(r"(Infected files|Suspicious globals|Dangerous globals):\s*(\d+)")
_PARSE_FAIL = re.compile(r"could not parse .* as pickle", re.IGNORECASE)


def parse_picklescan(returncode: int, output: str) -> str:
    """Verdict from picklescan output: FLAGGED, CLEAN or INCONCLUSIVE.

    The exit code is NOT trusted: `python -m picklescan` reports findings but exits 0. The summary
    block is the source of truth; no summary at all is INCONCLUSIVE (the engine did not complete),
    even with exit code 1 - that is also what "No module named picklescan" looks like.

    A "Suspicious globals" count is treated as flagged, not clean: picklescan reports imports it
    cannot vouch for (e.g. `_posixsubprocess.fork_exec`) there rather than under "Dangerous", and a
    cross-check must not read that as agreement that the file is safe.

    A parse failure is INCONCLUSIVE, not CLEAN, even when picklescan still prints a zero summary:
    if it could not read the opcodes it did not inspect the file. This is the bz2/lzma case - a
    compressed pickle that picklescan cannot parse but `joblib.load` decompresses and runs.
    """
    counts = {k: int(v) for k, v in _SUMMARY.findall(output)}
    if "Infected files" not in counts:
        return INCONCLUSIVE
    if any(counts.values()) or returncode == 1:
        return FLAGGED
    if _PARSE_FAIL.search(output):
        return INCONCLUSIVE
    return CLEAN


def picklescan(path: Path) -> str:
    exe = shutil.which("picklescan")
    cmd = [exe] if exe else [sys.executable, "-m", "picklescan"]
    try:
        proc = subprocess.run(cmd + ["--path", str(path)], capture_output=True, text=True, timeout=300)
    except (OSError, subprocess.TimeoutExpired):
        return ERROR
    return parse_picklescan(proc.returncode, proc.stdout + proc.stderr)


@dataclass(frozen=True)
class Row:
    path: str
    a: str
    b: str

    @property
    def agreement(self) -> str:
        if ERROR in (self.a, self.b):
            return "engine-error"
        if self.a == self.b:
            return "both-flagged" if self.a == FLAGGED else "both-clean"
        return "only-ours" if self.a == FLAGGED else "only-other"


def candidate_files(target) -> list[Path]:
    p = Path(target)
    files = [p] if p.is_file() else sorted(f for f in p.rglob("*") if f.is_file())
    return [f for f in files if model.is_candidate(f)]


def run(target, engine_a: Engine = ours, engine_b: Engine = picklescan) -> list[Row]:
    return [Row(str(f), engine_a(f), engine_b(f)) for f in candidate_files(target)]


def format_rows(rows: list[Row]) -> str:
    counts: dict[str, int] = {}
    lines = []
    for r in rows:
        counts[r.agreement] = counts.get(r.agreement, 0) + 1
        lines.append(f"{r.agreement:<13} ours={r.a:<7} picklescan={r.b:<7} {r.path}")
    summary = ", ".join(f"{k}: {v}" for k, v in sorted(counts.items())) or "no pickle-bearing files"
    review = counts.get("only-ours", 0) + counts.get("only-other", 0) + counts.get("engine-error", 0)
    lines.append(f"\n{summary}")
    if review:
        lines.append(f"{review} file(s) need human review (engines disagree or failed).")
    return "\n".join(lines)


def blocking(rows: list[Row]) -> bool:
    """Block if either engine flags, or an engine failed (fail closed)."""
    return any(FLAGGED in (r.a, r.b) or ERROR in (r.a, r.b) for r in rows)
