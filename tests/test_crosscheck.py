import os
import pickle

import pytest

from sclab import cli, crosscheck
from sclab.crosscheck import CLEAN, ERROR, FLAGGED, Row


class Evil:
    def __reduce__(self):
        return (os.system, ("echo pwned",))


def _write(tmp_path):
    (tmp_path / "evil.pkl").write_bytes(pickle.dumps(Evil(), protocol=4))
    (tmp_path / "ok.pkl").write_bytes(pickle.dumps([1, 2], protocol=4))


def test_agreement_matrix():
    assert Row("x", FLAGGED, FLAGGED).agreement == "both-flagged"
    assert Row("x", CLEAN, CLEAN).agreement == "both-clean"
    assert Row("x", FLAGGED, CLEAN).agreement == "only-ours"
    assert Row("x", CLEAN, FLAGGED).agreement == "only-other"
    assert Row("x", CLEAN, ERROR).agreement == "engine-error"


SUMMARY = "Scanned files: 1\nInfected files: {i}\nSuspicious globals: 0\nDangerous globals: {d}\n"


def test_parse_picklescan_does_not_trust_exit_code():
    # regression: `python -m picklescan` printed findings but exited 0 -> used to read as clean
    assert crosscheck.parse_picklescan(0, SUMMARY.format(i=1, d=1)) == FLAGGED
    assert crosscheck.parse_picklescan(0, SUMMARY.format(i=0, d=0)) == CLEAN
    assert crosscheck.parse_picklescan(1, SUMMARY.format(i=0, d=0)) == FLAGGED
    assert crosscheck.parse_picklescan(2, "Traceback ...") == ERROR
    assert crosscheck.parse_picklescan(0, "") == ERROR  # no summary -> engine did not complete
    # regression: picklescan not installed exits 1 with no summary -> used to read as "flagged"
    assert crosscheck.parse_picklescan(1, "No module named picklescan") == ERROR
    # regression: a "Suspicious globals" count (e.g. _posixsubprocess) used to read as clean
    assert crosscheck.parse_picklescan(0, SUMMARY.format(i=0, d=0).replace("Suspicious globals: 0", "Suspicious globals: 1")) == FLAGGED


def test_blocking_is_fail_closed():
    assert crosscheck.blocking([Row("x", CLEAN, ERROR)])
    assert crosscheck.blocking([Row("x", CLEAN, FLAGGED)])
    assert not crosscheck.blocking([Row("x", CLEAN, CLEAN)])


def test_disagreement_reported_with_fake_engine(tmp_path):
    _write(tmp_path)
    rows = crosscheck.run(tmp_path, engine_b=lambda p: CLEAN)  # second engine misses everything
    by_name = {r.path.rsplit(os.sep, 1)[-1]: r.agreement for r in rows}
    assert by_name == {"evil.pkl": "only-ours", "ok.pkl": "both-clean"}
    assert "need human review" in crosscheck.format_rows(rows)


def test_missing_engine_is_engine_error_and_blocks(tmp_path):
    _write(tmp_path)
    rows = crosscheck.run(tmp_path, engine_b=lambda p: crosscheck.parse_picklescan(1, "No module named picklescan"))
    assert {r.agreement for r in rows} == {"engine-error"}
    assert crosscheck.blocking(rows)


def test_real_picklescan_agrees_on_basic_payload(tmp_path):
    pytest.importorskip("picklescan")
    _write(tmp_path)
    rows = {r.path.rsplit(os.sep, 1)[-1]: r.agreement for r in crosscheck.run(tmp_path)}
    assert rows == {"evil.pkl": "both-flagged", "ok.pkl": "both-clean"}


def test_cli_cross_check_exit_codes(tmp_path, capsys):
    pytest.importorskip("picklescan")
    _write(tmp_path)
    assert cli.main(["model", "scan", str(tmp_path / "ok.pkl"), "--cross-check"]) == 0
    assert cli.main(["model", "scan", str(tmp_path / "evil.pkl"), "--cross-check"]) == 2
    assert "cross-check" in capsys.readouterr().out
