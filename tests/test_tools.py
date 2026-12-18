import io
import json
import os
import pickle
import struct
import zipfile

import pytest

from sclab import cli, image, model, pkg


# ---------- image ----------
def _vuln(i, pkgname, fixed, sev="HIGH"):
    return {"VulnerabilityID": f"CVE-2026-{i}", "PkgName": pkgname, "InstalledVersion": "1.0",
            "FixedVersion": fixed, "Severity": sev}


TRIVY = {
    "ArtifactName": "example/app:1.0",
    "CreatedAt": "2026-12-02T10:00:00.123456789Z",
    "Metadata": {"ImageConfig": {"created": "2026-11-02T10:00:00Z"}},
    "Results": [{"Target": "debian", "Class": "os-pkgs", "Vulnerabilities": [
        _vuln(1, "linux-libc-dev", "6.1.99"),
        _vuln(2, "linux-libc-dev", "6.1.99", "CRITICAL"),
        _vuln(3, "linux-libc-dev", ""),
        _vuln(4, "openssl", "3.0.9"),
        _vuln(5, "zlib", ""),
        _vuln(6, "openssl", "3.0.9", "LOW"),   # ignored by default severities
        _vuln(1, "linux-libc-dev", "6.1.99"),  # duplicate
    ]}],
}


def test_image_buckets_and_age():
    rep = image.analyze(TRIVY)
    assert rep.total == 5
    assert (rep.rebuild_fixable_kernel, rep.rebuild_fixable_other) == (2, 1)
    assert (rep.no_fix_kernel, rep.no_fix_other) == (1, 1)
    assert rep.residual == 2
    assert round(rep.age_days) == 30
    assert "60%" in image.format_report(rep)


def test_image_eosl_tag_name_and_unfixed_status():
    data = json.loads(json.dumps(TRIVY))
    data["Metadata"].update({"RepoTags": ["python:3.10.0"], "OS": {"Family": "debian", "Name": "11.1", "EOSL": True}})
    data["Results"][0]["Vulnerabilities"][2]["Status"] = "will_not_fix"  # the unfixed linux-libc-dev one
    data["Results"][0]["Vulnerabilities"][4]["Status"] = "affected"      # the unfixed zlib one
    rep = image.analyze(data)
    assert rep.name == "python:3.10.0"  # tag wins over the tar path Trivy reports with --input
    assert rep.os_eosl and rep.os_name == "debian 11.1"
    assert rep.no_fix_statuses == {"will_not_fix": 1, "affected": 1}
    out = image.format_report(rep)
    assert "past end of support" in out and "will_not_fix 1" in out
    assert "past end of support" not in image.format_report(image.analyze(TRIVY))


def test_image_app_pkgs_are_not_rebuild_fixable():
    # A lang-pkg (pip/npm) with a fixed version is a dependency upgrade, NOT cleared by a base rebuild.
    data = {"Results": [
        {"Class": "os-pkgs", "Vulnerabilities": [
            _vuln(1, "openssl", "3.0.9"),          # OS, fix -> rebuild clears
            _vuln(2, "zlib", ""),                  # OS, no fix
        ]},
        {"Class": "lang-pkgs", "Type": "python-pkg", "Vulnerabilities": [
            _vuln(3, "jinja2", "3.1.5"),           # app, fix exists -> upgrade dep (not rebuild)
            _vuln(4, "flask", ""),                 # app, no fix
        ]},
    ]}
    rep = image.analyze(data)
    assert rep.total == 4
    assert rep.rebuild_fixable == 1                 # only the OS openssl, NOT jinja2
    assert (rep.app_fixable, rep.app_no_fix) == (1, 1)
    assert rep.residual == 3                        # zlib + jinja2 + flask all survive a base rebuild
    out = image.format_report(rep)
    assert "app dependencies" in out and "jinja2" in out
    assert "25% are OS packages a base rebuild clears" in out  # 1 rebuild-fixable of 4 total
    assert rep.no_fix_statuses  # zlib + flask both unfixed are tracked


def test_image_timestamp_nanoseconds_and_missing():
    assert image._parse_ts("2026-12-02T10:00:00.123456789Z") is not None
    assert image._parse_ts("") is None
    assert image._parse_ts("garbage") is None
    assert image.analyze({}).total == 0


def test_cli_image_trend(tmp_path, capsys):
    a = tmp_path / "a.json"
    a.write_text(json.dumps(TRIVY))
    assert cli.main(["image", "trend", str(a), str(a)]) == 0
    assert "example/app:1.0" in capsys.readouterr().out


# ---------- model ----------
class Evil:
    def __reduce__(self):
        return (os.system, ("echo pwned",))


@pytest.mark.parametrize("proto", [0, 2, 4, 5])
def test_pickle_os_system_detected_without_executing(proto):
    data = pickle.dumps(Evil(), protocol=proto)  # dumps never runs the payload
    findings = model.scan_pickle_bytes(data, "x")
    assert any(f.severity == "CRITICAL" and ("system" in f.message) for f in findings)


def test_benign_pickle_is_clean():
    data = pickle.dumps({"a": [1, 2, 3], "b": "text"}, protocol=4)
    assert model.scan_pickle_bytes(data, "x") == []


def test_zip_checkpoint_member_scanned(tmp_path):
    p = tmp_path / "m.pt"
    with zipfile.ZipFile(p, "w") as zf:
        zf.writestr("archive/data.pkl", pickle.dumps(Evil(), protocol=2))
    assert any(f.severity == "CRITICAL" for f in model.scan_file(p))


def test_safetensors_header(tmp_path):
    header = json.dumps({"w": {"dtype": "F32", "shape": [1], "data_offsets": [0, 4]}}).encode()
    good = tmp_path / "good.safetensors"
    good.write_bytes(struct.pack("<Q", len(header)) + header + b"\0" * 4)
    assert model.scan_file(good) == []
    bad = tmp_path / "bad.safetensors"
    bad.write_bytes(struct.pack("<Q", 10**9) + b"{}")
    assert model.scan_file(bad)[0].severity == "HIGH"


def test_model_dir_remote_code(tmp_path):
    (tmp_path / "config.json").write_text(json.dumps({"auto_map": {"AutoModel": "modeling_x.X"}}))
    (tmp_path / "modeling_x.py").write_text("print('hi')")
    msgs = " ".join(f.message for f in model.scan_path(tmp_path))
    assert "auto_map" in msgs and "trust_remote_code" in msgs


def test_cli_model_scan_exit_codes(tmp_path):
    bad = tmp_path / "bad.pkl"
    bad.write_bytes(pickle.dumps(Evil(), protocol=2))
    ok = tmp_path / "ok.pkl"
    ok.write_bytes(pickle.dumps([1, 2], protocol=2))
    assert cli.main(["model", "scan", str(bad)]) == 2
    assert cli.main(["model", "scan", str(ok)]) == 0
    assert cli.main(["model", "scan", str(tmp_path / "missing")]) == 1


# ---------- pkg ----------
def test_pkg_check(tmp_path):
    db = tmp_path / "db"
    db.mkdir()
    (db / "MAL-1.json").write_text(json.dumps(
        {"id": "MAL-2026-1", "affected": [{"package": {"ecosystem": "PyPI", "name": "Evil_Pkg"}}]}))
    req = tmp_path / "requirements.txt"
    req.write_text("requests==2.33.0\nevil.pkg==1.0  # bad\n-e .\n")
    assert cli.main(["pkg", "check", str(req), "--db", str(db)]) == 2
    assert pkg.check("requests==1\n", pkg.load_malicious(db)) == []


def test_requirements_purl():
    assert list(pkg.parse_requirements("Requests[security]==2.33.0")) == [
        ("requests", "2.33.0", "pkg:pypi/requests@2.33.0")]


def test_pkg_follows_includes_reports_unchecked_and_skips_withdrawn(tmp_path, capsys):
    db = tmp_path / "db"
    db.mkdir()
    (db / "a.json").write_text(json.dumps(
        {"id": "MAL-1", "affected": [{"package": {"ecosystem": "PyPI", "name": "evil-pkg"}}]}))
    (db / "b.json").write_text(json.dumps(
        {"id": "MAL-2", "withdrawn": "2026-12-01T00:00:00Z",
         "affected": [{"package": {"ecosystem": "PyPI", "name": "false-positive"}}]}))
    (tmp_path / "base.txt").write_text("evil_pkg==1.0\n")
    req = tmp_path / "requirements.txt"
    req.write_text("-r base.txt\nfalse-positive==1\ngit+https://example.invalid/x.git#egg=x\n-e ./local\n")
    assert cli.main(["pkg", "check", str(req), "--db", str(db)]) == 2
    out = capsys.readouterr().out
    assert "pkg:pypi/evil-pkg@1.0" in out and "false-positive" not in out.split("[WARN]")[0]
    assert out.count("[WARN] not checked") == 2
    req.write_text("requests==2\ngit+https://example.invalid/x.git\n")
    assert cli.main(["pkg", "check", str(req), "--db", str(db)]) == 0
    assert cli.main(["pkg", "check", str(req), "--db", str(db), "--strict"]) == 3
