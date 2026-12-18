"""Analyze Trivy JSON reports: which findings does a rebuild make disappear?

Buckets (CRITICAL/HIGH only by default):
  rebuild_fixable : an OS package (Trivy os-pkgs) with a fixed version in the distro (a base rebuild clears it)
  no_fix          : an OS package with no fixed version yet (a rebuild will NOT help; needs triage/VEX)
  app_fixable     : an application dependency (Trivy lang-pkgs: pip, npm, ...) with a fix -> upgrade the dep
  app_no_fix      : an application dependency with no fix yet
Both OS buckets are further split into kernel headers (linux-libc-dev, which rarely matter for a
container because the kernel is the host's) vs everything else.

A base-image rebuild clears only OS packages that have a fix. Application dependencies are pinned by
the project, so a rebuild of the same base does NOT bump them: an earlier version counted a fixed
lang-pkg as "rebuild clears it", which overstated how much a rebuild helps. They are now a separate
bucket and count toward `residual` (what survives a rebuild).
"""
from __future__ import annotations

import json
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

KERNEL_HEADER_PKGS = {"linux-libc-dev", "kernel-headers", "linux-headers"}
DEFAULT_SEVERITIES = ("CRITICAL", "HIGH")


def _parse_ts(value):
    if not value:
        return None
    value = value.strip().replace("Z", "+00:00")
    # Trivy emits nanoseconds; datetime accepts at most microseconds.
    if "." in value:
        head, rest = value.split(".", 1)
        frac = ""
        tz = ""
        for i, ch in enumerate(rest):
            if not ch.isdigit():
                frac, tz = rest[:i], rest[i:]
                break
        else:
            frac = rest
        value = f"{head}.{frac[:6]}{tz}"
    try:
        dt = datetime.fromisoformat(value)
    except ValueError:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


@dataclass
class ImageReport:
    name: str
    scanned_at: datetime | None
    built_at: datetime | None
    total: int = 0
    # OS packages (os-pkgs): a rebuild/upgrade of the base image can clear these when a fix exists.
    rebuild_fixable_kernel: int = 0
    rebuild_fixable_other: int = 0
    no_fix_kernel: int = 0
    no_fix_other: int = 0
    # Application/language packages (lang-pkgs: pip, npm, ...): pinned by the app, so a *base rebuild*
    # does NOT clear them. A fix existing means "bump the dependency", which is a code change, not a rebuild.
    app_fixable: int = 0   # fixed version exists -> upgrade the dependency
    app_no_fix: int = 0    # no fixed version yet
    top_packages: list = field(default_factory=list)  # (pkg, count) among OS rebuild-fixable
    top_app_packages: list = field(default_factory=list)  # (pkg, count) among app upgradable
    os_eosl: bool = False  # base OS past end of support: a plain rebuild of the same base won't get fixes
    os_name: str = ""
    no_fix_statuses: dict = field(default_factory=dict)  # Trivy Status -> count, for unfixed findings

    @property
    def rebuild_fixable(self):
        """OS findings a base-image rebuild clears. App deps are excluded: a rebuild does not bump them."""
        return self.rebuild_fixable_kernel + self.rebuild_fixable_other

    @property
    def no_fix(self):
        return self.no_fix_kernel + self.no_fix_other

    @property
    def app_total(self):
        return self.app_fixable + self.app_no_fix

    @property
    def residual(self):
        """Findings that survive a base-image rebuild: OS with no fix, plus all app-dependency findings."""
        return self.no_fix + self.app_total

    @property
    def age_days(self):
        if self.scanned_at and self.built_at:
            return (self.scanned_at - self.built_at).total_seconds() / 86400
        return None


def analyze(data: dict, severities=DEFAULT_SEVERITIES) -> ImageReport:
    sev = {s.upper() for s in severities}
    meta = data.get("Metadata") or {}
    built = _parse_ts((meta.get("ImageConfig") or {}).get("created"))
    tags = meta.get("RepoTags") or []
    os_meta = meta.get("OS") or {}
    rep = ImageReport(
        name=tags[0] if tags else data.get("ArtifactName", "unknown"),  # ArtifactName is a tar path with --input
        scanned_at=_parse_ts(data.get("CreatedAt")),
        built_at=built,
        os_eosl=bool(os_meta.get("EOSL")),
        os_name=" ".join(x for x in (os_meta.get("Family"), os_meta.get("Name")) if x),
    )
    fixable_pkgs = Counter()
    app_pkgs = Counter()
    statuses = Counter()
    seen = set()
    for result in data.get("Results") or []:
        # Trivy tags OS packages as "os-pkgs" and language/app dependencies as "lang-pkgs".
        is_app = (result.get("Class") or "").lower() == "lang-pkgs"
        for v in result.get("Vulnerabilities") or []:
            if (v.get("Severity") or "").upper() not in sev:
                continue
            key = (v.get("VulnerabilityID"), v.get("PkgName"), v.get("InstalledVersion"))
            if key in seen:
                continue
            seen.add(key)
            rep.total += 1
            fixed = bool((v.get("FixedVersion") or "").strip())
            if is_app:
                # A base rebuild does not bump pinned app deps, so a fix here is a dependency upgrade,
                # never "rebuild-fixable". Unfixed app findings still count toward no_fix_statuses.
                if fixed:
                    app_pkgs[v.get("PkgName")] += 1
                    rep.app_fixable += 1
                else:
                    statuses[v.get("Status") or "unknown"] += 1
                    rep.app_no_fix += 1
                continue
            kernel = v.get("PkgName") in KERNEL_HEADER_PKGS
            if fixed:
                fixable_pkgs[v.get("PkgName")] += 1
                if kernel:
                    rep.rebuild_fixable_kernel += 1
                else:
                    rep.rebuild_fixable_other += 1
            else:
                statuses[v.get("Status") or "unknown"] += 1
                if kernel:
                    rep.no_fix_kernel += 1
                else:
                    rep.no_fix_other += 1
    rep.top_packages = fixable_pkgs.most_common(5)
    rep.top_app_packages = app_pkgs.most_common(5)
    rep.no_fix_statuses = dict(statuses.most_common())
    return rep


def load(path) -> dict:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def format_report(rep: ImageReport) -> str:
    age = f"{rep.age_days:.1f} days" if rep.age_days is not None else "unknown"
    lines = [
        f"Image        : {rep.name}",
        f"Image age    : {age} at scan time",
        f"CRITICAL+HIGH: {rep.total}",
        f"  fixed version exists (rebuild clears): {rep.rebuild_fixable}"
        f"  [kernel headers {rep.rebuild_fixable_kernel}, other {rep.rebuild_fixable_other}]",
        f"  no fix yet (OS, survives rebuild)    : {rep.no_fix}"
        f"  [kernel headers {rep.no_fix_kernel}, other {rep.no_fix_other}]",
    ]
    if rep.app_total:
        lines.append(f"  app dependencies (not cleared by a base rebuild): {rep.app_total}"
                     f"  [fix available, upgrade dep {rep.app_fixable}; no fix {rep.app_no_fix}]")
    if rep.no_fix_statuses:
        lines.append("  unfixed by status: " + ", ".join(f"{s} {c}" for s, c in rep.no_fix_statuses.items()))
    if rep.top_packages:
        lines.append("Top rebuild-fixable OS packages: " + ", ".join(f"{p} ({c})" for p, c in rep.top_packages))
    if rep.top_app_packages:
        lines.append("Top upgradable app packages: " + ", ".join(f"{p} ({c})" for p, c in rep.top_app_packages))
    if rep.total:
        pct = 100 * rep.rebuild_fixable / rep.total
        lines.append(f"=> {pct:.0f}% are OS packages a base rebuild clears; {rep.residual} survive it "
                     f"({rep.no_fix} OS with no fix, {rep.app_total} app-dependency findings a rebuild won't touch).")
    if rep.os_eosl:
        lines.append(f"!! base OS ({rep.os_name}) is past end of support: rebuilding the same base will NOT "
                     "pick up fixes; move to a supported base image first.")
    return "\n".join(lines)


def format_trend(reports) -> str:
    rows = sorted(reports, key=lambda r: (r.scanned_at or datetime.min.replace(tzinfo=timezone.utc)))
    head = f"{'image':<40} {'age(d)':>7} {'total':>6} {'rebuild-fixable':>16} {'os-no-fix':>10} {'app':>5}"
    out = [head, "-" * len(head)]
    for r in rows:
        age = f"{r.age_days:.1f}" if r.age_days is not None else "?"
        out.append(f"{r.name[:40]:<40} {age:>7} {r.total:>6} {r.rebuild_fixable:>16} {r.no_fix:>10} {r.app_total:>5}")
    return "\n".join(out)
