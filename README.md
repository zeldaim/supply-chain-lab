# sclab — supply-chain triage helpers

[![ci](https://github.com/zeldaim/supply-chain-lab/actions/workflows/ci.yml/badge.svg)](https://github.com/zeldaim/supply-chain-lab/actions/workflows/ci.yml) MIT License

Two small tools born from questions raised at a Python supply-chain symposium (2026-12-09).
Write-up of the event: [SBOM Is Not Security: Lessons from a Python Supply Chain Security Symposium](https://zeldaim.substack.com/p/sbom-is-not-security-lessons-from).
The same ideas applied to a larger project (PURL checks, OpenVEX export, grype/Trivy cross-check, pre-install malicious-package blocking): [reservoir-rtu-lab `supply-chain/`](https://github.com/zeldaim/reservoir-rtu-lab/tree/main/supply-chain).

| Question | Tool |
|---|---|
| "How can developers check a model/package *before* running it?" | `sclab model scan`, `sclab pkg check` |
| "Why do container images collect CRITICAL/HIGH findings as they age?" | `sclab image analyze`, `sclab image trend` |

Zero runtime dependencies, Python 3.9+.

```
pip install -e .            # add ".[crosscheck]" for the picklescan second engine, ".[dev]" for tests
```

## Docker: separate stale-image noise from real residual risk

```
trivy image --format json -o scan.json example/app:1.0
sclab image analyze scan.json
sclab image trend day0.json day6.json day24.json
```

Splits CRITICAL/HIGH findings into **fixed version exists** (a rebuild or upgrade clears it) and
**no fix yet** (survives a rebuild; needs triage or VEX), and separates kernel-header packages
(`linux-libc-dev`), which dominated the growth seen in the talk's vLLM/SGLang examples.

### Measured on real Trivy output (Trivy 0.77, scanned 2026-12-10, CRITICAL+HIGH, vulnerability scanner only)

| Image | Image age | Total | Fixed version exists | No fix yet |
|---|---|---|---|---|
| `python:3.10-slim` | 65 days | 61 | 14 | 47 |
| `python:3.10.0-slim` | 1,833 days | 279 | 133 | 146 |
| `python:3.10.0` (full) | 1,833 days | 4,876 | 3,106 (**1,425 are `linux-libc-dev`**) | 1,770 |

* These are three *different* images compared once, not one image re-scanned over time. A same-image
  time series needs the same tag scanned repeatedly; `image trend` is built for that.
* The old images are on an end-of-support Debian (`EOSL`). Rebuilding the same base would not pick up the fixes,
  so the report says so instead of promising that a rebuild clears them.
* The "no fix yet" bucket is split by Trivy status (`affected`, `fix_deferred`, `will_not_fix`).

## Developers: look before you load

```
sclab model scan ./model-dir-or-file     # exit 2 on blocking findings
sclab model scan ./model-dir --cross-check   # also run picklescan per file; report where engines disagree
sclab pkg check requirements.txt --db path/to/malicious-packages/osv/malicious/pypi
```

`--cross-check` exists because single engines miss different things (the talk's malware scan: one engine
alone caught 9 of 17 malicious packages, the other alone 6, both only 2). Output is an agreement table:
`both-flagged`, `both-clean`, `only-ours`, `only-other`, `engine-error`. Disagreement and engine failure
both block (fail closed). picklescan's exit code is not trusted (`python -m picklescan` can print findings
and still exit 0); its summary output is parsed instead.

* Pickle streams (raw, or inside `.pt/.pth/.bin/.ckpt` zips) are read with `pickletools.genops`.
  **Nothing is unpickled or imported.** Imports of `os`, `subprocess`, `socket`, `builtins.eval`, etc. are flagged.
* `.safetensors`: header sanity check only (the format cannot carry code).
* Model directories: bundled `*.py` or `config.json` `auto_map` means loading needs `trust_remote_code=True`.
* `pkg check` compares names against a local clone of OpenSSF malicious-packages (offline, PEP 503 normalized).

## Limits (read these)

* A static opcode scan is a filter, not proof. Exotic pickle constructs can evade it; "no findings" means
  "no known-bad pattern". Pair with safetensors and an isolated environment.
* The deny list is hand-maintained; unknown globals are not flagged.
* `image` was checked against real Trivy 0.77 output for three Debian-based images only, plus synthetic fixtures in the tests. The
  vLLM/SGLang numbers from the talk are not reproduced here (GPU images were not scanned).
* Cross-check currently covers pickle-bearing files with picklescan as the second engine; it does not cover `pkg check`.
* Name matching in `pkg check` does not look at versions; the OSV data is name-level for malicious packages.

## Development

```
PYTHONPATH=src python -m pytest
```
