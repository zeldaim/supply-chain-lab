# sclab — supply-chain triage helpers

[![PyPI](https://img.shields.io/pypi/v/supply-chain-lab)](https://pypi.org/project/supply-chain-lab/)
[![ci](https://github.com/zeldaim/supply-chain-lab/actions/workflows/ci.yml/badge.svg)](https://github.com/zeldaim/supply-chain-lab/actions/workflows/ci.yml)
[![release](https://github.com/zeldaim/supply-chain-lab/actions/workflows/release.yml/badge.svg)](https://github.com/zeldaim/supply-chain-lab/actions/workflows/release.yml)
MIT License

Two small tools born from questions raised at a Python supply-chain symposium (2026-12-09).
Write-up of the event: [SBOM Is Not Security: Lessons from a Python Supply Chain Security Symposium](https://zeldaim.substack.com/p/sbom-is-not-security-lessons-from).
The same ideas applied to a larger project (PURL checks, OpenVEX export, grype/Trivy cross-check, pre-install malicious-package blocking): [reservoir-rtu-lab `supply-chain/`](https://github.com/zeldaim/reservoir-rtu-lab/tree/main/supply-chain).

| Question | Tool |
|---|---|
| "How can developers check a model/package *before* running it?" | `sclab model scan`, `sclab pkg check` |
| "Why do container images collect CRITICAL/HIGH findings as they age?" | `sclab image analyze`, `sclab image trend` |

Zero runtime dependencies, Python 3.9+. The PyPI package is `supply-chain-lab`; the command is `sclab`.

```
pip install supply-chain-lab                 # or: pipx install supply-chain-lab
pip install "supply-chain-lab[crosscheck]"   # adds picklescan as the second engine
```

Releases are published from GitHub Actions with PyPI Trusted Publishing (no stored API token), and every file
carries a PEP 740 attestation tying it to this repository's `release.yml`; see the "Provenance" section of each
file on [PyPI](https://pypi.org/project/supply-chain-lab/#files). From a clone: `pip install -e ".[dev]"`.

## Docker: separate stale-image noise from real residual risk

```
trivy image --format json -o scan.json example/app:1.0
sclab image analyze scan.json
sclab image trend day0.json day6.json day24.json
```

Splits CRITICAL/HIGH findings by what a **base-image rebuild** can actually clear:

* **OS package, fix exists** — a rebuild/upgrade of the base clears it (kernel headers like
  `linux-libc-dev`, which dominated the growth in the talk's vLLM/SGLang examples, are shown separately).
* **OS package, no fix yet** — survives a rebuild; needs triage or VEX.
* **App dependency** (Trivy `lang-pkgs`: pip, npm, ...) — pinned by the project, so a *base rebuild does
  not touch it*; a fix means "upgrade the dependency", a code change. These count as residual, not as
  "rebuild clears it". (An earlier version wrongly counted a fixed app dependency as rebuild-fixable.)

### Measured on real Trivy output (Trivy 0.77, scanned 2026-12-10, CRITICAL+HIGH, vulnerability scanner only)

| Image | Image age | Total | Fix exists | No fix yet |
|---|---|---|---|---|
| `python:3.10-slim` | 65 days | 61 | 14 | 47 |
| `python:3.10.0-slim` | 1,833 days | 279 | 133 | 146 |
| `python:3.10.0` (full) | 1,833 days | 4,876 | 3,106 (**1,425 are `linux-libc-dev`**) | 1,770 |

* These numbers were measured with v0.2.0, which did not separate app dependencies from OS packages.
  These are Debian base images whose findings are overwhelmingly OS packages, so the split barely
  moves them; v0.2.1 reports a distinct "app dependencies" bucket. The raw scans were not kept, so
  re-run `trivy image` + `sclab image analyze` to reproduce exact current numbers.
* These are three *different* images compared once, not one image re-scanned over time. A same-image
  time series needs the same tag scanned repeatedly; `image trend` is built for that.
* The old images are on an end-of-support Debian (`EOSL`). Rebuilding the same base would not pick up the fixes,
  so the report says so instead of promising that a rebuild clears them.
* The "no fix yet" bucket is split by Trivy status (`affected`, `fix_deferred`, `will_not_fix`).

## Developers: look before you load

```
sclab model scan ./model-dir-or-file     # exit 2 on blocking findings
sclab model scan ./model-dir --cross-check   # also run picklescan per file; report where engines disagree
sclab model scan ./model.pkl --allow mylib.models.Net   # an import you expect (repeatable)
sclab pkg check requirements.txt --db path/to/malicious-packages/osv/malicious/pypi   # --strict: exit 3 on unchecked lines
```

`--cross-check` exists because single engines miss different things (the talk's malware scan: one engine
alone caught 9 of 17 malicious packages, the other alone 6, both only 2). Output is an agreement table:
`both-flagged`, `both-clean`, `only-ours`, `only-other`, `engine-error`. Disagreement and engine failure
both block (fail closed). picklescan's exit code is not trusted (`python -m picklescan` can print findings
and still exit 0); its summary output is parsed instead.

* Pickle streams are read with `pickletools.genops`. **Nothing is unpickled or imported.**
  Files are picked by content, not by name: raw pickles, every zip member (`.pt/.pth/.bin/.ckpt/.npz`),
  gzip/bz2/xz-compressed pickles (joblib, `.pkl.gz`), object-dtype `.npy`, and every pickle in a stream
  (legacy `torch.load` reads several in a row).
* **Allowlist, not deny list.** Every import (`GLOBAL`, `INST`, `STACK_GLOBAL`) must be on a short allowlist
  of what checkpoints need (`torch._utils._rebuild_tensor_v2`, `collections.OrderedDict`, numpy reconstruct, ...).
  Known-dangerous imports (`os`, `subprocess`, `builtins.eval`, `timeit`, `pydoc`, ...) are CRITICAL; anything
  else unknown is HIGH (review it, or `--allow` it). A small stack simulator resolves `STACK_GLOBAL` operands
  including ones fetched from the memo; operands it cannot resolve are HIGH.
* A zip that does not *start* with a zip header (a polyglot) is also scanned as a raw pickle, because
  `torch.load` decides by the leading bytes.
* **Fail closed:** a pickle that cannot be parsed is HIGH, not a pass.
* `.safetensors`: header sanity check only (the format cannot carry code).
* Model directories: bundled `*.py` or `config.json` `auto_map` means loading needs `trust_remote_code=True`.
* `pkg check` compares names against a local clone of OpenSSF malicious-packages (offline, PEP 503 normalized),
  follows `-r`/`-c` includes, skips withdrawn advisories, reports lines it cannot check by name (VCS/URL/editable),
  and exits 1 if `--db` is missing or holds no PyPI records instead of reporting "0 hits".

### Verify a release

```
python examples/verify_release.py          # offline behaviour checks (model scan, image buckets, cross-check)
python examples/verify_release.py --pypi   # also confirm the PyPI version and build provenance
```

Prints PASS/FAIL per check and exits non-zero if any fail. The payloads are built as bytes and never loaded.

### I attacked my own scanner (2026-12-18)

The first version (0.1.0) passed every file below as clean. They are now regression tests
(`tests/test_bypasses.py`); `python examples/bypass_corpus.py DIR` writes them out (it builds bytes only and
never loads them). The last column is what picklescan 1.0.5 reports on the same files, checked directly
against its CLI output — not assumed:

| File | Bypass in 0.1.0 | sclab 0.2.0 | picklescan 1.0.5 |
|---|---|---|---|
| `timeit.timeit`, `pydoc.pipepager`, `cProfile.run` | not on the deny list | blocked | flagged |
| `_posixsubprocess.fork_exec` | not on the deny list | blocked | flagged (as *suspicious*) |
| `os.system` via memo (`BINGET`) after a memoized dict | memo index drift | blocked | flagged |
| protocol-0 `INST` | opcode not checked | blocked | flagged |
| second pickle in one stream | only the first pickle read | blocked | flagged |
| **bz2-compressed pickle** (`.joblib`) | not decompressed | blocked | can't parse, exits 0 (misses it) |
| raw pickle named `.dat` | chosen by extension | blocked | flagged |
| raw pickle + appended zip (polyglot `.pt`) | only zip members read | blocked | flagged |
| zip member not named `*.pkl` | chosen by extension | blocked | flagged |
| unparseable byte before the payload | parse error was INFO | blocked | can't parse (a real loader also fails here) |

The honest part of this is the two cases I got **wrong at first** and corrected after checking picklescan's
actual output, not my assumptions:

* **`_posixsubprocess.fork_exec` — my bug, not picklescan's.** I first wrote that picklescan missed it. It does
  not: it reports one *Suspicious global*. sclab's cross-check counted only "Infected"/"Dangerous", so *sclab*
  read picklescan's result as clean. Fixed — "Suspicious globals" now counts as flagged, and a parse failure
  is now `INCONCLUSIVE` rather than `CLEAN` (three-state verdict; fail closed). Regression tests in
  `tests/test_crosscheck.py`.
* **unparseable prefix — not a real bypass.** `pickle.load` also fails on that byte before reaching the payload,
  so it is not something picklescan "misses"; it matters only for sclab's own fail-closed behaviour.
* **bz2-compressed pickle — a real gap in picklescan.** picklescan treats `.joblib`/`.dat` as pickles but only
  decompresses gzip, while `joblib.load` also handles bz2/lzma. So a bz2 pickle makes picklescan print a parse
  warning and exit 0, while `joblib.load` decompresses and deserializes it. Reproduced end-to-end with a harmless
  PoC (`joblib` 1.6.0, payload runs `echo`), in a single environment. Reported to picklescan as a private
  security advisory ([GHSA-cfxr-3rrf-6w5x](https://github.com/mmaitre314/picklescan/security/advisories/GHSA-cfxr-3rrf-6w5x),
  awaiting maintainer triage).

Also fixed: `pkg check` with a wrong `--db` path printed "0 hits" and exited 0, and a missing picklescan was
reported as "picklescan flagged it" instead of an engine error.

## Limits (read these)

* A static opcode scan is a filter, not proof. Constructs the simulator does not model can evade it, and an
  allowlisted callable can still be misused (e.g. `copyreg._reconstructor` calls a class that is itself checked,
  but its arguments are not). "No findings" means "no known-bad pattern". Pair with safetensors and an isolated environment.
* The allowlist is deliberately small, so pickles of ordinary application objects (e.g. scikit-learn models)
  will be HIGH until their imports are reviewed and passed with `--allow`.
* Only gzip, bz2 and xz compression are opened; other wrappers (e.g. joblib's legacy zlib format, protocol-0/1
  pickles with an unknown extension) are not detected by content.
* `image` was checked against real Trivy 0.77 output for three Debian-based images only, plus synthetic fixtures in the tests. The
  vLLM/SGLang numbers from the talk are not reproduced here (GPU images were not scanned).
* Cross-check currently covers pickle-bearing files with picklescan as the second engine; it does not cover `pkg check`.
* Name matching in `pkg check` does not look at versions; the OSV data is name-level for malicious packages.

## Development

```
PYTHONPATH=src python -m pytest
```
