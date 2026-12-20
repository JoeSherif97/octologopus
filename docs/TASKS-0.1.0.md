# octologopus 0.1.0: Task Breakdown

Status: DRAFT for review. Derived from docs/PLAN.md (v2). No code is written until this breakdown is agreed.

## Rules for every task

- One task at a time. Each task ends with a verified result before the next starts (projerion rule 2).
- Each task says what to create, what to run, and what result to expect (projerion rule 9: evidence before fixes).
- Nothing is edited in the original corpus; tests run against copies (projerion rule 3).
- A test run that finds zero tests or zero corpus files is reported as a failure (projerion rule 7).

## Environment (Windows, PowerShell)

- Project folder: `E:\octologopus`
- Virtual environment: `python -m venv .venv`, then `.venv\Scripts\Activate.ps1`
- Install in editable mode: `pip install -e .`
- Tests: `python -m unittest discover -s tests -v`
- Python 3.9 or newer is required. Check with `python --version` before T0.

## Tasks

### T0. Repository skeleton

Create: `pyproject.toml`, `.gitignore`, `README.md`, `src\octologopus\__init__.py` (with `__version__ = "0.1.0.dev0"`), `tests\test_package.py` (one test: version is defined).

Verify: install succeeds; the one test passes.

Git: `git init`, first commit "T0: skeleton".

### T1. CLI entry point

Create: `src\octologopus\cli.py` with `main(argv=None)` that accepts a file path and `--version`. For now the file path prints `unknown` as a placeholder result so the wiring is testable.

Verify: `octologopus --version` prints the version; `octologopus some.txt` prints a placeholder line and exits with code 0; `octologopus` with no argument exits with code 2 and prints usage.

### T2. Result model

Create: `src\octologopus\result.py`: a `Result` object with `family`, `product`, `record`, `confidence`, `evidence`, `missing`, `warnings`. Defaults are `unknown`, `0.0`, and empty lists.

Verify: unit tests for defaults and for `to_dict()` output.

### T3. Sampler

Create: `src\octologopus\sampler.py`: reads the first, middle, and last N lines (or bytes for binary files), transparently decompresses `.gz`. Files smaller than the sample size are read in full and noted in `warnings`.

Verify: tests with a tiny text file, a larger generated text file, and a gzipped copy of the same file. The sampled content must match between the plain and gzipped versions.

### T4. Signature loader

Create: `src\octologopus\signatures.py`: loads YAML signature files from `src\octologopus\signatures\`, validates required keys (`id`, `family`, `product`, `checks`, `weight`), and rejects unknown check types with a clear error.

Adds dependency: PyYAML (accepted in PLAN decision 4).

Verify: a valid sample file loads; a file missing `weight` fails with an error that names the file and the entry.

### T4.1. Signature manifest

Purpose: detect any change to the signature files that did not go through review, such as an edited rule that makes one log type look like another.

Create: `src\octologopus\signatures\MANIFEST.sha256`, a plain-text list with one line per signature file in the format `<sha256>  <filename>`, the same format the standard `sha256sum` tool uses.

Create: `src\octologopus\manifest.py` with two functions:
- `verify_manifest(signature_dir)`: computes the SHA-256 of every signature file, compares it with the manifest, and raises an error that names the file if any hash differs, if a listed file is missing, or if a `.yaml` file exists that is not in the manifest.
- `write_manifest(signature_dir)`: regenerates the manifest. This is a deliberate developer step, run by hand after a rule change has been reviewed. It is never run automatically.

Behavior: the signature loader (T4) calls `verify_manifest` before it reads any rule. A failed check stops the run with a clear error and returns no result.

Verify, using a copy of the signature folder in a scratch location (never the original):
- an unchanged copy passes
- a copy with one byte changed in one rule fails and names that file
- a copy with an extra unlisted `.yaml` file fails
- a copy with a listed file deleted fails
- `write_manifest` on the edited copy makes the check pass again

Limit to document in the README: the manifest protects against accidental and casual edits. Anyone who can edit both the rules and the manifest can bypass it. Signing the manifest is a release concern for later.

Git: commit the manifest and its check with the T4 work, one commit per task.

### T5. Check types

Create: `src\octologopus\checks.py` with the five 0.1.0 check types: byte magic at an offset, regex on a line, header line present, required field-name set, delimiter structure.

Verify: one unit test per check type with a matching and a non-matching input.

### T6. Scoring and threshold

Create: `src\octologopus\detector.py` core: runs each signature against each sample, sums weighted matches, normalizes to 0 to 1, and picks the best candidate only if it clears the threshold (0.7, configurable). Otherwise returns `unknown` with a reason in `warnings`.

Verify: a fake signature set with known outcomes: one clear match returns the family; a weak match returns `unknown`; a tie returns `unknown`.

### T7. Windows EVTX family

Create: `src\octologopus\signatures\windows.yaml` with the magic signature (`ElfFile` at offset 0). Add a parser adapter that opens the file with python-evtx to confirm it reads as EVTX.

Adds dependency: python-evtx (accepted in PLAN decision 4; check its maintenance status on PyPI and GitHub before pinning a version).

Verify: a real EVTX file from the corpus returns family `windows`. A text file returns not-windows.

### T8. Linux syslog family

Create: `src\octologopus\signatures\linux.yaml`: syslog-style line pattern (timestamp, host, `process[pid]:` or `process:`) and a check that a majority of sampled lines match.

Verify: a corpus syslog file returns family `linux`. A Zeek file and an EVTX file do not.

### T9. Zeek TSV family

Create: `src\octologopus\signatures\network.yaml`: header lines starting with `#separator`, `#fields`, and `#types`.

Verify: a corpus Zeek file returns family `network`. A syslog file does not.

### T10. Edge cases

Verify each with a test:
- empty file: returns `unknown` and a warning
- file too small to sample: family still detected where possible, with a warning
- `.gz` input: same result as plain input
- mixed content (for example, half syslog, half Zeek): returns `unknown` with a warning about mixed formats

### T11. Corpus fetch

Create: `tests\fetch_corpus.py` that downloads the public samples listed in `tests\corpus\SOURCES.md` into `tests\corpus\` and verifies each checksum. Downloaded files are ignored by git (already in `.gitignore`).

Create: `tests\corpus\SOURCES.md` with URL, license, checksum, and label for every sample.

Verify: a second run skips files already present with the correct checksum. A bad checksum is reported as an error.

### T12. Test harness

Create: `tests\test_corpus.py`: walks `tests\corpus\`, takes the expected family from the folder path (for example `windows\evtx\` means `windows`), runs the detector, and compares. Prints accuracy and sample counts per label.

Verify: the harness fails when zero corpus files are found (projerion rule 7). A deliberately mislabeled copy in a scratch folder is reported as a mismatch.

### T13. 0.1.0 acceptance

Run the full suite and the corpus harness. Check each acceptance criterion from PLAN section 8:
- correct family for every labeled file in EVTX, Linux syslog/auth, and Zeek
- zero confident wrong answers
- `unknown` returned with a reason where detection is not possible

Update `README.md` with usage and known limitations. Tag `v0.1.0` in git.

## Open points before T0

1. Confirm the Python version on your machine (`python --version`).
2. Confirm that you are happy with the task order above.
3. Choose a license file (the earlier `pyproject.toml` declared MIT, but no LICENSE file was added). This can be done at T13.

Once you confirm, we start with T0 and I will give you the full contents of each file in chat.
