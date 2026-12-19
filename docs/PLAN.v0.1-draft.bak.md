# logtopus: Project Plan

Status: DRAFT for review. No implementation until this plan is agreed.

## 1. Purpose

logtopus identifies the format of log files: the family (X), the product or channel (Y), and the specific record type (Z). It is a personal side project for SOC and DFIR work, built to answer "what is this file?" quickly and explain why.

Name: logtopus (understand logs faster than syllabus). Before any public release, check PyPI and GitHub for name collisions.

## 2. Version scheme

Format: X.Y.Z

| Part | Meaning | Example |
|------|---------|---------|
| X | Baseline: family (windows, linux, network, web) | windows |
| Y | Depth: product or channel within the family | sysmon, security, powershell |
| Z | Specificity: exact record type or event ID coverage | Sysmon Event ID 1 |

Pre-1.0 releases use 0.x.y. Z-level coverage grows by adding fingerprints in data, not code, so Z releases are mostly content.

## 3. Scope

### In scope for 0.1.0 (files only)

- Windows: EVTX files (binary) and EVTX exported as XML.
- Linux: syslog-style text, including auth logs.
- Network: Zeek TSV logs (detected via the `#fields` / `#separator` header).
- Compressed input: `.gz` files, handled transparently.

### Out of scope for 0.1.0

- pcap and other capture formats (later version; they are captures, not logs).
- Live streams and stdin tailing.
- Web server logs (planned for 0.2.x or later, since they are the next family).
- A GUI. The CLI is the core; a GUI can wrap it later.

## 4. Language and form

- Python 3, CLI-first.
- Packaged so the core logic is importable, which makes a later GUI wrapper straightforward.

## 5. Architecture

```
logtopus/
  cli.py          argument parsing, output formatting
  sampler.py      reads start/middle/end samples, handles .gz
  detector.py     scores signatures against samples, produces the result
  signatures/     fingerprint definitions (data, not code)
    windows.yaml
    linux.yaml
    network.yaml
  parsers/        thin readers (EVTX via python-evtx, text lines, TSV)
  result.py       result model: family, product, record, confidence, evidence, missing
tests/
  corpus/         labeled sample files, organized by family/product
  test_*.py       harness comparing detector output to folder labels
```

### Detection flow

1. Open the file (transparently decompress `.gz`).
2. Sample from the start, middle, and end. Skip the file if it is too small to sample meaningfully, and say so in the output.
3. Apply signatures to each sample. Each signature has required and optional checks.
4. Aggregate scores per candidate across samples.
5. Pick the best candidate if it clears a threshold. Otherwise return `unknown` with the reason.

### Result shape

Every result includes:

- `family`, `product`, `record` (any may be `unknown`)
- `confidence`: a number from 0 to 1, with the method described in the docs
- `evidence`: which signatures matched and on which samples
- `missing`: expected fields that were absent
- `warnings`: sampling limits, truncation, mixed formats

## 6. Signature design

- Signatures are YAML, one file per family.
- Each entry defines: name, family, product, optional record, required checks, optional checks, and weight.
- Check types for 0.1.0: byte magic, regex on a line, presence of a header line, field name set, delimiter structure.
- Adding a fingerprint never requires changing detector code.

Example entry (illustrative, not final):

```yaml
- id: windows.evtx.magic
  family: windows
  product: evtx
  checks:
    - type: magic
      offset: 0
      value: "ElfFile"
  weight: 1.0
```

## 7. Test corpus and ground truth

### Sources (to verify before use)

- sbousseaden/EVTX-ATTACK-SAMPLES (Windows EVTX, attack simulations)
- Yamato-Security/hayabusa-sample-evtx (large EVTX collection)
- logpai/loghub (labeled Linux syslog and other families)
- Zeek documentation and sample logs (network)

### Known gap

Sysmon samples cannot be generated in a lab for this project, so Sysmon coverage depends on public datasets. This is the main limitation: Sysmon-specific fingerprints may be tested on fewer files than the other families. The plan accounts for this by recording the number of samples per label in the test output, so the gap stays visible.

Each corpus file must have a known label from its folder path, and the detector's answer is compared against it. Licenses of any imported sample files must be checked and recorded in `corpus/SOURCES.md`.

### Corpus layout

```
tests/corpus/
  windows/evtx/            (generic EVTX)
  windows/sysmon/
  windows/security/
  windows/powershell/
  linux/syslog/
  linux/auth/
  network/zeek/
  SOURCES.md
```

### Test rules (from projerion)

- A run that finds zero corpus files fails. It does not pass.
- Test against copies of the corpus, never by modifying the originals.
- Report per-label sample counts alongside accuracy.

## 8. Milestones and acceptance criteria

### 0.1.0: Baseline on files

- Detects family for EVTX, Linux syslog/auth, and Zeek TSV.
- Returns `unknown` with a reason when it cannot decide.
- CLI: `logtopus <file>` prints the result; `--json` for machine output.
- Acceptance: on the test corpus, correct family for every labeled file in the three families, and zero false confident answers (a wrong family with confidence above the threshold).

### 0.2.0: Product depth (Y)

- Windows: separate Sysmon, Security, and PowerShell Operational.
- Linux: separate auth/secure logs from generic syslog.
- Network: separate Zeek from firewall CEF/key-value and Suricata JSON.
- Acceptance: correct product for every labeled file in the corpus, with the per-label sample counts reported.

### 0.3.0 and later: Record depth (Z)

- Sysmon event-ID fingerprints first, since they are the most useful for daily work.
- Then Security event IDs, PowerShell script block logging, and Zeek record types.
- Each release adds fingerprints and corpus samples for the records it covers.

### 1.0.0

- Baseline and product detection stable across the corpus.
- Documented fingerprints, known limitations, and a documented confidence method.

## 9. Decisions made

| # | Decision | Reason |
|---|----------|--------|
| D1 | CLI-first in Python | Fits the workflow; GUI can wrap the core later |
| D2 | Public datasets only, no lab generation | Cannot generate events locally |
| D3 | Name: logtopus | Owner's choice |
| D4 | 0.1.0 covers EVTX, Linux syslog/auth, Zeek | Owner's choice |
| D5 | Signatures stored as data | Keeps Z-level growth out of the code |
| D6 | "unknown" is a valid answer | Confidently wrong results are worse than honest ones |

## 10. Open items for review

1. Confidence method: is a simple weighted match score enough for 0.1.0, or do you want a more formal approach?
2. Threshold for a confident answer: a starting value to be tuned on the corpus. Propose 0.7 to start.
3. License policy for imported samples: keep samples in the repo, or only reference them and download on demand?
4. Python version and dependency policy (minimal dependencies, or accept python-evtx and PyYAML as the only runtime dependencies?).

## 11. Next step

After review and answers to section 10, the next document will be the 0.1.0 task breakdown, with each task small enough to test on its own, in the order the project rules require (one change at a time, verified before the next).
