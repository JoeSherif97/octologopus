# octologopus

Identify what a log file is: its family (Windows, Linux, network), its product or channel, and its record type. Version 0.1.0.

## What 0.1.0 detects

- **Windows EVTX**: binary event logs, identified by their file signature.
- **Linux syslog and auth logs**: syslog-style text, including sshd and sudo lines.
- **Zeek TSV logs**: identified from their header block and core `conn.log` fields.

Detection is at family level. Product names such as `syslog` or `zeek` are reported, but they are not yet verified beyond the family.

## Install (Windows PowerShell)

    python -m venv .venv
    .venv\Scripts\Activate.ps1
    pip install -e .

## Usage

    octologopus path\to\file.log
    octologopus --json path\to\file.log
    octologopus -v path\to\file.log

Text output looks like this:

    family=linux product=syslog record=unknown confidence=1.00 file=...

Exit codes: `0` success, `1` file cannot be read, `2` usage error, `3` signature rules or manifest failed the check.

## How it decides

Each file is sampled at its start, middle, and end, 4096 bytes each. Files of 12 KB or less are read in full. Gzipped files are read transparently.

Each signature is a set of checks. A check counts as matched if it matches in any sample. A candidate's confidence is the weighted share of its matched checks. The best candidate is reported only if its confidence is at least 0.70 and it does not tie with another candidate. Otherwise the result is `unknown`, with the reason in the warnings.

If another family's rules reach 0.50 resemblance, the result includes a `mixed formats` warning.

## Scope and limitations

- **Family level only.** Product labels beyond the family are informational. Separating Sysmon, Security, and PowerShell, and separating auth logs from generic syslog, is 0.2.0 work.
- **EVTX detection reads the file signature only.** It does not parse records yet. The `python-evtx` dependency from the plan is not used in 0.1.0.
- **Network coverage is Zeek only.** Firewall CEF, key-value logs, and Suricata JSON are 0.2.0 work.
- **No labeled Windows product samples yet.** The corpus has no Sysmon, Security, or PowerShell samples. Those labels are planned for 0.2.0.
- **The corpus is small.** It has 13 files: 10 EVTX, 1 Linux syslog, 1 Linux auth, and 1 Zeek. The loghub samples are 2,000 lines each.
- **The mixed-format threshold of 0.50 is untuned.** It has not been measured on real files. Tuning is planned as a post-0.1.0 task and will be recorded in this README when done.
- **The XML export rule is verified on a lab export only.** It is not in the public corpus.
- **The manifest protects against accidental or unreviewed edits.** It does not protect against someone who can edit both the rules and the manifest.
- **Files only.** There is no pcap support, no live streams, and no stdin.

## Corpus and licenses

Samples are downloaded on demand and are never committed:

    python tests\fetch_corpus.py

Each source, its license, and its checksum is listed in `tests\corpus\SOURCES.md`. Sample files are used for testing only and are not redistributed.

## Development

Run the test suite:

    python -m unittest discover -s tests -v

To run the real-sample tests, set these variables to the sample paths first, then run the suite again: `OCTOLOGOPUS_EVTX_SAMPLE`, `OCTOLOGOPUS_SYSLOG_SAMPLE`, `OCTOLOGOPUS_ZEEK_SAMPLE`, `OCTOLOGOPUS_XML_SAMPLE`, and `OCTOLOGOPUS_RUN_CORPUS=1` for the corpus tests.

The corpus report shows per-label results:

    python tests\corpus_report.py

## Roadmap

- **0.2.0:** product depth. Sysmon, Security, and PowerShell on Windows; auth versus syslog on Linux; firewall and Suricata on network.
- **0.3.0 and later:** record depth, such as Sysmon event IDs and Zeek record types.
- **1.0.0:** stable baseline and product detection across the corpus.

See `docs/PLAN.md` for the full design.

## License

MIT. See `LICENSE`.