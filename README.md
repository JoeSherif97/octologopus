# octologopus

Identify what a log file is: its family (X), product or channel (Y), and record type (Z).

Status: early development, version 0.1.0.dev0. Scope and milestones are in `docs/PLAN.md`.

## Development

    python -m venv .venv
    .venv\Scripts\Activate.ps1
    pip install -e .
    python -m unittest discover -s tests -v