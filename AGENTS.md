# AGENTS.md

How to work on this repository, for people and coding agents alike. Why each tool
and setting is there: [DECISIONS.md](DECISIONS.md).

## Set up, test, lint

```bash
python -m venv .venv && . .venv/bin/activate     # Python 3.12
pip install -e ".[dev]"                          # includes mypy, ruff and pre-commit
pre-commit install                               # hooks run before every commit
pytest -q                                        # unit tests; integration tests: see below
coverage run -m pytest -q && coverage report     # with coverage, as in CI
python -m scripts.results_report --check-readme  # the README figures match results/
pre-commit run --all-files                       # every hook, as CI runs them (venv active)
```

The integration tests need PostgreSQL, Redis and Keycloak: `pytest -m integration`, set up as in `tests/integration/README.md`. The mypy hook runs the `mypy` of the active environment, so activate `.venv` before committing.

## Rules for every change

- Every number in the README comes from a file in `results/`, written by the scripts in `scripts/` in CI. `python -m scripts.results_report --check-readme` checks them; never type a number by hand.
- Result files are written by the code. Never edit one by hand; run the code again.
- `mypy --strict` stays clean. A `# type: ignore` needs the error code and a reason.
- No dead code: no unused functions, arguments, settings or commented-out code.
- Write like a person: comments say why, not what. No section banners, no emoji, no docstrings that repeat the signature, no "robust", "seamless" or "leverage".
- A new dependency, tool, limit or threshold gets a short entry in DECISIONS.md: why, and which alternative was rejected.
- Commits are authored as `Zuhal Karadavut <94466074+zuhalsicim@users.noreply.github.com>`, with no co-author and no "generated with" lines.
