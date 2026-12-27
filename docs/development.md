# Development

The tests need the PostgreSQL server programs. They start a temporary server
and stop it at the end.

```bash
python3 -m venv .venv
.venv/bin/pip install -e .[dev]
./scripts/test.sh
```

That checks the settings and runs all tests with one database, then the tests
of the router with two.

To build this documentation:

```bash
.venv/bin/pip install -r docs/requirements.txt
.venv/bin/sphinx-build -W docs docs/_build
```

## Rules

- Events stay append-only, and the checksums keep revealing changes.
- No secrets and no personal content in events.
- App label and tables keep the names Django gives them.
- New arguments are optional, as other projects call the functions.
- Parts for a certain project don't belong here. Integrations are optional
  imports.
