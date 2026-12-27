#!/usr/bin/env bash
# The django-audit-trail-events validation ritual: checks + full suite on the single-DB
# harness, then the router-isolation suite on the dual-DB harness.
# Requires: .venv (pip install -e .[dev]) and PostgreSQL server binaries.
set -euo pipefail

cd "$(dirname "$0")/.."
PY="${PYTHON:-.venv/bin/python}"

./scripts/ci-postgres.sh start > pg.env
trap './scripts/ci-postgres.sh stop >/dev/null 2>&1 || true; rm -f pg.env' EXIT
eval "$(cat pg.env)"

echo "== django check (single-DB harness)"
"$PY" -m django check --settings=testproject.settings

echo "== django check (split harness)"
"$PY" -m django check --settings=testproject.settings_split

echo "== full test suite (single-DB harness)"
"$PY" -m django test --settings=testproject.settings --verbosity=1

echo "== router isolation (split harness)"
"$PY" -m django test django_events.test_router_isolation \
    --settings=testproject.settings_split --verbosity=1

echo "ALL GREEN"
