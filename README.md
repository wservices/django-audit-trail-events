# django-audit-trail-events

Append-only, hash-chained **audit / auth / access event trail** for Django.
For any project that needs tamper-evident, GxP / FDA 21 CFR Part 11 style
audit records. Open source (MIT).

What you get:

- **Three append-only event streams** — `AuditEvent` (data changes with
  before/after snapshots and change lists), `AuthEvent` (sign-in/out,
  unauthorized access, …), `AccessEvent` (record view/download/export).
  Rows are immutable: `save()` on an existing row and `delete()` raise; a
  mistake is corrected by a compensating entry.
- **SHA-512 hash chains** per stream (`AuditEventChecksum`, …) with
  `manage.py generate_checksums` to seal and `manage.py verify_checksums`
  to detect tampering (exit 1 on a broken chain).
- **Automatic change tracking** via signals for any model you register.
- **Unified read API**: a Postgres view UNIONing the three streams + DRF
  read-only viewsets, CSV and PDF audit-trail export.
- **Admin**: read-only event browsers plus `EventVersionAdmin`, an
  event-backed per-object history / revert / recover mixin.
- **Middleware**: `RequestIDMiddleware` (assigns an id, returned as `X-Request-ID`) and
  `AuditRequestMiddleware` (thread-local request so signal handlers and
  `log_*` services attribute events without threading `request` through).
- **Honeypot** view logging scanning/credential-stuffing as
  `AuthEvent(SIGN_IN_TRAP)`.
- **Migration from `django-reversion`**: `manage.py migrate_reversion`
  converts historical `reversion.Version` rows into immutable `AuditEvent`
  records with preserved UUIDv7 timestamps, reconstructed diffs, secret
  redaction, and idempotent re-runs (`--dry-run`, `--model`, `--seal`).
- **Machine actors**: `log_audit` / `log_auth` / `log_access` accept
  `actor_label="token:…"` — stored in `user_name` when no authenticated user
  can be resolved (service-to-service call sites).

Plain Django naming throughout: the app label is `django_events`, tables are
`django_events_auditevent` etc. — no custom label or table overrides.

## Documentation

<https://django-audit-trail-events.readthedocs.io/>, or the files in
[docs](docs/index.md).

The project was called `django-events` before version 0.3.0. The Python module
is still `django_events`.

## Install

```bash
pip install "django-audit-trail-events @ git+https://github.com/wservices/django-audit-trail-events.git@v0.3.0"
```

Not `django-events` from PyPI: that is another project.

```python
INSTALLED_APPS += ["django_events"]

MIDDLEWARE = [
    "django_events.middleware.RequestIDMiddleware",  # first
    # ...
    "django.contrib.auth.middleware.AuthenticationMiddleware",
    "django_events.middleware.AuditRequestMiddleware",  # after authentication
]

EVENT_DB_ALIAS = "default"  # or a separate database, see the documentation
EVENT_TRACKED_MODELS = [
    "shop.Order",
    {"model": "shop.Certificate", "exclude": {"private_key"}},
]
```

Then run `python manage.py migrate`. PostgreSQL is required.

## Development / validation ritual

```bash
python3 -m venv .venv && .venv/bin/pip install -e .[dev]
./scripts/test.sh   # starts throwaway Postgres, runs checks + both suites, stops
```

or by hand:

```bash
./scripts/ci-postgres.sh start > pg.env && eval "$(cat pg.env)"
.venv/bin/python -m django check --settings=testproject.settings
.venv/bin/python -m django check --settings=testproject.settings_split
.venv/bin/python -m django test --settings=testproject.settings
.venv/bin/python -m django test django_events.test_router_isolation \
    --settings=testproject.settings_split
./scripts/ci-postgres.sh stop
```

## License

MIT, see [LICENSE](LICENSE).
