# django-events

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

## Install

```bash
pip install "django-events @ git+https://github.com/wservices/django-events.git@v0.1.0"
```

Public repo (MIT) — until it lands on PyPI, install straight from the git
tag.

## Configure

Minimal (single database):

```python
INSTALLED_APPS += ["django_events"]

MIDDLEWARE = [
    "django_events.middleware.RequestIDMiddleware",   # first
    # …
    "django.contrib.auth.middleware.AuthenticationMiddleware",
    "django_events.middleware.AuditRequestMiddleware", # after auth
    # …
]

EVENT_DB_ALIAS = "default"   # collapse onto the primary database

# Optional: logical database label written into the db_name field of rows.
EVENT_DB_NAME = "myproject"

# Optional: honor X-Forwarded-For / X-Real-IP when behind a trusted reverse proxy
# (defaults to False, using REMOTE_ADDR so callers cannot spoof audit IPs).
EVENT_TRUST_PROXY_HEADERS = False
# How many proxies append an address to X-Forwarded-For (default 1). The client's
# address is counted from the right, as the client can send entries of its own.
EVENT_TRUSTED_PROXY_COUNT = 1

# Optional: take the request id from X-Request-ID. Only when a proxy in front
# overwrites that header; otherwise the client chooses the id in the audit trail.
EVENT_TRUST_REQUEST_ID = False

# Optional: generate_checksums leaves the events of the last seconds to its next
# run, as an older one may still be on its way into the database.
EVENT_SEAL_DELAY = 60

# Optional: automatic audit tracking for your models.
EVENT_TRACKED_MODELS = [
    "myapp.Order",                       # plain registration
    {"model": "myapp.Certificate",       # with options:
     "category": "Certificate",          #   EventCategory name
     "exclude": {"private_key"},         #   never snapshot these fields
     "m2m": False},                      #   also track auto M2M throughs
]

# DRF (optional): log 401/403 as AuthEvent(UNAUTHORIZED_ACCESS)
REST_FRAMEWORK["EXCEPTION_HANDLER"] = "django_events.exception_handler.audit_exception_handler"

# URLs (optional): read-only event API
#   path("api/event/", include("django_events.urls"))
```

Dedicated database (hardened pattern — runtime role with SELECT+INSERT
only, DDL through an owner alias):

```python
DATABASES = {
    "default": …,
    "event":         env.db("EVENT_DATABASE_URL"),
    "event_migrate": env.db("EVENT_MIGRATE_DATABASE_URL"),  # same physical DB
}
DATABASE_ROUTERS = ["django_events.router.EventsDatabaseRouter"]
EVENT_DB_ALIAS = "event"   # the default; may be omitted
```

Then `python manage.py migrate` (the migration includes a Postgres view —
**SQLite is not supported**).

## Using the services

```python
from django_events.services import log_audit, log_auth, log_access
from django_events.models import AuditEvent

log_audit(
    action=AuditEvent.Action.UPDATE,
    table_name="myapp_certificate",
    object_id=cert.pk,
    category_name="Certificate",
    description="Certificate revoked.",
    actor_label="token:example-backend",  # when no user can be resolved
    request=request,                      # optional — picks X-Request-ID up
)
```

Model tracking (`register_all()` runs at app ready): the user model and
`auth.Group` are always tracked; django-guardian's object-permission models
are tracked when guardian is installed; everything else comes from
`EVENT_TRACKED_MODELS`.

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

MIT — see [LICENSE](LICENSE). Copyright (c) 2026 django-events contributors.
