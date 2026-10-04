"""Harness settings that keep the production two-database split.

The production split in miniature: ``default`` and
``event`` are two real databases, ``event_migrate`` mirrors ``event``, and
routing is live — via ``TestSplitRouter``, which allows the event schema to
be built on either event alias while inheriting read/write routing
untouched (the production ``allow_migrate`` rules are asserted directly
against ``django_events.router.EventsDatabaseRouter`` in
``django_events/test_router_isolation.py``).

Run with::

    .venv/bin/python -m django test django_events.test_router_isolation \
        --settings=testproject.settings_split
"""
from .settings import *  # noqa: F401,F403

# Runtime event traffic goes to the dedicated database again.
EVENT_DB_ALIAS = "event"

# Real second database for the event app (replaces the single-DB mirror
# declared in settings.py).
DATABASES["event"] = env.db(  # noqa: F405
    "EVENT_DATABASE_URL",
    default="postgres://postgres@localhost:5432/django_events_event",
)
DATABASES["event_migrate"] = env.db(  # noqa: F405
    "EVENT_MIGRATE_DATABASE_URL",
    default="postgres://postgres@localhost:5432/django_events_event",
)
# event_migrate points at the same physical database as event (different role
# in production); mirroring keeps that true for the test databases.
DATABASES["event_migrate"]["TEST"] = {"MIRROR": "event"}

# Same runtime routing as production; only the DDL rule differs so the test
# runner can build the event schema (see testproject.test_router).
DATABASE_ROUTERS = ["testproject.test_router.TestSplitRouter"]
