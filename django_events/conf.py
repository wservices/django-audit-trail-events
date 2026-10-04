"""Package configuration helpers.

``EVENT_DB_ALIAS`` is the database alias every event read/write goes
through. Production consumers run a dedicated, router-isolated database
("event", SELECT+INSERT for the runtime role); single-database consumers
set ``EVENT_DB_ALIAS = "default"`` to collapse onto their primary one.
Read at call time so ``override_settings`` and per-process settings both
work.
"""
from __future__ import annotations

from django.conf import settings


def event_db() -> str:
    """The database alias events are read from / written to."""
    return getattr(settings, "EVENT_DB_ALIAS", "event")


def event_db_name() -> str:
    """Logical database label written into the ``db_name`` field of rows."""
    return getattr(settings, "EVENT_DB_NAME", "")


def tracked_models() -> list:
    """The consumer's audit-tracking registry (see README).

    Each entry is a model label string (``"app_label.ModelName"``) or a
    dict with keys ``model`` (label), ``category`` (optional EventCategory
    name), ``exclude`` (optional iterable of field names) and ``m2m``
    (optional bool — also track auto-created M2M through tables).
    """
    return getattr(settings, "EVENT_TRACKED_MODELS", [])
