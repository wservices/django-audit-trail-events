"""Database router for the events app.

Routes all events models to the 'event' database alias, keeping them
completely isolated from the default (primary) database.
"""
from __future__ import annotations

EVENTS_APP_LABEL = "django_events"
EVENTS_DB_ALIAS = "event"
EVENTS_MIGRATE_DB_ALIAS = "event_migrate"
_EVENTS_DB_ALIASES = {EVENTS_DB_ALIAS, EVENTS_MIGRATE_DB_ALIAS}


class EventsDatabaseRouter:
    """Route all events models to the dedicated events database.

    Runtime reads/writes go through the ``events`` alias (restricted role:
    SELECT + INSERT only). Migrations are routed to the ``events_migrate``
    alias, which points at the same physical database but uses an owner role
    with full DDL privileges.
    """

    def db_for_read(self, model, **hints):
        if model._meta.app_label == EVENTS_APP_LABEL:
            return EVENTS_DB_ALIAS
        return None

    def db_for_write(self, model, **hints):
        if model._meta.app_label == EVENTS_APP_LABEL:
            return EVENTS_DB_ALIAS
        return None

    def allow_relation(self, obj1, obj2, **hints):
        # Allow relations between events models
        if (
            obj1._meta.app_label == EVENTS_APP_LABEL
            and obj2._meta.app_label == EVENTS_APP_LABEL
        ):
            return True
        # Disallow cross-database relations
        if (
            obj1._meta.app_label == EVENTS_APP_LABEL
            or obj2._meta.app_label == EVENTS_APP_LABEL
        ):
            return False
        return None

    def allow_migrate(self, db, app_label, model_name=None, **hints):
        if app_label == EVENTS_APP_LABEL:
            return db == EVENTS_MIGRATE_DB_ALIAS
        # Don't let other apps migrate on either events alias
        if db in _EVENTS_DB_ALIASES:
            return False
        return None
