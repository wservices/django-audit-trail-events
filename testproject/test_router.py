"""Database router used by :mod:`testproject.settings_split`.

Production routes event *migrations* through the ``event_migrate`` alias
(owner role, full DDL) while the runtime alias has SELECT + INSERT only.
Django's test runner migrates the alias it creates, so under the production
router the test event database would end up with no schema at all.

This subclass therefore allows the event schema to be created on either
event alias, and changes nothing else.
"""
from django_events.router import EVENTS_APP_LABEL, _EVENTS_DB_ALIASES, EventsDatabaseRouter


class TestSplitRouter(EventsDatabaseRouter):
    def allow_migrate(self, db, app_label, model_name=None, **hints):
        if app_label == EVENTS_APP_LABEL:
            return db in _EVENTS_DB_ALIASES
        if db in _EVENTS_DB_ALIASES:
            return False
        return None
