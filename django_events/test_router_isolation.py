"""The audit trail really lives in its own database.

These run under ``testproject.settings_split``, which keeps
``EventsDatabaseRouter`` enabled — unlike the default harness settings,
which collapse both aliases onto ``default``.
"""
import unittest

from django.conf import settings
from django.contrib.auth import get_user_model
from django.db import connections
from django.test import TestCase, tag

from django_events.models import AuthEvent
from django_events.router import EventsDatabaseRouter
from django_events.services import log_auth

User = get_user_model()

# testproject.settings mirrors the event alias onto `default`, so there is no
# split to verify there; only testproject.settings_split gives these tests two
# real databases. The test ritual runs them as a separate step (scripts/test.sh).
SPLIT_SETTINGS = not settings.DATABASES["event"].get("TEST", {}).get("MIRROR")


@tag("router")
@unittest.skipUnless(
    SPLIT_SETTINGS,
    "run with --settings=testproject.settings_split (two real databases)",
)
class EventRoutingTests(TestCase):
    databases = {"default", "event", "event_migrate"}

    def test_settings_really_declare_two_databases(self):
        self.assertNotEqual(
            connections["default"].settings_dict["NAME"],
            connections["event"].settings_dict["NAME"],
            "this suite is pointless unless the aliases are distinct databases",
        )
        from django.db import router as django_router

        self.assertTrue(
            any(isinstance(r, EventsDatabaseRouter) for r in django_router.routers),
            "the production routing rules must be in force for this suite",
        )

    def test_event_rows_are_written_to_the_event_database(self):
        user = User.objects.create_user(username="routed", password="x")
        event = log_auth(action=AuthEvent.Action.SIGN_IN, user=user)

        self.assertTrue(
            AuthEvent.objects.using("event").filter(pk=event.pk).exists(),
            "the event landed somewhere other than the event database",
        )

    def test_event_tables_do_not_exist_in_the_default_database(self):
        tables = connections["default"].introspection.table_names()
        for table in ("django_events_authevent", "django_events_auditevent", "django_events_accessevent"):
            self.assertNotIn(
                table, tables,
                f"{table} was migrated into the primary database — the split is not real",
            )

    def test_event_tables_do_exist_in_the_event_database(self):
        tables = connections["event"].introspection.table_names()
        for table in ("django_events_authevent", "django_events_auditevent", "django_events_accessevent"):
            self.assertIn(table, tables)

    def test_router_sends_reads_and_writes_to_the_event_alias(self):
        router = EventsDatabaseRouter()
        self.assertEqual(router.db_for_read(AuthEvent), "event")
        self.assertEqual(router.db_for_write(AuthEvent), "event")
        self.assertEqual(router.db_for_read(User), None)

    def test_migrations_are_routed_to_the_owner_alias(self):
        router = EventsDatabaseRouter()
        self.assertTrue(router.allow_migrate("event_migrate", "django_events"))
        self.assertFalse(router.allow_migrate("event", "django_events"))
        self.assertFalse(router.allow_migrate("event", "catalog"))

    def test_cross_database_relations_are_refused(self):
        router = EventsDatabaseRouter()
        user = User(username="rel")
        event = AuthEvent(action=AuthEvent.Action.SIGN_IN)
        self.assertFalse(router.allow_relation(event, user))
        self.assertTrue(router.allow_relation(event, AuthEvent()))
