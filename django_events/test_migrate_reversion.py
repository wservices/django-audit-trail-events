"""Tests for the migrate_reversion management command and int-PK user attribution."""
from __future__ import annotations

import json
from datetime import datetime, timezone
from types import SimpleNamespace

from django.contrib.auth import get_user_model
from django.contrib.auth.models import Group
from django.contrib.contenttypes.models import ContentType
from django.core.management import call_command
from django.test import TestCase

from django_events.management.commands.migrate_reversion import (
    migrate_versions,
    uuidv7_for_reversion,
)
from django_events.management.commands.verify_checksums import verify_stream
from django_events.models import AuditEvent
from django_events.services import log_audit
from testproject.harness.factories import UserFactory

User = get_user_model()


def _fake_version(
    *,
    pk: int,
    model,
    object_id: str,
    fields: dict,
    date_created: datetime,
    user=None,
    comment: str = "",
    raw_data: str | None = None,
):
    ct = ContentType.objects.get_for_model(model)
    payload = raw_data if raw_data is not None else json.dumps([
        {
            "model": f"{model._meta.app_label}.{model._meta.model_name}",
            "pk": object_id,
            "fields": fields,
        }
    ])
    revision = SimpleNamespace(date_created=date_created, user=user, comment=comment)
    return SimpleNamespace(
        pk=pk,
        content_type=ct,
        object_id=object_id,
        serialized_data=payload,
        revision=revision,
    )


class MigrateReversionTests(TestCase):
    databases = {"default", "event"}

    def setUp(self):
        self.user = UserFactory(username="reverter", first_name="Jane", last_name="Doe")
        self.t1 = datetime(2025, 1, 15, 10, 0, 0, tzinfo=timezone.utc)
        self.t2 = datetime(2025, 1, 16, 12, 30, 0, tzinfo=timezone.utc)

    def test_migrates_create_then_update_with_timestamps_diffs_and_redaction(self):
        v1 = _fake_version(
            pk=101,
            model=Group,
            object_id="42",
            fields={"name": "Support", "password": "top-secret-password", "api_secret": "leak"},
            date_created=self.t1,
            user=self.user,
            comment="Initial group creation",
        )
        v2 = _fake_version(
            pk=102,
            model=Group,
            object_id="42",
            fields={"name": "Support Tier 2", "password": "other-password", "custom_secret": "hide"},
            date_created=self.t2,
            user=SimpleNamespace(pk=7, username="intuser", get_full_name=lambda: "Int User"),
            comment="Renamed group",
        )

        counts = migrate_versions([v1, v2], extra_excluded={"custom_secret"})
        self.assertEqual(counts, {"migrated": 2, "skipped_existing": 0, "skipped_invalid": 0})

        ev1 = AuditEvent.objects.get(pk=uuidv7_for_reversion(self.t1, 101))
        ev2 = AuditEvent.objects.get(pk=uuidv7_for_reversion(self.t2, 102))

        self.assertEqual(ev1.action, AuditEvent.Action.CREATE)
        self.assertEqual(ev1.timestamp, self.t1)
        self.assertEqual(ev1.user_id, self.user.pk)
        self.assertEqual(ev1.user_login, "reverter")
        self.assertEqual(ev1.reason_custom_text, "Initial group creation")
        self.assertNotIn("password", ev1.object_after_change)
        self.assertNotIn("api_secret", ev1.object_after_change)
        self.assertNotIn("top-secret-password", ev1.description)

        self.assertEqual(ev2.action, AuditEvent.Action.UPDATE)
        self.assertEqual(ev2.timestamp, self.t2)
        self.assertIsNone(ev2.user_id)  # int PK handled gracefully
        self.assertEqual(ev2.user_login, "intuser")
        self.assertEqual(ev2.user_name, "Int User")
        self.assertEqual(ev2.object_before_change["name"], "Support")
        self.assertEqual(ev2.object_after_change["name"], "Support Tier 2")
        self.assertNotIn("custom_secret", ev2.object_after_change)
        self.assertIn(["~", "name", "Support", "Support Tier 2"], ev2.object_changes)
        self.assertLess(ev1.id, ev2.id)

        # Sealing migrated rows produces a valid SHA-512 hash chain
        call_command("generate_checksums", verbosity=0)
        result = verify_stream("audit")
        self.assertFalse(result.broken)
        self.assertEqual(result.unsealed, 0)

    def test_migration_is_idempotent_and_supports_dry_run_and_invalid_rows(self):
        v1 = _fake_version(
            pk=201,
            model=Group,
            object_id="99",
            fields={"name": "Ops"},
            date_created=self.t1,
            user=self.user,
        )
        v_bad = _fake_version(
            pk=202,
            model=Group,
            object_id="99",
            fields={},
            date_created=self.t2,
            raw_data="not-json",
        )

        dry = migrate_versions([v1, v_bad], dry_run=True)
        self.assertEqual(dry, {"migrated": 1, "skipped_existing": 0, "skipped_invalid": 1})
        self.assertFalse(AuditEvent.objects.filter(pk=uuidv7_for_reversion(self.t1, 201)).exists())

        first = migrate_versions([v1, v_bad])
        self.assertEqual(first, {"migrated": 1, "skipped_existing": 0, "skipped_invalid": 1})

        second = migrate_versions([v1, v_bad])
        self.assertEqual(second, {"migrated": 0, "skipped_existing": 1, "skipped_invalid": 1})

    def test_log_audit_accepts_integer_pk_user(self):
        int_user = SimpleNamespace(
            pk=42,
            username="classic-user",
            is_authenticated=True,
            get_full_name=lambda: "Classic User",
        )
        ev = log_audit(
            action=AuditEvent.Action.CREATE,
            table_name="sample",
            object_id="1",
            category_name="Sample",
            user=int_user,
            actor_label="should-not-win",
        )
        self.assertIsNone(ev.user_id)
        self.assertEqual(ev.user_login, "classic-user")
        self.assertEqual(ev.user_name, "Classic User")
