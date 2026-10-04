"""Unit tests for ``django_events.services`` — the audit-log service functions.

The events DB stores immutable evidence rows.  Each ``log_*`` helper
must:

* Create a row with the right ``category`` (auto-created idempotently).
* Stamp ``user_id`` / ``user_login`` / ``user_name`` from the supplied
  user.
* Record impersonation context when present.
* Return the saved instance so callers can chain further updates.

These tests don't exercise the signal-driven tracking.
"""
from __future__ import annotations

from django.test import RequestFactory, TestCase

from django_events.models import AccessEvent, AuditEvent, AuthEvent, EventCategory
from django_events.services import log_access, log_audit, log_auth
from testproject.harness.factories import UserFactory


# Note: under ``testproject.settings`` the events DB collapses onto the
# default DB via ``EVENT_DB_ALIAS = "default"``, so these TestCases need
# only the default alias — no ``databases = {...}`` declaration required.


class LogAuditTests(TestCase):
    """``log_audit`` writes a CREATE/UPDATE/DELETE/LINK/UNLINK row."""


    def test_log_audit_creates_row_with_category(self):
        user = UserFactory()
        before = AuditEvent.objects.count()
        event = log_audit(
            action=AuditEvent.Action.CREATE,
            table_name="risk_risk",
            object_id="42",
            category_name="Risk",
            user=user,
            description="Created risk #42",
        )
        self.assertEqual(AuditEvent.objects.count(), before + 1)
        self.assertEqual(event.action, AuditEvent.Action.CREATE)
        self.assertEqual(event.table_name, "risk_risk")
        self.assertEqual(event.object_id, "42")
        self.assertEqual(event.category.name, "Risk")
        self.assertEqual(event.category.etype, EventCategory.EventType.AUDIT)

    def test_log_audit_dedupes_category(self):
        log_audit(
            action=AuditEvent.Action.CREATE,
            table_name="risk_risk",
            object_id="1",
            category_name="Risk",
        )
        log_audit(
            action=AuditEvent.Action.UPDATE,
            table_name="risk_risk",
            object_id="1",
            category_name="Risk",
        )
        cats = EventCategory.objects.filter(name="Risk")
        self.assertEqual(cats.count(), 1)

    def test_log_audit_stamps_user_identity(self):
        user = UserFactory(username="alice-audit", first_name="Alice", last_name="A")
        event = log_audit(
            action=AuditEvent.Action.UPDATE,
            table_name="capa_capa",
            object_id="9",
            category_name="CAPA",
            user=user,
        )
        self.assertEqual(event.user_id, user.id)
        self.assertEqual(event.user_login, "alice-audit")
        self.assertIn("Alice", event.user_name)


class LogAuthTests(TestCase):
    """``log_auth`` writes a SIGN_IN / SIGN_OUT / PASSWORD_CHANGED row."""


    def test_log_auth_creates_signin_row(self):
        user = UserFactory()
        rf = RequestFactory()
        request = rf.post("/api/auth/login/")
        request.META["REMOTE_ADDR"] = "10.0.0.5"
        request.META["HTTP_USER_AGENT"] = "TestAgent/1.0"

        event = log_auth(
            action=AuthEvent.Action.SIGN_IN,
            user=user,
            request=request,
        )
        self.assertEqual(event.action, AuthEvent.Action.SIGN_IN)
        self.assertEqual(event.user_id, user.id)
        self.assertEqual(event.category.etype, EventCategory.EventType.AUTH)
        # Description is auto-generated from action + user identity.
        self.assertIn("sign in", event.description.lower())

    def test_log_auth_without_user_still_records(self):
        """Honeypot / unauthorised events must record even without a user."""
        event = log_auth(action=AuthEvent.Action.SIGN_IN_TRAP)
        self.assertEqual(event.action, AuthEvent.Action.SIGN_IN_TRAP)
        self.assertIsNone(event.user_id)

    def test_log_auth_unauthorized_access(self):
        event = log_auth(action=AuthEvent.Action.UNAUTHORIZED_ACCESS)
        self.assertEqual(event.action, AuthEvent.Action.UNAUTHORIZED_ACCESS)


class LogAccessTests(TestCase):
    """``log_access`` writes a VIEW / DOWNLOAD / EXPORT row."""


    def test_log_access_creates_view_row(self):
        user = UserFactory()
        event = log_access(
            action=AccessEvent.Action.VIEW,
            table_name="document_document",
            object_id="docpk",
            category_name="Document",
            user=user,
        )
        self.assertEqual(event.action, AccessEvent.Action.VIEW)
        self.assertEqual(event.table_name, "document_document")
        self.assertEqual(event.category.etype, EventCategory.EventType.ACCESS)
        self.assertEqual(event.user_id, user.id)

    def test_log_access_download_recorded(self):
        user = UserFactory()
        event = log_access(
            action=AccessEvent.Action.DOWNLOAD,
            table_name="document_documentversion",
            object_id="v-1",
            category_name="Document",
            user=user,
        )
        self.assertEqual(event.action, AccessEvent.Action.DOWNLOAD)


class ActorLabelTests(TestCase):
    """``actor_label`` attributes machine actors (tokens, workers) when no
    authenticated user can be resolved — the pki/kyc call-site pattern."""

    def test_actor_label_lands_in_user_name_when_no_user(self):
        event = log_audit(
            action=AuditEvent.Action.UPDATE,
            table_name="pki_usercertificate",
            object_id="7",
            category_name="Certificate",
            actor_label="token:example-backend",
            description="Certificate revoked.",
        )
        self.assertIsNone(event.user_id)
        self.assertEqual(event.user_name, "token:example-backend")

    def test_actor_label_ignored_when_user_resolved(self):
        user = UserFactory(username="alice", first_name="Alice", last_name="A")
        event = log_audit(
            action=AuditEvent.Action.CREATE,
            table_name="risk_risk",
            object_id="1",
            category_name="Risk",
            user=user,
            actor_label="token:should-not-win",
        )
        self.assertEqual(event.user_id, user.id)
        self.assertIn("Alice", event.user_name)

    def test_actor_label_on_log_auth_and_log_access(self):
        auth = log_auth(
            action=AuthEvent.Action.UNAUTHORIZED_ACCESS,
            actor_label="token:ci",
        )
        self.assertEqual(auth.user_name, "token:ci")
        access = log_access(
            action=AccessEvent.Action.EXPORT,
            table_name="event",
            object_id="0",
            category_name="Access Control",
            actor_label="token:ci",
        )
        self.assertEqual(access.user_name, "token:ci")

    def test_no_actor_label_keeps_user_name_empty(self):
        event = log_auth(action=AuthEvent.Action.SIGN_IN_TRAP)
        self.assertEqual(event.user_name, "")
