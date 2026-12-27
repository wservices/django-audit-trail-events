"""Security regression tests for django-audit-trail-events."""
from __future__ import annotations

import uuid

from django.contrib.admin.sites import AdminSite
from django.contrib.auth import get_user_model
from django.contrib.auth.models import Group, Permission
from django.core.exceptions import PermissionDenied
from django.http import Http404, HttpResponse
from django.test import RequestFactory, TestCase, override_settings
from rest_framework.test import APIClient

from django_events.csv_export import _sanitize_csv_cell, render_events_csv
from django_events.honeypot import honeypot_view
from django_events.middleware import RequestIDMiddleware, client_ip, sanitize_path
from django_events.models import AccessEvent, AuditEvent, AuthEvent, Event
from django_events.pdf_export import render_events_pdf
from django_events.services import log_audit, log_auth
from django_events.version_admin import EventVersionAdmin
from django_events.views import viewable_event_types
from django_events.widget_loaders import load_recent_audit_events
from rest_framework.exceptions import PermissionDenied as DRFPermissionDenied
from testproject.harness.factories import UserFactory

User = get_user_model()


class PermissionAndAPISecurityTests(TestCase):
    def setUp(self):
        self.user = UserFactory(username="viewer")
        self.other = UserFactory(username="other")
        log_audit(
            action=AuditEvent.Action.CREATE,
            table_name="sample",
            object_id="1",
            category_name="Sample",
            user=self.other,
            description="other user event",
        )

    def test_viewable_event_types_uses_django_events_app_label(self):
        self.assertEqual(viewable_event_types(self.user), [])
        perm = Permission.objects.get(
            content_type__app_label="django_events",
            codename="view_auditevent",
        )
        self.user.user_permissions.add(perm)
        self.user = User.objects.get(pk=self.user.pk)
        self.assertEqual(viewable_event_types(self.user), ["audit"])

        # Widget loader also respects django_events.view_auditevent
        res = load_recent_audit_events(self.user, None, {"limit": 5})
        self.assertGreaterEqual(res["count"], 1)

        with self.assertRaises(DRFPermissionDenied):
            load_recent_audit_events(self.other, None, {"limit": 5})

    def test_invalid_query_params_return_400_not_500(self):
        client = APIClient()
        client.force_authenticate(user=self.user)
        for query in (
            "?date_from=not-a-date",
            "?date_to=9999-99-99",
            "?category=abc",
            "?action=abc",
            "?project_id=not-a-uuid",
            "?event_type=invalid",
        ):
            resp = client.get(f"/api/event/events/{query}")
            self.assertEqual(resp.status_code, 400, f"expected 400 for {query}, got {resp.status_code}")

    def test_export_logs_access_event_and_sanitizes_csv_and_pdf(self):
        log_audit(
            action=AuditEvent.Action.CREATE,
            table_name="sample",
            object_id="2",
            category_name="Sample",
            user=self.user,
            description="=CMD|' /C calc'!A0",
        )
        client = APIClient()
        client.force_authenticate(user=self.user)

        before_access = AccessEvent.objects.filter(action=AccessEvent.Action.EXPORT).count()
        csv_resp = client.get("/api/event/events/export-csv/")
        self.assertEqual(csv_resp.status_code, 200)
        body = csv_resp.content.decode("utf-8")
        self.assertIn("'=CMD|", body)
        self.assertEqual(
            AccessEvent.objects.filter(action=AccessEvent.Action.EXPORT).count(),
            before_access + 1,
        )

        pdf_resp = client.get("/api/event/events/export-pdf/")
        self.assertEqual(pdf_resp.status_code, 200)
        self.assertTrue(pdf_resp.content.startswith(b"%PDF"))

    def test_csv_formula_injection_sanitizer(self):
        ev = log_audit(
            action=AuditEvent.Action.CREATE,
            table_name="sample",
            object_id="3",
            category_name="Sample",
            user=self.user,
            description="+1+1",
            reason_custom_text="@SUM(A1:A2)",
        )
        row = Event.objects.get(pk=ev.pk)
        csv_text = render_events_csv([row], category_map={ev.category_id: "Sample"}, project_map={})
        self.assertIn("'+1+1", csv_text)
        self.assertIn("'@SUM(A1:A2)", csv_text)

    def test_csv_formula_variants(self):
        for text in (
            "=1+1", " =1", "\n=1", "\r=1", "\t=1", "\u00a0=1", "\ufeff=1", "\x00=1",
            "\uff1d1+1", "\uff0b1", "\uff0d1+1", "\uff20SUM(A1)", "-1+cmd",
        ):
            with self.subTest(text=text):
                self.assertEqual(_sanitize_csv_cell(text), "'" + text)
        for text in ("", " ", "-42", "-3.14", "plain = text", "user@example.com", "a\n=1"):
            with self.subTest(text=text):
                self.assertEqual(_sanitize_csv_cell(text), text)

    def test_pdf_escapes_uuid_and_html(self):
        ev = log_audit(
            action=AuditEvent.Action.CREATE,
            table_name="sample",
            object_id="4",
            category_name="Sample",
            user=self.user,
            description="<script>alert(1)</script>",
        )
        row = Event.objects.get(pk=ev.pk)
        pdf_bytes = render_events_pdf([row], filters={}, category_map={ev.category_id: "Sample"}, project_map={})
        self.assertTrue(pdf_bytes.startswith(b"%PDF"))


class MiddlewareAndHoneypotSecurityTests(TestCase):
    def test_request_id_middleware_ignores_invalid_header(self):
        rf = RequestFactory()
        req = rf.get("/", HTTP_X_REQUEST_ID="not-a-valid-uuid")
        mw = RequestIDMiddleware(lambda r: HttpResponse("ok"))
        resp = mw(req)
        self.assertEqual(resp.status_code, 200)
        uuid.UUID(resp["X-Request-ID"])  # valid UUID generated

    def test_request_id_is_not_the_clients_choice(self):
        chosen = "11111111-2222-4333-8444-555555555555"
        mw = RequestIDMiddleware(lambda r: HttpResponse("ok"))

        def request_id():
            return mw(RequestFactory().get("/", HTTP_X_REQUEST_ID=chosen))["X-Request-ID"]

        self.assertNotEqual(request_id(), chosen)
        with override_settings(EVENT_TRUST_REQUEST_ID=True):
            self.assertEqual(request_id(), chosen)

    def test_client_ip_ignores_xff_unless_trusted(self):
        rf = RequestFactory()
        req = rf.get("/", REMOTE_ADDR="192.0.2.10", HTTP_X_FORWARDED_FOR="198.51.100.9")
        self.assertEqual(client_ip(req), "192.0.2.10")
        with override_settings(EVENT_TRUST_PROXY_HEADERS=True):
            self.assertEqual(client_ip(req), "198.51.100.9")

    def test_client_ip_is_not_one_the_client_sent(self):
        """The proxy appends the real address; the client's own entries precede it."""

        def recorded(forwarded, **settings):
            headers = {"HTTP_X_FORWARDED_FOR": forwarded, "HTTP_X_REAL_IP": "203.0.113.5"}
            req = RequestFactory().get("/", REMOTE_ADDR="127.0.0.1", **headers)
            with override_settings(EVENT_TRUST_PROXY_HEADERS=True, **settings):
                return client_ip(req)

        self.assertEqual(recorded("127.0.0.1, 203.0.113.9"), "203.0.113.9")
        self.assertEqual(recorded("not an address, 2001:db8::1, unix:"), "2001:db8::1")
        # Behind a CDN that appends the client, too
        chain = "127.0.0.1, 203.0.113.9, 192.0.2.7"
        self.assertEqual(recorded(chain), "192.0.2.7")
        self.assertEqual(recorded(chain, EVENT_TRUSTED_PROXY_COUNT=2), "203.0.113.9")
        self.assertEqual(recorded("203.0.113.9", EVENT_TRUSTED_PROXY_COUNT=2), "203.0.113.9")
        # Nothing usable in it
        self.assertEqual(recorded("unix:, <script>"), "203.0.113.5")

    def test_sanitize_path_redacts_sensitive_query_params(self):
        cleaned = sanitize_path("/reset/?token=supersecret&otp=123456&page=2")
        self.assertIn("token=REDACTED", cleaned)
        self.assertIn("otp=REDACTED", cleaned)
        self.assertIn("page=2", cleaned)
        self.assertNotIn("supersecret", cleaned)
        self.assertNotIn("123456", cleaned)

    def test_honeypot_truncates_username_and_sanitizes_path(self):
        rf = RequestFactory()
        req = rf.post("/wp-login.php?token=leakme", {"username": "a" * 500 + "\nINJECT"})
        resp = honeypot_view(req)
        self.assertEqual(resp.status_code, 401)
        ev = AuthEvent.objects.filter(action=AuthEvent.Action.SIGN_IN_TRAP).order_by("-id").first()
        self.assertIsNotNone(ev)
        self.assertNotIn("leakme", ev.description)
        self.assertNotIn("\n", ev.description)
        self.assertLess(len(ev.description), 300)

    def test_nullable_uuid_fields_default_to_none(self):
        ev = log_auth(action=AuthEvent.Action.SIGN_IN_TRAP)
        self.assertIsNone(ev.user_id)
        self.assertIsNone(ev.impersonator_id)
        audit = log_audit(
            action=AuditEvent.Action.CREATE,
            table_name="t",
            object_id="1",
            category_name="T",
        )
        self.assertIsNone(audit.project_id)


class EventVersionAdminSecurityTests(TestCase):
    def setUp(self):
        from django.contrib import admin

        self.site = AdminSite()

        class _GroupAdmin(EventVersionAdmin, admin.ModelAdmin):
            pass

        self.model_admin = _GroupAdmin(Group, self.site)
        self.rf = RequestFactory()
        self.no_perm_staff = UserFactory(username="noperm", is_staff=True)
        self.group_staff = UserFactory(username="groupmgr", is_staff=True)
        for codename in ("view_group", "add_group", "change_group"):
            self.group_staff.user_permissions.add(
                Permission.objects.get(content_type__app_label="auth", codename=codename)
            )
        self.group_staff = User.objects.get(pk=self.group_staff.pk)
        self.group = Group.objects.create(name="Editors")
        self.other_table_event = log_audit(
            action=AuditEvent.Action.DELETE,
            table_name="secret_table",
            object_id="999",
            category_name="Secret",
            object_before_change={"name": "top-secret"},
        )

    def test_event_detail_denies_staff_without_model_perm(self):
        group_event = AuditEvent.objects.filter(
            table_name=Group._meta.db_table,
            object_id=str(self.group.pk),
        ).first()
        req = self.rf.get("/")
        req.user = self.no_perm_staff
        with self.assertRaises(PermissionDenied):
            self.model_admin.event_detail_view(req, str(self.group.pk), str(group_event.id))

    def test_event_detail_blocks_cross_table_idor(self):
        req = self.rf.get("/")
        req.user = self.group_staff
        with self.assertRaises(Http404):
            self.model_admin.event_detail_view(req, str(self.group.pk), str(self.other_table_event.id))

    def test_revert_blocks_cross_table_idor_and_invalid_target(self):
        req = self.rf.get("/")
        req.user = self.group_staff
        with self.assertRaises(Http404):
            self.model_admin.revert_view(req, str(self.group.pk), str(self.other_table_event.id), target="before")
        with self.assertRaises(Http404):
            self.model_admin.revert_view(req, str(self.group.pk), str(self.other_table_event.id), target="bogus")

    def test_recover_form_blocks_cross_table_idor(self):
        req = self.rf.get("/")
        req.user = self.group_staff
        with self.assertRaises(Http404):
            self.model_admin.recover_form_view(req, str(self.other_table_event.id))
