"""Regression tests for the findings of the audit of version 0.2.2."""
import csv
import io

from django.contrib import admin
from django.contrib.auth import get_user_model
from django.contrib.auth.models import Group, Permission
from django.contrib.messages.storage.fallback import FallbackStorage
from django.core.management import call_command
from django.http import Http404
from django.test import RequestFactory, SimpleTestCase, TestCase, override_settings

from django_events import views
from django_events.csv_export import render_events_csv
from django_events.fields import UUID7, uuidv7
from django_events.management.commands.verify_checksums import verify_stream
from django_events.middleware import sanitize_path
from django_events.models import AuditEvent, AuthEvent, AuthEventChecksum, Event
from django_events.pdf_export import render_events_pdf
from django_events.services import log_audit, log_auth
from django_events.version_admin import EventVersionAdmin

User = get_user_model()


class RestrictedUserAdmin(EventVersionAdmin, admin.ModelAdmin):
    readonly_fields = ("is_superuser", "groups")
    exclude = ("is_staff",)

    def get_queryset(self, request):
        return super().get_queryset(request).exclude(username="hidden")


class VersionAdminTests(TestCase):
    def setUp(self):
        self.admin = RestrictedUserAdmin(User, admin.site)
        staff = User.objects.create_user("staff", is_staff=True)
        staff.user_permissions.set(Permission.objects.filter(content_type__app_label=User._meta.app_label))
        self.staff = User.objects.get(pk=staff.pk)
        self.root = User.objects.create_user("root", is_staff=True, is_superuser=True)

    def request(self, user, method="post"):
        request = getattr(RequestFactory(), method)("/")
        request.user = user
        request.session = {}
        request._messages = FallbackStorage(request)
        return request

    def event(self, obj, action=AuditEvent.Action.CREATE):
        return AuditEvent.objects.filter(
            table_name=User._meta.db_table, object_id=str(obj.pk), action=action
        ).order_by("id").first()

    def revert(self, user):
        group = Group.objects.create(name=f"group of {user.username}")
        target = User.objects.create_user(
            f"target of {user.username}", first_name="Old", is_superuser=True, is_staff=True
        )
        target.groups.add(group)
        event = AuditEvent.objects.filter(object_id=str(target.pk), action=AuditEvent.Action.LINK).get()
        target.groups.clear()
        target.first_name, target.is_superuser, target.is_staff = "New", False, False
        target.save()
        # The snapshot of the creation, with the groups as of the link event
        self.admin._restore_object(self.event(target).object_after_change, target.pk, request=self.request(user))
        self.admin._restore_m2m(target, event.object_after_change, request=self.request(user))
        target.refresh_from_db()
        return target.first_name, target.is_superuser, target.is_staff, target.groups.count()

    def test_revert_keeps_fields_the_user_may_not_edit(self):
        self.assertEqual(self.revert(self.staff), ("Old", False, False, 0))

    def test_revert_by_superuser_restores_everything(self):
        self.assertEqual(self.revert(self.root), ("Old", True, True, 1))

    def test_revert_view_applies_it_and_says_so(self):
        target = User.objects.create_user("target", first_name="Old", is_superuser=True)
        event = self.event(target)
        target.first_name, target.is_superuser = "New", False
        target.save()
        request = self.request(self.staff)
        with override_settings(ROOT_URLCONF="testproject.urls"):
            self.admin.revert_view(request, str(target.pk), str(event.id), "after")
        target.refresh_from_db()
        self.assertEqual((target.first_name, target.is_superuser), ("Old", False))
        self.assertIn("is_superuser", " ".join(str(m) for m in request._messages))

    def test_recovery_keeps_fields_the_user_may_not_edit(self):
        target = User.objects.create_user("gone", first_name="Old", is_superuser=True, is_staff=True)
        pk = target.pk
        target.delete()
        snapshot = AuditEvent.objects.get(object_id=str(pk), action=AuditEvent.Action.DELETE).object_before_change
        restored = self.admin._restore_object(snapshot, is_recovery=True, request=self.request(self.staff))
        self.assertEqual(
            (str(restored.pk), restored.first_name, restored.is_superuser, restored.is_staff), (str(pk), "Old", False, False)
        )

    def test_history_of_a_hidden_record_stays_closed(self):
        hidden = User.objects.create_user("hidden")
        event_id = str(self.event(hidden).id)
        with self.assertRaises(Http404):
            self.admin.event_detail_view(self.request(self.staff, "get"), str(hidden.pk), event_id)
        shown = User.objects.create_user("shown")
        response = self.admin.event_detail_view(
            self.request(self.staff, "get"), str(shown.pk), str(self.event(shown).id)
        )
        self.assertEqual(response.status_code, 200)
        # A deleted record is hidden from nobody
        pk, event_id = str(shown.pk), str(self.event(shown).id)
        shown.delete()
        response = self.admin.event_detail_view(self.request(self.staff, "get"), pk, event_id)
        self.assertEqual(response.status_code, 200)


class SealingTests(TestCase):
    def seal(self):
        out = io.StringIO()
        call_command("generate_checksums", stdout=out)
        return out.getvalue()

    def test_recent_events_wait(self):
        log_auth(action=AuthEvent.Action.SIGN_IN)
        with override_settings(EVENT_SEAL_DELAY=60):
            self.seal()
        self.assertEqual(AuthEventChecksum.objects.count(), 0)
        self.seal()
        self.assertEqual(AuthEventChecksum.objects.count(), 1)

    def test_a_late_event_does_not_break_the_chain_of_the_others(self):
        early = UUID7.lowest_at(uuidv7().timestamp_ms / 1000 - 5)
        event = log_auth(action=AuthEvent.Action.SIGN_IN)
        self.seal()
        AuthEvent(id=early, action=AuthEvent.Action.SIGN_OUT, category=event.category).save()
        self.assertIn("1 event(s) older than the sealed ones", self.seal())
        result = verify_stream("auth")
        self.assertEqual(result.first_unsealed_gap, early)
        self.assertIsNone(result.first_bad_link)
        self.assertEqual((result.sealed, result.unsealed), (1, 1))

    def test_chain_over_more_than_one_batch(self):
        with self.settings(EVENT_SEAL_DELAY=0):
            from unittest import mock

            for _ in range(5):
                log_auth(action=AuthEvent.Action.SIGN_IN)
            with mock.patch("django_events.management.commands.generate_checksums._BATCH_SIZE", 2):
                self.seal()
        result = verify_stream("auth")
        self.assertFalse(result.broken)
        self.assertEqual(result.sealed, 5)


class StoredValueTests(TestCase):
    def test_odd_values_do_not_lose_the_event(self):
        user = User.objects.create_user("long", first_name="A" * 150, last_name="B" * 150)
        event = log_auth(action=AuthEvent.Action.SIGN_IN, user=user, description="a\x00b\ud800c")
        event = AuthEvent.objects.get(pk=event.pk)
        self.assertEqual(len(event.user_name), 255)
        self.assertEqual(event.description, "a\ufffdb?c")
        event = log_audit(
            action=AuditEvent.Action.UPDATE, table_name="t", object_id="1", category_name="C",
            object_after_change={"x": ["\x00", float("nan"), 1.5]}, state_after_change="s" * 200,
        )
        event = AuditEvent.objects.get(pk=event.pk)
        self.assertEqual(event.object_after_change, {"x": ["\ufffd", "nan", 1.5]})
        self.assertEqual(len(event.state_after_change), 100)
        call_command("generate_checksums", stdout=io.StringIO())
        self.assertFalse(verify_stream("auth").broken or verify_stream("audit").broken)


class RedactionTests(SimpleTestCase):
    def test_names_that_suggest_a_secret(self):
        for name in ("token", "mfa_token", "client_secret", "new_password", "reset_token", "apiKey", "webkey",
                     "validation_code", "totp", "sessionid", "X-Amz-Signature", "PASSWORD"):
            with self.subTest(name=name):
                self.assertNotIn("S3CR3T", sanitize_path(f"/x/?{name}=S3CR3T&page=2"))
        self.assertEqual(sanitize_path("/x/?page=2&domain=a&q=b"), "/x/?page=2&domain=a&q=b")


class ExportTests(TestCase):
    def setUp(self):
        self.user = User.objects.create_user("customer", is_superuser=True)
        self.support = User.objects.create_user("support", first_name="Sue", last_name="Port")
        request = RequestFactory().get("/")
        request.user, request.su = self.support, self.user
        for _ in range(3):
            log_auth(action=AuthEvent.Action.SIGN_IN, user=self.user, request=request)

    def test_acting_user_is_exported(self):
        text = render_events_csv(Event.objects.filter(event_type="auth"), category_map={}, project_map={})
        row = next(csv.DictReader(io.StringIO(text)))
        self.assertEqual((row["User Login"], row["Acting User Login"]), ("customer", "support"))
        self.assertEqual(row["Acting User Name"], "Sue Port")
        self.assertNotIn("INCOMPLETE", text)

    def test_api_and_incomplete_export(self):
        self.client.force_login(self.user)
        from unittest import mock

        with mock.patch.object(views, "EVENT_LIMIT", 2):
            answer = self.client.get("/api/event/events/?event_type=auth")
            exported = self.client.get("/api/event/events/export-csv/?event_type=auth").content.decode()
            pdf = self.client.get("/api/event/events/export-pdf/?event_type=auth")
        self.assertEqual((len(answer.json()), answer["X-Total-Count"]), (2, "3"))
        self.assertEqual(answer.json()[0]["impersonator_login"], "support")
        self.assertIn("INCOMPLETE: the newest 2 of 3 events", exported)
        self.assertTrue(pdf.content.startswith(b"%PDF"))

    def test_pdf_with_acting_user(self):
        with self.subTest("escaped"):
            from unittest import mock

            with mock.patch("django_events.pdf_export.pisa.CreatePDF") as create:
                event = Event.objects.filter(event_type="auth").first()
                event.impersonator_name = "<b>x</b>"
                render_events_pdf([event], filters={}, category_map={}, project_map={}, total=9)
            html = create.call_args.args[0].getvalue()
            self.assertIn("Acting user: &lt;b&gt;x&lt;/b&gt; (support)", html)
            self.assertIn("INCOMPLETE: the newest 1 of 9", html)
