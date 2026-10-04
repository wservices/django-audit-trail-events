"""Sealing the event chain, and catching it when someone edits the record."""
from django.contrib.auth import get_user_model
from django.core.management import call_command
from django.test import TestCase

from django_events.management.commands.verify_checksums import verify_stream
from django_events.models import AuthEvent, AuthEventChecksum
from django_events.services import log_auth

User = get_user_model()


class ChainVerificationTests(TestCase):
    databases = {"default", "event"}

    def setUp(self):
        self.user = User.objects.create_user(username="chain", password="x")
        for _ in range(3):
            log_auth(action=AuthEvent.Action.SIGN_IN, user=self.user)

    def seal(self):
        call_command("generate_checksums", verbosity=0)

    def test_events_start_out_unsealed(self):
        result = verify_stream("auth")
        self.assertEqual(result.events, 3)
        self.assertEqual(result.sealed, 0)
        self.assertEqual(result.unsealed, 3)
        self.assertFalse(result.broken, "unsealed is not the same as broken")

    def test_sealing_covers_every_event(self):
        self.seal()
        result = verify_stream("auth")
        self.assertEqual(result.sealed, 3)
        self.assertEqual(result.unsealed, 0)
        self.assertFalse(result.broken)

    def test_sealing_is_idempotent(self):
        self.seal()
        self.seal()
        self.assertEqual(AuthEventChecksum.objects.count(), 3)
        self.assertFalse(verify_stream("auth").broken)

    def test_new_events_extend_the_existing_chain(self):
        self.seal()
        log_auth(action=AuthEvent.Action.SIGN_OUT, user=self.user)
        self.seal()
        result = verify_stream("auth")
        self.assertEqual(result.sealed, 4)
        self.assertFalse(result.broken)

    def test_editing_an_event_breaks_its_entry_hash(self):
        self.seal()
        target = AuthEvent.objects.order_by("id")[1]
        AuthEvent.objects.filter(pk=target.pk).update(description="rewritten after the fact")

        result = verify_stream("auth")
        self.assertTrue(result.broken, "an altered event must not verify")
        self.assertEqual(result.first_bad_entry, target.id)

    def test_tampering_with_a_stored_link_is_detected(self):
        self.seal()
        target = AuthEventChecksum.objects.order_by("id")[1]
        AuthEventChecksum.objects.filter(pk=target.pk).update(global_chain="0" * 64)

        result = verify_stream("auth")
        self.assertTrue(result.broken)
        self.assertEqual(result.first_bad_link, target.id)

    def test_deleting_an_event_breaks_the_chain(self):
        self.seal()
        removed = AuthEvent.objects.order_by("id")[1]
        AuthEvent.objects.filter(pk=removed.pk).delete()

        result = verify_stream("auth")
        self.assertTrue(
            result.broken,
            "removing an event must not leave a chain that still verifies",
        )

    def test_command_exits_non_zero_when_a_chain_is_broken(self):
        self.seal()
        AuthEvent.objects.filter(pk=AuthEvent.objects.first().pk).update(description="x")
        with self.assertRaises(SystemExit) as raised:
            call_command("verify_checksums", "--stream", "auth", verbosity=0)
        self.assertEqual(raised.exception.code, 1)

    def test_command_succeeds_on_an_intact_chain(self):
        self.seal()
        call_command("verify_checksums", verbosity=0)  # must not raise
