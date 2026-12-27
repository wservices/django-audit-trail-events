"""Sealing the SHA-512 event chain, and catching it when someone edits the record."""
import hashlib

from django.contrib.auth import get_user_model
from django.core.management import call_command
from django.test import TestCase

from django_events.checksums import DIGEST_HEX_LENGTH, chain_hash, digest
from django_events.fields import uuidv7
from django_events.management.commands.verify_checksums import verify_stream
from django_events.models import (
    AccessEvent,
    AccessEventChecksum,
    AuditEvent,
    AuditEventChecksum,
    AuthEvent,
    AuthEventChecksum,
)
from django_events.services import log_access, log_audit, log_auth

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

    def test_sealing_covers_every_event_with_sha512(self):
        self.seal()
        result = verify_stream("auth")
        self.assertEqual(result.sealed, 3)
        self.assertEqual(result.unsealed, 0)
        self.assertFalse(result.broken)

        prev = ""
        for event in AuthEvent.objects.order_by("id"):
            cs = AuthEventChecksum.objects.get(pk=event.pk)
            self.assertEqual(len(cs.entry), DIGEST_HEX_LENGTH)
            self.assertEqual(len(cs.global_chain), DIGEST_HEX_LENGTH)
            expected_entry = hashlib.sha512(event.canonical_data().encode("utf-8")).hexdigest()
            self.assertEqual(cs.entry, expected_entry)
            self.assertEqual(cs.global_chain, chain_hash(prev, expected_entry))
            prev = cs.global_chain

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

    def test_checksum_records_are_immutable(self):
        self.seal()
        cs = AuthEventChecksum.objects.first()
        cs.global_chain = "0" * DIGEST_HEX_LENGTH
        with self.assertRaises(RuntimeError):
            cs.save()
        with self.assertRaises(RuntimeError):
            cs.delete()

    def test_canonical_data_prevents_delimiter_collision(self):
        ev1 = log_auth(
            action=AuthEvent.Action.SIGN_IN,
            user=self.user,
            description="a|b",
            reason_custom_text="c",
        )
        ev2 = log_auth(
            action=AuthEvent.Action.SIGN_IN,
            user=self.user,
            description="a",
            reason_custom_text="b|c",
        )
        # Normalize id out to compare field framing directly
        d1 = ev1.canonical_data().replace(str(ev1.id), "SAME_ID")
        d2 = ev2.canonical_data().replace(str(ev2.id), "SAME_ID")
        self.assertNotEqual(d1, d2)
        self.assertNotEqual(digest(d1), digest(d2))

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
        AuthEventChecksum.objects.filter(pk=target.pk).update(global_chain="0" * DIGEST_HEX_LENGTH)

        result = verify_stream("auth")
        self.assertTrue(result.broken)
        self.assertEqual(result.first_bad_link, target.id)

    def test_tampering_with_project_chain_is_detected(self):
        project_id = uuidv7()
        e1 = log_audit(
            action=AuditEvent.Action.CREATE,
            table_name="item",
            object_id="1",
            category_name="Item",
            project_id=project_id,
            user=self.user,
        )
        e2 = log_audit(
            action=AuditEvent.Action.UPDATE,
            table_name="item",
            object_id="1",
            category_name="Item",
            project_id=project_id,
            user=self.user,
        )
        log_access(
            action=AccessEvent.Action.VIEW,
            table_name="item",
            object_id="1",
            category_name="Item",
            project_id=project_id,
            user=self.user,
        )
        self.seal()
        self.assertFalse(verify_stream("audit").broken)
        self.assertFalse(verify_stream("access").broken)

        # The chain follows the ids, which are random within one millisecond
        e1, e2 = sorted((e1, e2), key=lambda event: str(event.pk))
        c1 = AuditEventChecksum.objects.get(pk=e1.pk)
        c2 = AuditEventChecksum.objects.get(pk=e2.pk)
        self.assertEqual(len(c1.project_chain), DIGEST_HEX_LENGTH)
        self.assertEqual(c2.project_chain, chain_hash(c1.project_chain, c2.entry))

        AuditEventChecksum.objects.filter(pk=e2.pk).update(project_chain="f" * DIGEST_HEX_LENGTH)
        result = verify_stream("audit")
        self.assertTrue(result.broken)
        self.assertEqual(result.first_bad_project_link, e2.id)

    def test_deleting_an_event_breaks_the_chain(self):
        self.seal()
        removed = AuthEvent.objects.order_by("id")[1]
        AuthEvent.objects.filter(pk=removed.pk).delete()

        result = verify_stream("auth")
        self.assertTrue(
            result.broken,
            "removing an event must not leave a chain that still verifies",
        )

    def test_deleting_tail_sealed_event_is_detected(self):
        self.seal()
        tail = AuthEvent.objects.order_by("id").last()
        AuthEvent.objects.filter(pk=tail.pk).delete()

        result = verify_stream("auth")
        self.assertTrue(result.broken, "deleting the last sealed event must be detected")
        self.assertEqual(result.orphaned_checksums, [tail.id])

    def test_deleting_middle_checksum_leaves_unsealed_gap_detected(self):
        self.seal()
        middle = AuthEvent.objects.order_by("id")[1]
        AuthEventChecksum.objects.filter(pk=middle.pk).delete()

        result = verify_stream("auth")
        self.assertTrue(result.broken)
        self.assertEqual(result.first_unsealed_gap, middle.id)

    def test_command_exits_non_zero_when_a_chain_is_broken(self):
        self.seal()
        AuthEvent.objects.filter(pk=AuthEvent.objects.first().pk).update(description="x")
        with self.assertRaises(SystemExit) as raised:
            call_command("verify_checksums", "--stream", "auth", verbosity=0)
        self.assertEqual(raised.exception.code, 1)

    def test_command_succeeds_on_an_intact_chain(self):
        self.seal()
        call_command("verify_checksums", verbosity=0)  # must not raise
