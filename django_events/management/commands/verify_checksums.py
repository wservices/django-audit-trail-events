"""Verify the SHA-256 hash chains over the event streams.

``generate_checksums`` seals events into a chain; nothing until now could read
that chain back and say whether it still holds. Tamper-evidence you cannot
check on demand is not evidence you can hand to an auditor.

For each stream this recomputes every entry hash from the event's canonical
data and every chain link from its predecessor, and reports the first position
where the stored value disagrees — which is where the record was altered — plus
any events that were never sealed.

Exit status is 1 when a chain is broken, so a timer or a health check can alert
on it. Run with ``--quiet`` for machine-ish output, ``--stream`` to check one.

    python manage.py verify_checksums
    python manage.py verify_checksums --stream audit
"""
from __future__ import annotations

import hashlib

from django.conf import settings
from django.core.management.base import BaseCommand

from django_events.models import (
    AccessEvent, AccessEventChecksum,
    AuditEvent, AuditEventChecksum,
    AuthEvent, AuthEventChecksum,
)


def sha256(data: str) -> str:
    return hashlib.sha256(data.encode("utf-8")).hexdigest()


STREAMS = {
    "audit": (AuditEvent, AuditEventChecksum),
    "auth": (AuthEvent, AuthEventChecksum),
    "access": (AccessEvent, AccessEventChecksum),
}


class ChainResult:
    def __init__(self, name):
        self.name = name
        self.events = 0
        self.sealed = 0
        self.unsealed = 0
        self.first_bad_entry = None   # event id whose content no longer hashes
        self.first_bad_link = None    # event id where the chain link disagrees

    @property
    def broken(self):
        return self.first_bad_entry is not None or self.first_bad_link is not None

    def __str__(self):
        state = "BROKEN" if self.broken else ("OK" if not self.unsealed else "OK (unsealed tail)")
        line = (
            f"{self.name:<7} events={self.events:<7} sealed={self.sealed:<7} "
            f"unsealed={self.unsealed:<7} {state}"
        )
        if self.first_bad_entry is not None:
            line += f"\n  content altered at event {self.first_bad_entry}"
        if self.first_bad_link is not None:
            line += f"\n  chain link broken at event {self.first_bad_link}"
        return line


def verify_stream(name, db=None):
    """Recompute a stream's chain and report the first disagreement."""
    model, checksum_model = STREAMS[name]
    db = db or getattr(settings, "EVENT_DB_ALIAS", "event")

    result = ChainResult(name)
    checksums = {
        c.id: c for c in checksum_model.objects.using(db).all()
    }
    previous_global = ""

    for event in model.objects.using(db).order_by("id").iterator():
        result.events += 1
        stored = checksums.get(event.id)
        if stored is None:
            result.unsealed += 1
            continue

        result.sealed += 1
        entry = sha256(event.canonical_data())
        if entry != stored.entry and result.first_bad_entry is None:
            result.first_bad_entry = event.id

        expected_global = sha256(previous_global + stored.entry)
        if expected_global != stored.global_chain and result.first_bad_link is None:
            result.first_bad_link = event.id
        previous_global = stored.global_chain

    return result


class Command(BaseCommand):
    help = "Verify the event hash chains and report where one breaks."

    def add_arguments(self, parser):
        parser.add_argument(
            "--stream", choices=sorted(STREAMS), action="append",
            help="Verify only this stream (repeatable). Default: all three.",
        )
        parser.add_argument(
            "--quiet", action="store_true", help="Only report problems.",
        )

    def handle(self, *args, **options):
        names = options["stream"] or sorted(STREAMS)
        broken = []

        for name in names:
            result = verify_stream(name)
            if result.broken:
                broken.append(result)
                self.stderr.write(self.style.ERROR(str(result)))
            elif not options["quiet"]:
                self.stdout.write(str(result))

        if broken:
            self.stderr.write(self.style.ERROR(
                "\nHash chain verification FAILED. An event's content or its chain "
                "link no longer matches what was sealed — treat this as a data "
                "integrity incident, do not regenerate the checksums."
            ))
            raise SystemExit(1)

        if not options["quiet"]:
            self.stdout.write(self.style.SUCCESS("All chains verified."))
