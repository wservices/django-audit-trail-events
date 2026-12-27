"""Verify the SHA-512 hash chains over the event streams.

``generate_checksums`` seals events into a chain; this command reads that
chain back and verifies that it still holds.

For each stream this recomputes every entry hash from the event's canonical
data and every global and project chain link from its predecessor, reporting:
- content alteration (entry hash mismatch)
- broken global chain links
- broken project chain links (on streams with ``project_id``)
- mid-chain unsealed gaps (an unsealed event appearing before a sealed event)
- orphaned checksums (sealed events deleted from the event table, including
  tail deletions)

Exit status is 1 when a chain is broken, so a timer or health check can alert
on it. Run with ``--quiet`` for machine-ish output, ``--stream`` to check one.

    python manage.py verify_checksums
    python manage.py verify_checksums --stream audit
"""
from __future__ import annotations

from django.core.management.base import BaseCommand

from django_events.checksums import chain_hash, digest, digests_equal
from django_events.conf import event_db
from django_events.models import (
    AccessEvent, AccessEventChecksum,
    AuditEvent, AuditEventChecksum,
    AuthEvent, AuthEventChecksum,
)

STREAMS = {
    "audit": (AuditEvent, AuditEventChecksum, True),
    "auth": (AuthEvent, AuthEventChecksum, False),
    "access": (AccessEvent, AccessEventChecksum, True),
}


def sha512(data: str) -> str:
    return digest(data)


class ChainResult:
    def __init__(self, name):
        self.name = name
        self.events = 0
        self.sealed = 0
        self.unsealed = 0
        self.first_bad_entry = None          # event id whose content no longer hashes
        self.first_bad_link = None           # event id where global_chain disagrees
        self.first_bad_project_link = None   # event id where project_chain disagrees
        self.first_unsealed_gap = None       # unsealed event appearing before a sealed event
        self.orphaned_checksums = []         # checksum ids whose event rows are missing

    @property
    def broken(self):
        return (
            self.first_bad_entry is not None
            or self.first_bad_link is not None
            or self.first_bad_project_link is not None
            or self.first_unsealed_gap is not None
            or bool(self.orphaned_checksums)
        )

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
        if self.first_bad_project_link is not None:
            line += f"\n  project chain link broken at event {self.first_bad_project_link}"
        if self.first_unsealed_gap is not None:
            line += f"\n  unsealed gap in sealed prefix at event {self.first_unsealed_gap}"
        if self.orphaned_checksums:
            line += (
                f"\n  {len(self.orphaned_checksums)} orphaned checksum(s) "
                f"(first missing event: {self.orphaned_checksums[0]})"
            )
        return line


def verify_stream(name, db=None):
    """Recompute a stream's SHA-512 chains and report the first disagreement."""
    model, checksum_model, has_project = STREAMS[name]
    db = db or event_db()

    result = ChainResult(name)
    # Both are read in the order of the ids, side by side, to hold neither in
    # memory. The checksums first: events sealed meanwhile then count as unsealed.
    checksums = checksum_model.objects.using(db).order_by("id").iterator()
    checksum = next(checksums, None)
    previous_global = ""
    previous_projects: dict = {}
    first_unsealed_seen = None

    for event in model.objects.using(db).order_by("id").iterator():
        result.events += 1
        while checksum is not None and checksum.id < event.id:
            result.orphaned_checksums.append(checksum.id)
            checksum = next(checksums, None)
        stored = None
        if checksum is not None and checksum.id == event.id:
            stored, checksum = checksum, next(checksums, None)
        if stored is None:
            result.unsealed += 1
            if first_unsealed_seen is None:
                first_unsealed_seen = event.id
            continue

        if first_unsealed_seen is not None and result.first_unsealed_gap is None:
            result.first_unsealed_gap = first_unsealed_seen

        result.sealed += 1

        entry = digest(event.canonical_data())
        if not digests_equal(entry, stored.entry) and result.first_bad_entry is None:
            result.first_bad_entry = event.id

        expected_global = chain_hash(previous_global, stored.entry)
        if not digests_equal(expected_global, stored.global_chain) and result.first_bad_link is None:
            result.first_bad_link = event.id
        previous_global = stored.global_chain

        if has_project:
            if event.project_id:
                prev_proj = previous_projects.get(event.project_id, "")
                expected_proj = chain_hash(prev_proj, stored.entry)
                if not digests_equal(expected_proj, stored.project_chain) and result.first_bad_project_link is None:
                    result.first_bad_project_link = event.id
                previous_projects[event.project_id] = stored.project_chain
            elif stored.project_chain and result.first_bad_project_link is None:
                result.first_bad_project_link = event.id

    while checksum is not None:
        result.orphaned_checksums.append(checksum.id)
        checksum = next(checksums, None)

    return result


class Command(BaseCommand):
    help = "Verify the SHA-512 event hash chains and report where one breaks."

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
