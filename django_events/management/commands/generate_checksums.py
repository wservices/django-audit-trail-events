"""Generate SHA-256 checksum chains for event records.

Each event type (Audit, Auth, Access) maintains its own hash chain:
- entry: SHA-256 of the event's canonical_data()
- global_chain: SHA-256(previous_global_chain + entry)
- project_chain: SHA-256(previous_project_chain + entry) scoped to project_id

Run periodically (e.g. via cron) to seal new events into the chain.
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

# Follow the configured alias rather than hardcoding "event": under
# config.settings_test the streams live on `default`, and verify_checksums
# reads the same setting — the two commands must never disagree about which
# database holds the chain.
DB = getattr(settings, "EVENT_DB_ALIAS", "event")


def sha256(data: str) -> str:
    return hashlib.sha256(data.encode("utf-8")).hexdigest()


class Command(BaseCommand):
    help = "Generate SHA-256 checksum chains for events without checksums."

    def handle(self, *args, **options):
        total = 0
        total += self._process_audit_events()
        total += self._process_auth_events()
        total += self._process_access_events()
        self.stdout.write(self.style.SUCCESS(f"Generated {total} checksum(s)."))

    def _process_audit_events(self):
        existing_ids = set(
            AuditEventChecksum.objects.using(DB).values_list("id", flat=True)
        )
        events = (
            AuditEvent.objects.using(DB)
            .exclude(id__in=existing_ids)
            .order_by("id")
        )
        if not events.exists():
            return 0

        # Get the last global chain hash
        last_global = (
            AuditEventChecksum.objects.using(DB)
            .order_by("-id")
            .values_list("global_chain", flat=True)
            .first()
        ) or ""

        # Get last project chain hashes
        project_chains: dict[int, str] = {}

        count = 0
        for event in events.iterator():
            entry_hash = sha256(event.canonical_data())
            global_chain = sha256(last_global + entry_hash)

            project_chain = ""
            if event.project_id:
                prev_project = project_chains.get(event.project_id)
                if prev_project is None:
                    prev_project = (
                        AuditEventChecksum.objects.using(DB)
                        .filter(
                            id__in=AuditEvent.objects.using(DB)
                            .filter(project_id=event.project_id)
                            .values_list("id", flat=True)
                        )
                        .order_by("-id")
                        .values_list("project_chain", flat=True)
                        .first()
                    ) or ""
                project_chain = sha256(prev_project + entry_hash)
                project_chains[event.project_id] = project_chain

            AuditEventChecksum(
                id=event.id,
                entry=entry_hash,
                global_chain=global_chain,
                project_chain=project_chain,
            ).save(using=DB)

            last_global = global_chain
            count += 1

        self.stdout.write(f"  AuditEvent: {count} checksum(s)")
        return count

    def _process_auth_events(self):
        existing_ids = set(
            AuthEventChecksum.objects.using(DB).values_list("id", flat=True)
        )
        events = (
            AuthEvent.objects.using(DB)
            .exclude(id__in=existing_ids)
            .order_by("id")
        )
        if not events.exists():
            return 0

        last_global = (
            AuthEventChecksum.objects.using(DB)
            .order_by("-id")
            .values_list("global_chain", flat=True)
            .first()
        ) or ""

        count = 0
        for event in events.iterator():
            entry_hash = sha256(event.canonical_data())
            global_chain = sha256(last_global + entry_hash)

            AuthEventChecksum(
                id=event.id,
                entry=entry_hash,
                global_chain=global_chain,
            ).save(using=DB)

            last_global = global_chain
            count += 1

        self.stdout.write(f"  AuthEvent: {count} checksum(s)")
        return count

    def _process_access_events(self):
        existing_ids = set(
            AccessEventChecksum.objects.using(DB).values_list("id", flat=True)
        )
        events = (
            AccessEvent.objects.using(DB)
            .exclude(id__in=existing_ids)
            .order_by("id")
        )
        if not events.exists():
            return 0

        last_global = (
            AccessEventChecksum.objects.using(DB)
            .order_by("-id")
            .values_list("global_chain", flat=True)
            .first()
        ) or ""

        project_chains: dict[int, str] = {}

        count = 0
        for event in events.iterator():
            entry_hash = sha256(event.canonical_data())
            global_chain = sha256(last_global + entry_hash)

            project_chain = ""
            if event.project_id:
                prev_project = project_chains.get(event.project_id)
                if prev_project is None:
                    prev_project = (
                        AccessEventChecksum.objects.using(DB)
                        .filter(
                            id__in=AccessEvent.objects.using(DB)
                            .filter(project_id=event.project_id)
                            .values_list("id", flat=True)
                        )
                        .order_by("-id")
                        .values_list("project_chain", flat=True)
                        .first()
                    ) or ""
                project_chain = sha256(prev_project + entry_hash)
                project_chains[event.project_id] = project_chain

            AccessEventChecksum(
                id=event.id,
                entry=entry_hash,
                global_chain=global_chain,
                project_chain=project_chain,
            ).save(using=DB)

            last_global = global_chain
            count += 1

        self.stdout.write(f"  AccessEvent: {count} checksum(s)")
        return count
