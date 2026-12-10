"""Generate SHA-512 checksum chains for event records.

Each event type (Audit, Auth, Access) maintains its own hash chain:
- entry: SHA-512 of the event's canonical_data()
- global_chain: SHA-512(f"{previous_global_chain}|{entry}")
- project_chain: SHA-512(f"{previous_project_chain}|{entry}") scoped to project_id

Run periodically (e.g. via cron) to seal new events into the chain.
"""
from __future__ import annotations

from django.core.management.base import BaseCommand
from django.db import connections, transaction
from django.db.models import Exists, OuterRef

from django_events.checksums import chain_hash, digest
from django_events.conf import event_db
from django_events.models import (
    AccessEvent, AccessEventChecksum,
    AuditEvent, AuditEventChecksum,
    AuthEvent, AuthEventChecksum,
)

# Deterministic PostgreSQL advisory lock IDs (one per stream) so overlapping
# cron runs cannot race and fork a hash chain.
_STREAM_LOCKS = {
    "audit": 0x646A6576_0001,
    "auth": 0x646A6576_0002,
    "access": 0x646A6576_0003,
}


def sha512(data: str) -> str:
    return digest(data)


class Command(BaseCommand):
    help = "Generate SHA-512 checksum chains for events without checksums."

    def handle(self, *args, **options):
        db = event_db()
        total = 0
        total += self._process_stream(db, "audit", AuditEvent, AuditEventChecksum, has_project=True)
        total += self._process_stream(db, "auth", AuthEvent, AuthEventChecksum, has_project=False)
        total += self._process_stream(db, "access", AccessEvent, AccessEventChecksum, has_project=True)
        self.stdout.write(self.style.SUCCESS(f"Generated {total} checksum(s)."))

    def _process_stream(self, db: str, name: str, model, checksum_model, *, has_project: bool) -> int:
        with transaction.atomic(using=db):
            conn = connections[db]
            if conn.vendor == "postgresql":
                with conn.cursor() as cursor:
                    cursor.execute("SELECT pg_advisory_xact_lock(%s)", [_STREAM_LOCKS[name]])

            unsealed = (
                model.objects.using(db)
                .filter(~Exists(checksum_model.objects.using(db).filter(pk=OuterRef("pk"))))
                .order_by("id")
            )
            if not unsealed.exists():
                return 0

            last_global = (
                checksum_model.objects.using(db)
                .order_by("-id")
                .values_list("global_chain", flat=True)
                .first()
            ) or ""

            project_chains: dict = {}
            count = 0

            for event in unsealed.iterator():
                entry_hash = digest(event.canonical_data())
                global_chain = chain_hash(last_global, entry_hash)

                kwargs = {
                    "id": event.id,
                    "entry": entry_hash,
                    "global_chain": global_chain,
                }
                if has_project:
                    project_chain = ""
                    if event.project_id:
                        prev_project = project_chains.get(event.project_id)
                        if prev_project is None:
                            prev_project = (
                                checksum_model.objects.using(db)
                                .filter(
                                    Exists(
                                        model.objects.using(db).filter(
                                            pk=OuterRef("pk"),
                                            project_id=event.project_id,
                                        )
                                    )
                                )
                                .order_by("-id")
                                .values_list("project_chain", flat=True)
                                .first()
                            ) or ""
                        project_chain = chain_hash(prev_project, entry_hash)
                        project_chains[event.project_id] = project_chain
                    kwargs["project_chain"] = project_chain

                checksum_model(**kwargs).save(using=db)
                last_global = global_chain
                count += 1

        self.stdout.write(f"  {model.__name__}: {count} checksum(s)")
        return count
