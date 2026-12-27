"""Migrate historical django-reversion Version rows into AuditEvent records.

Imports ``django-reversion`` lazily so ``django-audit-trail-events`` has no hard runtime
dependency on it. Each reversion ``Version`` is converted into an immutable
``AuditEvent`` whose UUIDv7 primary key encodes the original revision
timestamp (top 48 bits) and a deterministic SHA-512 digest of the version PK
(lower 74 bits), making repeated runs strictly idempotent.

Sensitive fields (``GLOBAL_EXCLUDED_FIELDS``, per-model excludes declared in
``EVENT_TRACKED_MODELS``, and any ``--exclude-fields``) are stripped before
writing snapshots, diffs, or descriptions.

Usage::

    python manage.py migrate_reversion --dry-run
    python manage.py migrate_reversion --seal
    python manage.py migrate_reversion --model auth.User --exclude-fields api_key
"""
from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from typing import Any
from uuid import UUID

from django.apps import apps
from django.core.management import call_command
from django.core.management.base import BaseCommand, CommandError

from django_events.conf import event_db, event_db_name
from django_events.fields import UUID7
from django_events.middleware import _uuid_or_none
from django_events.models import AuditEvent, EventCategory
from django_events.tracking import (
    GLOBAL_EXCLUDED_FIELDS,
    STATE_FIELDS,
    _compute_diff,
    _excluded_fields_for,
    _generate_description,
    _serialize_value,
    _tracked_models,
)


def uuidv7_for_reversion(dt: datetime, version_pk: int | str) -> UUID7:
    """Return a deterministic, timestamp-ordered UUIDv7 for a reversion Version.

    - Top 48 bits: UTC Unix millisecond timestamp from ``revision.date_created``.
    - Version nibble (4 bits): ``0x7`` (RFC 9562 UUIDv7).
    - Variant bits (2 bits): ``0b10``.
    - Remaining 74 bits: derived from SHA-512 of ``version_pk`` so repeated
      runs produce the exact same primary key for idempotent skipping.
    """
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    ts_ms = max(0, int(dt.timestamp() * 1000)) & 0xFFFF_FFFF_FFFF

    h = hashlib.sha512(f"django-events:reversion:v1:{version_pk}".encode("utf-8")).digest()
    raw = bytearray(h[:16])

    raw[0] = (ts_ms >> 40) & 0xFF
    raw[1] = (ts_ms >> 32) & 0xFF
    raw[2] = (ts_ms >> 24) & 0xFF
    raw[3] = (ts_ms >> 16) & 0xFF
    raw[4] = (ts_ms >> 8) & 0xFF
    raw[5] = ts_ms & 0xFF

    raw[6] = (raw[6] & 0x0F) | 0x70
    raw[8] = (raw[8] & 0x3F) | 0x80

    return UUID7(bytes=bytes(raw))


def _extract_snapshot(
    serialized_data: str,
    model: type | None,
    extra_excluded: set[str],
) -> dict[str, Any] | None:
    """Parse django-reversion JSON serialized_data into a sanitized field dict."""
    try:
        parsed = json.loads(serialized_data)
    except (TypeError, ValueError):
        return None
    if not isinstance(parsed, list) or not parsed:
        return None
    item = parsed[0]
    if not isinstance(item, dict):
        return None
    fields = item.get("fields")
    if not isinstance(fields, dict):
        return None

    excluded = (
        (_excluded_fields_for(model) if model is not None else set(GLOBAL_EXCLUDED_FIELDS))
        | extra_excluded
    )

    snapshot: dict[str, Any] = {}
    if "pk" in item and item["pk"] is not None:
        pk_name = model._meta.pk.name if model is not None else "id"
        if pk_name not in excluded:
            snapshot[pk_name] = _serialize_value(item["pk"])

    for key, value in fields.items():
        if key in excluded:
            continue
        snapshot[key] = _serialize_value(value)

    return snapshot


def _extract_state(snapshot: dict[str, Any] | None) -> str | None:
    if not snapshot:
        return None
    for field_name in STATE_FIELDS:
        if field_name in snapshot:
            val = snapshot[field_name]
            return str(val) if val is not None else ""
    return None


def _extract_project_id(snapshot: dict[str, Any] | None) -> UUID | None:
    if not snapshot:
        return None
    for field_name in ("project_id", "project"):
        if field_name in snapshot and snapshot[field_name] is not None:
            return _uuid_or_none(snapshot[field_name])
    return None


def _user_fields_from_revision(user) -> dict[str, Any]:
    if user is None:
        return {"user_id": None, "user_login": "", "user_name": ""}
    full_name = user.get_full_name() if hasattr(user, "get_full_name") else ""
    username = getattr(user, "username", "") or ""
    return {
        "user_id": _uuid_or_none(getattr(user, "pk", None)),
        "user_login": username[:150],
        "user_name": (full_name or username)[:255],
    }


def _get_version_queryset(reversion_db: str, model_labels: list[str] | None):
    """Return the reversion Version queryset (guarded optional import)."""
    try:
        from reversion.models import Version
    except ImportError as exc:
        raise CommandError(
            "django-reversion is not installed; install it to run migrate_reversion."
        ) from exc

    qs = (
        Version.objects.using(reversion_db)
        .select_related("revision", "revision__user", "content_type")
        .order_by("revision__date_created", "pk")
    )
    if model_labels:
        from django.contrib.contenttypes.models import ContentType

        ct_ids = []
        for label in model_labels:
            try:
                model = apps.get_model(label)
            except (LookupError, ValueError) as exc:
                raise CommandError(f"Unknown model label: {label!r}") from exc
            ct = ContentType.objects.using(reversion_db).get_for_model(model)
            ct_ids.append(ct.pk)
        qs = qs.filter(content_type_id__in=ct_ids)
    return qs


def migrate_versions(
    versions,
    *,
    db: str | None = None,
    dry_run: bool = False,
    extra_excluded: set[str] | None = None,
    stdout=None,
) -> dict[str, int]:
    """Migrate an iterable of reversion Version objects into AuditEvents.

    Returns counts: ``{"migrated": ..., "skipped_existing": ..., "skipped_invalid": ...}``.
    """
    target_db = db or event_db()
    logical_db = event_db_name()
    excluded_extra = set(extra_excluded or ())

    category_cache: dict[str, EventCategory] = {}
    last_snapshot: dict[tuple[str, str], dict[str, Any]] = {}

    def get_category(name: str) -> EventCategory | None:
        if dry_run:
            return None
        cat = category_cache.get(name)
        if cat is None:
            cat, _ = EventCategory.objects.using(target_db).get_or_create(
                name=name,
                defaults={"etype": EventCategory.EventType.AUDIT},
            )
            category_cache[name] = cat
        return cat

    counts = {"migrated": 0, "skipped_existing": 0, "skipped_invalid": 0}

    for version in versions:
        revision = version.revision
        ct = version.content_type
        model = ct.model_class() if ct is not None else None
        table_name = model._meta.db_table if model is not None else f"{ct.app_label}_{ct.model}"
        category_name = (
            _tracked_models.get(model)
            or (model.__name__ if model is not None else ct.model.title())
        )
        object_id = str(version.object_id)[:64]

        after = _extract_snapshot(version.serialized_data, model, excluded_extra)
        if after is None:
            counts["skipped_invalid"] += 1
            if stdout is not None:
                stdout.write(f"  skipped version {version.pk}: unsupported or invalid serialized_data")
            continue

        obj_key = (table_name, object_id)
        before = last_snapshot.get(obj_key)
        last_snapshot[obj_key] = after

        event_id = uuidv7_for_reversion(revision.date_created, version.pk)
        if AuditEvent.objects.using(target_db).filter(pk=event_id).exists():
            counts["skipped_existing"] += 1
            continue

        is_create = before is None
        action = AuditEvent.Action.CREATE if is_create else AuditEvent.Action.UPDATE
        changes = _compute_diff(before, after)
        comment = (getattr(revision, "comment", "") or "").strip()

        description = _generate_description(
            "Create" if is_create else "Update",
            category_name,
            before,
            after,
            changes,
        )
        if comment:
            description = f"{description}\n\n[reversion comment]\n{comment}"

        if not dry_run:
            event = AuditEvent(
                id=event_id,
                action=action,
                db_name=logical_db,
                table_name=table_name,
                object_id=object_id,
                category=get_category(category_name),
                project_id=_extract_project_id(after),
                description=description,
                reason_custom_text=comment or None,
                object_changes=changes,
                object_before_change=before,
                object_after_change=after,
                state_before_change=_extract_state(before),
                state_after_change=_extract_state(after),
                **_user_fields_from_revision(getattr(revision, "user", None)),
            )
            event.save(using=target_db, _force_insert=True)

        counts["migrated"] += 1

    return counts


class Command(BaseCommand):
    help = "Migrate django-reversion Version history into append-only AuditEvent rows."

    def add_arguments(self, parser):
        parser.add_argument(
            "--dry-run",
            action="store_true",
            help="Show how many reversion versions would be migrated without writing.",
        )
        parser.add_argument(
            "--model",
            action="append",
            dest="models",
            help="Only migrate versions for this model (app_label.ModelName, repeatable).",
        )
        parser.add_argument(
            "--exclude-fields",
            default="",
            help="Comma-separated extra field names to omit from migrated snapshots.",
        )
        parser.add_argument(
            "--batch-size",
            type=int,
            default=500,
            help="Chunk size when iterating reversion Version rows (default: 500).",
        )
        parser.add_argument(
            "--reversion-db",
            default="default",
            help="Database alias containing django-reversion tables (default: default).",
        )
        parser.add_argument(
            "--seal",
            action="store_true",
            help="Run generate_checksums after migrating to seal all new events into the SHA-512 chain.",
        )

    def handle(self, *args, **options):
        extra_excluded = {
            name.strip()
            for name in options["exclude_fields"].split(",")
            if name.strip()
        }
        qs = _get_version_queryset(options["reversion_db"], options["models"])
        counts = migrate_versions(
            qs.iterator(chunk_size=max(1, options["batch_size"])),
            dry_run=options["dry_run"],
            extra_excluded=extra_excluded,
            stdout=self.stdout,
        )

        prefix = "[dry-run] " if options["dry_run"] else ""
        self.stdout.write(
            self.style.SUCCESS(
                f"{prefix}Migrated {counts['migrated']} version(s) "
                f"(skipped {counts['skipped_existing']} existing, "
                f"{counts['skipped_invalid']} invalid)."
            )
        )

        if options["seal"] and not options["dry_run"] and counts["migrated"] > 0:
            call_command("generate_checksums", stdout=self.stdout, stderr=self.stderr)
