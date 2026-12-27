"""Event audit trail models.

Three append-only event types (Audit, Auth, Access), each with
blockchain-like checksum chaining for FDA 21 CFR Part 11 style tamper
evidence. Rows are never modified or deleted.
"""
from __future__ import annotations

import base64
import json
import math
from datetime import date, datetime
from decimal import Decimal
from uuid import UUID

from django.db import models

from django_events.checksums import DIGEST_HEX_LENGTH
from django_events.conf import event_db
from django_events.fields import UUIDField


def _canonical_value(val):
    """Normalize a concrete field value for deterministic JSON hashing."""
    if isinstance(val, (datetime, date)):
        return val.isoformat()
    if isinstance(val, Decimal):
        return str(val)
    if isinstance(val, UUID):
        return str(val)
    if isinstance(val, (bytes, bytearray, memoryview)):
        return base64.b64encode(bytes(val)).decode("ascii")
    if isinstance(val, dict):
        return {str(k): _canonical_value(v) for k, v in sorted(val.items(), key=lambda item: str(item[0]))}
    if isinstance(val, (list, tuple)):
        return [_canonical_value(item) for item in val]
    if isinstance(val, (int, float, str, bool)):
        return val
    return str(val)


def _storable(val):
    """Replace what PostgreSQL refuses to store: NUL, lone surrogates, NaN."""
    if isinstance(val, str):
        return val.replace("\x00", "\ufffd").encode("utf-8", "replace").decode("utf-8")
    if isinstance(val, float) and not math.isfinite(val):
        return str(val)
    if isinstance(val, dict):
        return {_storable(k): _storable(v) for k, v in val.items()}
    if isinstance(val, (list, tuple)):
        return [_storable(item) for item in val]
    return val


# ---------------------------------------------------------------------------
# Abstract base
# ---------------------------------------------------------------------------

class EventRecord(models.Model):
    """Abstract base for all event models.

    - Uses UUIDv7 primary keys (timestamp-sortable).
    - Append-only: save() raises on update, delete() always raises.
    """

    class Meta:
        abstract = True

    def save(self, *args, **kwargs):
        if self.pk and not kwargs.pop("_force_insert", False):
            using = kwargs.get("using") or self._state.db or event_db()
            if self.__class__.objects.using(using).filter(pk=self.pk).exists():
                raise RuntimeError(f"{self.__class__.__name__} records are immutable.")
        self._fit_columns()
        super().save(*args, **kwargs)

    def _fit_columns(self):
        """Shorten and clean values, as an event with odd content is better than none."""
        for field in self._meta.concrete_fields:
            if not isinstance(field, (models.CharField, models.TextField, models.JSONField)):
                continue
            val = _storable(getattr(self, field.attname))
            if isinstance(val, str) and field.max_length:
                val = val[:field.max_length]
            setattr(self, field.attname, val)

    def delete(self, *args, **kwargs):
        raise RuntimeError(f"{self.__class__.__name__} records cannot be deleted.")

    @property
    def timestamp(self) -> datetime | None:
        """Extract the datetime from the UUIDv7 primary key."""
        pk = getattr(self, "id", None) or getattr(self, "pk", None)
        if not pk:
            return None
        return pk.datetime

    def canonical_data(self) -> str:
        """Deterministic canonical JSON of all non-None concrete field values.

        Using JSON keyed by concrete field ``attname`` (sorted) with
        ``sort_keys=True`` avoids delimiter-collision ambiguity between
        adjacent fields and guarantees identical output before save, after
        save, and across database reloads.
        """
        payload = {}
        for field in sorted(self._meta.concrete_fields, key=lambda f: f.attname):
            val = getattr(self, field.attname)
            if val is None:
                continue
            payload[field.attname] = _canonical_value(val)
        return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


# ---------------------------------------------------------------------------
# EventCategory
# ---------------------------------------------------------------------------

class EventCategory(EventRecord):
    """Categorises events (e.g. Authentication, Document, Access Control)."""

    class EventType(models.IntegerChoices):
        GENERAL = 1, "GeneralEvent"
        AUDIT = 2, "AuditEvent"
        AUTH = 3, "AuthEvent"
        ACCESS = 4, "AccessEvent"

    id = models.AutoField(primary_key=True)
    name = models.CharField(max_length=255, unique=True)
    etype = models.IntegerField(choices=EventType.choices, default=EventType.GENERAL)

    class Meta:
        verbose_name_plural = "event categories"
        ordering = ["id"]

    def __str__(self) -> str:
        return self.name

    def save(self, *args, **kwargs):
        # Categories are mutable reference data, not immutable events
        models.Model.save(self, *args, **kwargs)

    def delete(self, *args, **kwargs):
        for related in ("audit_events", "auth_events", "access_events"):
            if getattr(self, related).exists():
                raise RuntimeError(f"Cannot delete category with associated {related}.")
        models.Model.delete(self, *args, **kwargs)


# ---------------------------------------------------------------------------
# EventReason
# ---------------------------------------------------------------------------

class EventReason(EventRecord):
    """Predefined or custom reasons for events."""

    id = models.AutoField(primary_key=True)
    action = models.CharField(max_length=150)
    category = models.ForeignKey(
        EventCategory, on_delete=models.PROTECT, related_name="reasons",
    )
    state_before_change = models.CharField(max_length=100, blank=True, default="")
    state_after_change = models.CharField(max_length=100, blank=True, default="")
    sort_order = models.IntegerField(default=0)
    reason_code = models.CharField(max_length=100, unique=True)
    reason_text = models.TextField()
    reason_template = models.TextField(blank=True, null=True)
    archived_at = models.DateTimeField(null=True, blank=True, default=None)

    class Meta:
        ordering = ["sort_order", "id"]

    def __str__(self) -> str:
        return f"{self.reason_code}: {self.reason_text}"

    def save(self, *args, **kwargs):
        # Reasons are mutable reference data
        models.Model.save(self, *args, **kwargs)

    def delete(self, *args, **kwargs):
        for related in ("audit_events", "auth_events", "access_events"):
            if getattr(self, related).exists():
                raise RuntimeError(f"Cannot delete reason with associated {related}.")
        models.Model.delete(self, *args, **kwargs)


# ---------------------------------------------------------------------------
# Shared fields mixin
# ---------------------------------------------------------------------------

class _CommonEventFields(models.Model):
    """Fields shared by AuditEvent, AuthEvent, and AccessEvent."""

    id = UUIDField(primary_key=True, editable=False, version=7, verbose_name="ID")
    user_id = UUIDField(null=True, blank=True, db_index=True)
    user_login = models.CharField(max_length=150, blank=True, default="")
    user_name = models.CharField(max_length=255, blank=True, default="")
    # Impersonation: the superuser who is acting on behalf of user_id
    impersonator_id = UUIDField(null=True, blank=True, db_index=True)
    impersonator_login = models.CharField(max_length=150, blank=True, default="")
    impersonator_name = models.CharField(max_length=255, blank=True, default="")
    action = models.IntegerField(db_index=True)
    category = models.ForeignKey(
        EventCategory, on_delete=models.PROTECT, related_name="%(class)ss",
    )
    description = models.TextField(blank=True, default="")
    reason = models.ForeignKey(
        EventReason, on_delete=models.PROTECT, null=True, blank=True,
        related_name="%(class)ss",
    )
    reason_custom_text = models.TextField(blank=True, null=True)
    remote_ip = models.CharField(max_length=45, blank=True, default="")
    client_os = models.CharField(max_length=255, blank=True, default="")
    client_browser = models.CharField(max_length=255, blank=True, default="")
    request_uuid = models.UUIDField(null=True, blank=True)
    request_path = models.CharField(max_length=2048, blank=True, default="")

    class Meta:
        abstract = True


# ---------------------------------------------------------------------------
# AuditEvent — data change tracking
# ---------------------------------------------------------------------------

class AuditEvent(_CommonEventFields, EventRecord):
    """Records all data changes (create, update, delete, link, unlink)."""

    class Action(models.IntegerChoices):
        CREATE = 1, "Create"
        UPDATE = 2, "Update"
        DELETE = 3, "Delete"
        LINK = 4, "Link"
        UNLINK = 5, "Unlink"

    class SignatureMeaning(models.IntegerChoices):
        DELETION_APPROVED = 1, "Deletion Approved"
        AUTHORED = 2, "Authored"
        REVIEWED = 3, "Reviewed"
        CHANGE_APPROVED = 4, "Change Approved"

    # Polymorphic reference to the audited record
    db_name = models.CharField(max_length=255, blank=True, default="")
    table_name = models.CharField(max_length=255, db_index=True)
    object_id = models.CharField(max_length=64, db_index=True)

    # Optional project grouping
    project_id = UUIDField(null=True, blank=True, db_index=True)

    signature_meaning = models.IntegerField(
        choices=SignatureMeaning.choices, null=True, blank=True,
    )

    # Change data
    object_changes = models.JSONField(default=list)
    object_before_change = models.JSONField(null=True, blank=True)
    object_after_change = models.JSONField(null=True, blank=True)
    state_before_change = models.CharField(max_length=100, blank=True, null=True)
    state_after_change = models.CharField(max_length=100, blank=True, null=True)

    class Meta:
        ordering = ["id"]

    def __str__(self) -> str:
        return f"AuditEvent {self.id} ({self.get_action_display()} {self.table_name})"

    def get_action_display(self):
        try:
            return self.Action(self.action).label
        except (ValueError, KeyError):
            return str(self.action)


class AuditEventChecksum(EventRecord):
    """SHA-512 hash chain for AuditEvent integrity."""

    id = UUIDField(primary_key=True, editable=False, version=7, verbose_name="ID")
    entry = models.CharField(max_length=DIGEST_HEX_LENGTH)
    global_chain = models.CharField(max_length=DIGEST_HEX_LENGTH)
    project_chain = models.CharField(max_length=DIGEST_HEX_LENGTH, blank=True, default="")

    class Meta:
        pass


# ---------------------------------------------------------------------------
# AuthEvent — authentication events
# ---------------------------------------------------------------------------

class AuthEvent(_CommonEventFields, EventRecord):
    """Records authentication events (login, logout, password changes, etc.)."""

    class Action(models.IntegerChoices):
        SIGN_IN = 11, "Sign in"
        SIGN_OUT = 12, "Sign out"
        PASSWORD_RESET_REQUEST = 21, "Password reset request"
        PASSWORD_CHANGED = 22, "Password changed"
        USER_LOCKED = 25, "User locked"
        UNAUTHORIZED_ACCESS = 31, "Unauthorized access attempt"
        UNSUPPORTED_BROWSER = 35, "Unsupported browser"
        SIGN_IN_TRAP = 41, "Sign in trap"
        UPLOAD_ABORT = 91, "Upload abort"

    db_name = models.CharField(max_length=255, blank=True, default="")

    class Meta:
        ordering = ["id"]

    def __str__(self) -> str:
        return f"AuthEvent {self.id} ({self.get_action_display()})"

    def get_action_display(self):
        try:
            return self.Action(self.action).label
        except (ValueError, KeyError):
            return str(self.action)


class AuthEventChecksum(EventRecord):
    """SHA-512 hash chain for AuthEvent integrity."""

    id = UUIDField(primary_key=True, editable=False, version=7, verbose_name="ID")
    entry = models.CharField(max_length=DIGEST_HEX_LENGTH)
    global_chain = models.CharField(max_length=DIGEST_HEX_LENGTH)

    class Meta:
        pass


# ---------------------------------------------------------------------------
# AccessEvent — record access tracking
# ---------------------------------------------------------------------------

class AccessEvent(_CommonEventFields, EventRecord):
    """Records access to electronic records (view, download, export)."""

    class Action(models.IntegerChoices):
        VIEW = 101, "View"
        PREVIEW = 102, "Pre-view"
        HISTORY_VIEW = 103, "History view"
        EDIT = 104, "Edit"
        DOWNLOAD = 110, "Download"
        EXPORT = 120, "Export"

    # Polymorphic reference to the accessed record
    db_name = models.CharField(max_length=255, blank=True, default="")
    table_name = models.CharField(max_length=255, db_index=True)
    object_id = models.CharField(max_length=64, db_index=True)

    # Project context
    project_id = UUIDField(null=True, blank=True, db_index=True)

    class Meta:
        ordering = ["id"]

    def __str__(self) -> str:
        return f"AccessEvent {self.id} ({self.get_action_display()} {self.table_name})"

    def get_action_display(self):
        try:
            return self.Action(self.action).label
        except (ValueError, KeyError):
            return str(self.action)


class AccessEventChecksum(EventRecord):
    """SHA-512 hash chain for AccessEvent integrity."""

    id = UUIDField(primary_key=True, editable=False, version=7, verbose_name="ID")
    entry = models.CharField(max_length=DIGEST_HEX_LENGTH)
    global_chain = models.CharField(max_length=DIGEST_HEX_LENGTH)
    project_chain = models.CharField(max_length=DIGEST_HEX_LENGTH, blank=True, default="")

    class Meta:
        pass


# ---------------------------------------------------------------------------
# Unified Event view — read-only UNION of all three event tables
# ---------------------------------------------------------------------------

class EventAction(models.IntegerChoices):
    """Merged action enum across all event types (Audit + Auth + Access)."""
    # AuditEvent actions
    CREATE = 1, "Create"
    UPDATE = 2, "Update"
    DELETE = 3, "Delete"
    LINK = 4, "Link"
    UNLINK = 5, "Unlink"
    # AuthEvent actions
    SIGN_IN = 11, "Sign in"
    SIGN_OUT = 12, "Sign out"
    PASSWORD_RESET_REQUEST = 21, "Password reset request"
    PASSWORD_CHANGED = 22, "Password changed"
    USER_LOCKED = 25, "User locked"
    UNAUTHORIZED_ACCESS = 31, "Unauthorized access attempt"
    UNSUPPORTED_BROWSER = 35, "Unsupported browser"
    SIGN_IN_TRAP = 41, "Sign in trap"
    UPLOAD_ABORT = 91, "Upload abort"
    # AccessEvent actions
    VIEW = 101, "View"
    PREVIEW = 102, "Pre-view"
    HISTORY_VIEW = 103, "History view"
    EDIT = 104, "Edit"
    DOWNLOAD = 110, "Download"
    EXPORT = 120, "Export"


class Event(models.Model):
    """Unmanaged model backed by the ``events`` database view.

    The view is a UNION ALL of audit_events, auth_events, and access_events
    with a discriminator column ``event_type``.  Created via RunSQL in the
    migration ``0002_events_view``.
    """

    id = UUIDField(primary_key=True, editable=False, version=7, verbose_name="ID")
    event_type = models.CharField(max_length=10)

    # Common fields
    user_id = UUIDField(null=True, blank=True, db_index=True)
    user_login = models.CharField(max_length=150, blank=True, default="")
    user_name = models.CharField(max_length=255, blank=True, default="")
    impersonator_id = UUIDField(null=True, blank=True)
    impersonator_login = models.CharField(max_length=150, blank=True, default="")
    impersonator_name = models.CharField(max_length=255, blank=True, default="")
    action = models.IntegerField()
    category_id = models.IntegerField(null=True, blank=True)
    description = models.TextField(blank=True, default="")
    reason_id = models.IntegerField(null=True, blank=True)
    reason_custom_text = models.TextField(blank=True, null=True)
    remote_ip = models.CharField(max_length=45, blank=True, default="")
    client_os = models.CharField(max_length=255, blank=True, default="")
    client_browser = models.CharField(max_length=255, blank=True, default="")
    request_uuid = models.CharField(max_length=32, blank=True, default="")
    request_path = models.CharField(max_length=2048, blank=True, default="")

    # AuditEvent + AccessEvent only
    db_name = models.CharField(max_length=255, blank=True, null=True)
    table_name = models.CharField(max_length=255, blank=True, null=True)
    object_id = models.CharField(max_length=64, blank=True, null=True)
    project_id = UUIDField(null=True, blank=True, db_index=True)

    # AuditEvent only
    signature_meaning = models.IntegerField(null=True, blank=True)
    object_changes = models.JSONField(null=True, blank=True)
    object_before_change = models.JSONField(null=True, blank=True)
    object_after_change = models.JSONField(null=True, blank=True)
    state_before_change = models.CharField(max_length=100, blank=True, null=True)
    state_after_change = models.CharField(max_length=100, blank=True, null=True)

    class Meta:
        managed = False
        ordering = ["id"]

    def __str__(self) -> str:
        return f"Event {self.id} ({self.event_type})"

    @property
    def timestamp(self) -> datetime | None:
        if not self.id:
            return None
        return self.id.datetime
