"""Automatic audit event tracking via Django signals.

Connects pre_save/post_save/pre_delete/post_delete signals to all registered
models, creating AuditEvent records with full before/after JSON snapshots
and HashDiff-format change lists.
"""
from __future__ import annotations

import base64
import logging
import threading
from datetime import date, datetime
from decimal import Decimal
from typing import Any
from uuid import UUID

from django.db import models
from django.db.models.signals import m2m_changed, post_delete, post_save, pre_delete, pre_save

from django_events.conf import event_db
from django_events.middleware import get_current_request, get_current_user, get_user_context, get_request_context, get_impersonation_context
from django_events.models import AuditEvent, EventCategory

logger = logging.getLogger(__name__)

# Thread-local storage for pre_save/pre_delete and M2M pre-signal snapshots.
_snapshot_locals = threading.local()


def _pre_snapshots() -> dict[tuple[str, str], dict]:
    store = getattr(_snapshot_locals, "pre_snapshots", None)
    if store is None:
        store = {}
        _snapshot_locals.pre_snapshots = store
    return store


def _m2m_pre_snapshots() -> dict[tuple[str, str, str], list]:
    store = getattr(_snapshot_locals, "m2m_pre_snapshots", None)
    if store is None:
        store = {}
        _snapshot_locals.m2m_pre_snapshots = store
    return store


# Registry: model class -> category name
_tracked_models: dict[type, str] = {}

# Registry: model class -> set of field names to exclude
_model_excluded_fields: dict[type, set[str]] = {}

# Fields to always exclude from snapshots (sensitive/noisy/internal)
GLOBAL_EXCLUDED_FIELDS: set[str] = {
    # Sensitive
    "password",
    "secret",
    "secret_key",
    "totp_secret",
    "api_secret",
    "passphrase",
    "private_key",
    "encrypted_private_key",
    "private_key_data",
    # Timestamps redundant with the AuditEvent's own UUIDv7-encoded occurrence time.
    # `created_at`/`created` fire once on insert; `updated_at`/`modified` change on every save.
    # Both Django-style (created_at/updated_at) and django-x509-style (created/modified) names.
    "created_at",
    "updated_at",
    "created",
    "modified",
    "last_login",
}

# Models with a 'status' or 'state' field for state tracking
STATE_FIELDS = ("status", "state")

# Models with a project FK for project_id tracking
PROJECT_FIELDS = ("project_id", "project")


def _excluded_fields_for(model: type) -> set[str]:
    """Return the combined set of excluded fields for a model."""
    return GLOBAL_EXCLUDED_FIELDS | _model_excluded_fields.get(model, set())


# ---------------------------------------------------------------------------
# Serialization helpers
# ---------------------------------------------------------------------------

def _serialize_value(value: Any) -> Any:
    """Convert a field value to a JSON-safe representation."""
    from pathlib import PurePath

    if value is None:
        return None
    if isinstance(value, datetime):
        return value.isoformat()
    if isinstance(value, date):
        return value.isoformat()
    if isinstance(value, Decimal):
        return str(value)
    if isinstance(value, UUID):
        return str(value)
    if isinstance(value, PurePath):
        return str(value)
    if isinstance(value, (bytes, bytearray, memoryview)):
        # Base64-encode so the value survives JSON serialization and stays
        # comparable in diffs.  Sensitive binary fields (keys, nonces, CMS
        # blobs) should still be listed in the model's ``exclude`` set —
        # this encoding is only the safety net for fields that slip through.
        return base64.b64encode(bytes(value)).decode("ascii")
    if isinstance(value, (list, dict)):
        return value
    if isinstance(value, models.Model):
        return str(value.pk)
    if isinstance(value, (int, float, str, bool)):
        return value
    # Fallback — convert to string to guarantee JSON serializability
    return str(value)


def _model_to_dict(instance: models.Model) -> dict[str, Any]:
    """Serialize a model instance to a JSON-safe dict of field values."""
    excluded = _excluded_fields_for(type(instance))
    data = {}
    for field in instance._meta.concrete_fields:
        if field.name in excluded:
            continue
        try:
            value = field.value_from_object(instance)
            data[field.name] = _serialize_value(value)
        except Exception:
            pass
    return data


def _compute_diff(before: dict | None, after: dict | None) -> list:
    """Compute a HashDiff-format change list between before and after dicts.

    Returns a list of tuples like the Ruby HashDiff gem:
      ["~", "field_name", old_value, new_value]  — changed
      ["+", "field_name", new_value]              — added
      ["-", "field_name", old_value]              — removed
    """
    if before is None:
        before = {}
    if after is None:
        after = {}

    changes = []
    all_keys = sorted(set(before.keys()) | set(after.keys()))

    for key in all_keys:
        if key in GLOBAL_EXCLUDED_FIELDS:
            continue
        old_val = before.get(key)
        new_val = after.get(key)

        if key not in before:
            changes.append(["+", key, new_val])
        elif key not in after:
            changes.append(["-", key, old_val])
        elif old_val != new_val:
            changes.append(["~", key, old_val, new_val])

    return changes


def _get_state(instance: models.Model) -> str | None:
    """Extract a status/state field value if present."""
    for field_name in STATE_FIELDS:
        if hasattr(instance, field_name):
            return str(getattr(instance, field_name) or "")
    return None


def _get_project_id(instance: models.Model):
    """Extract project_id from the instance if available."""
    for field_name in PROJECT_FIELDS:
        val = getattr(instance, field_name, None)
        if val is not None:
            if hasattr(val, "pk"):
                return val.pk
            return val
    return None


def _snapshot_key(instance: models.Model) -> tuple[str, str]:
    """Unique key for storing pre-save/pre-delete snapshots."""
    return (instance.__class__.__name__, str(instance.pk))


def _format_value(value: Any) -> str:
    """Format a field value for the description."""
    if value is None:
        return ""
    if isinstance(value, str):
        return f"'{value}'"
    return str(value)


def _generate_description(
    action_label: str,
    category_name: str,
    before: dict | None,
    after: dict | None,
    changes: list,
) -> str:
    """Generate a human-readable description for an event.

    Format:
      Create Category:

      [data]
      field (added): 'value'
      ...

      Update Category:

      [data]
      field (changed): 'old' → 'new'
      ...

      Delete Category:

      [data]
      field (deleted): 'value'
      ...
    """
    header = f"{action_label} {category_name}"

    if action_label == "Create" and after:
        lines = []
        for key in sorted(after.keys()):
            if key in GLOBAL_EXCLUDED_FIELDS:
                continue
            lines.append(f"{key} (added): {_format_value(after[key])}")
        if lines:
            return f"{header}:\n\n[data]\n" + "\n".join(lines)
        return header

    if action_label == "Update" and changes:
        lines = []
        for change in changes:
            op = change[0]
            field = change[1]
            if op == "~":
                lines.append(f"{field} (changed): {_format_value(change[2])} → {_format_value(change[3])}")
            elif op == "+":
                lines.append(f"{field} (added): {_format_value(change[2])}")
            elif op == "-":
                lines.append(f"{field} (deleted): {_format_value(change[2])}")
        if lines:
            return f"{header}:\n\n[data]\n" + "\n".join(lines)
        return header

    if action_label == "Delete" and before:
        lines = []
        for key in sorted(before.keys()):
            if key in GLOBAL_EXCLUDED_FIELDS:
                continue
            lines.append(f"{key} (deleted): {_format_value(before[key])}")
        if lines:
            return f"{header}:\n\n[data]\n" + "\n".join(lines)
        return header

    return header


def _get_category(category_name: str) -> EventCategory:
    """Get or create an EventCategory."""
    cat, _ = EventCategory.objects.using(event_db()).get_or_create(
        name=category_name,
        defaults={"etype": EventCategory.EventType.AUDIT},
    )
    return cat


def _user_fields(user=None) -> dict[str, Any]:
    """Extract user fields for the event. Falls back to thread-local request."""
    return get_user_context(user)


def _request_fields(request=None) -> dict[str, str]:
    """Extract request fields for the event. Falls back to thread-local request."""
    return get_request_context(request)


def _impersonation_fields(request=None) -> dict[str, Any]:
    """Extract impersonator fields. Falls back to thread-local request."""
    return get_impersonation_context(request)


# ---------------------------------------------------------------------------
# Signal handlers
# ---------------------------------------------------------------------------

def _on_pre_save(sender, instance, **kwargs):
    """Capture the before-state of an object being saved."""
    if instance.pk is None:
        return  # New object, no before state

    # Skip raw saves (e.g. loaddata fixtures)
    if kwargs.get("raw"):
        return

    try:
        old = sender.objects.using(instance._state.db or "default").get(pk=instance.pk)
        _pre_snapshots()[_snapshot_key(instance)] = _model_to_dict(old)
    except sender.DoesNotExist:
        pass  # New object with manually set PK
    except Exception:
        logger.debug("Failed to capture pre-save snapshot for %s %s", sender.__name__, instance.pk, exc_info=True)


def _on_post_save(sender, instance, created, **kwargs):
    """Create an AuditEvent after an object is saved."""
    if kwargs.get("raw"):
        return

    category_name = _tracked_models.get(sender)
    if not category_name:
        return

    key = _snapshot_key(instance)
    before = _pre_snapshots().pop(key, None)
    after = _model_to_dict(instance)

    if created:
        action = AuditEvent.Action.CREATE
        changes = _compute_diff(None, after)
        state_before = None
    else:
        action = AuditEvent.Action.UPDATE
        changes = _compute_diff(before, after)
        if not changes:
            return  # No actual changes, skip event
        state_before = None
        if before:
            for state_field in STATE_FIELDS:
                if state_field in before:
                    state_before = str(before[state_field] or "")
                    break

    state_after = _get_state(instance)

    try:
        event = AuditEvent(
            action=action,
            table_name=instance._meta.db_table,
            object_id=str(instance.pk),
            category=_get_category(category_name),
            project_id=_get_project_id(instance),
            description=_generate_description(
                "Create" if created else "Update", category_name,
                before, after, changes,
            ),
            object_changes=changes,
            object_before_change=before if not created else None,
            object_after_change=after,
            state_before_change=state_before,
            state_after_change=state_after,
            **_user_fields(),
            **_impersonation_fields(),
            **_request_fields(),
        )
        event.save(using=event_db())
    except Exception:
        logger.exception("Failed to create AuditEvent for %s %s", category_name, instance.pk)


def _on_pre_delete(sender, instance, **kwargs):
    """Capture the state of an object about to be deleted."""
    _pre_snapshots()[_snapshot_key(instance)] = _model_to_dict(instance)


def _on_post_delete(sender, instance, **kwargs):
    """Create an AuditEvent after an object is deleted."""
    if kwargs.get("raw"):
        return

    category_name = _tracked_models.get(sender)
    if not category_name:
        return

    key = _snapshot_key(instance)
    before = _pre_snapshots().pop(key, None)

    try:
        event = AuditEvent(
            action=AuditEvent.Action.DELETE,
            table_name=instance._meta.db_table,
            object_id=str(instance.pk),
            category=_get_category(category_name),
            project_id=_get_project_id(instance),
            description=_generate_description("Delete", category_name, before, None, []),
            object_changes=[],
            object_before_change=before,
            object_after_change=None,
            state_before_change=_get_state(instance) if before else None,
            state_after_change=None,
            **_user_fields(),
            **_impersonation_fields(),
            **_request_fields(),
        )
        event.save(using=event_db())
    except Exception:
        logger.exception("Failed to create AuditEvent for %s delete %s", category_name, instance.pk)


# ---------------------------------------------------------------------------
# M2M signal handlers
# ---------------------------------------------------------------------------

def _m2m_field_for_through(instance: models.Model, sender: type):
    """Find the M2M field on *instance* whose intermediate (through) model is *sender*."""
    for field in instance._meta.many_to_many:
        if field.remote_field.through == sender:
            return field
    return None


def _on_m2m_changed(sender, instance, action, pk_set, model, **kwargs):
    """Track M2M changes as LINK/UNLINK AuditEvents with full before/after state."""
    field = _m2m_field_for_through(instance, sender)
    if field is None:
        return

    field_name = field.name
    key = (instance.__class__.__name__, str(instance.pk), field_name)

    # Pre-signals: capture state before the change
    if action in ("pre_add", "pre_remove", "pre_clear"):
        try:
            current = sorted(
                getattr(instance, field_name).values_list("pk", flat=True)
            )
        except Exception:
            current = []
        _m2m_pre_snapshots()[key] = current
        return

    # Post-signals: create event
    if action not in ("post_add", "post_remove", "post_clear"):
        return

    before = _m2m_pre_snapshots().pop(key, [])

    try:
        after = sorted(
            getattr(instance, field_name).values_list("pk", flat=True)
        )
    except Exception:
        after = []

    if before == after:
        return

    event_action = AuditEvent.Action.LINK if action == "post_add" else AuditEvent.Action.UNLINK
    changes = [["~", field_name, before, after]]
    category_name = _tracked_models.get(type(instance), instance.__class__.__name__)
    action_label = "Link" if event_action == AuditEvent.Action.LINK else "Unlink"
    description = f"{action_label} {category_name}: {field_name} {before} \u2192 {after}"

    try:
        event = AuditEvent(
            action=event_action,
            table_name=instance._meta.db_table,
            object_id=str(instance.pk),
            category=_get_category(category_name),
            project_id=_get_project_id(instance),
            description=description,
            object_changes=changes,
            object_before_change={field_name: before},
            object_after_change={field_name: after},
            state_before_change=None,
            state_after_change=None,
            **_user_fields(),
            **_impersonation_fields(),
            **_request_fields(),
        )
        event.save(using=event_db())
    except Exception:
        logger.exception(
            "Failed to create M2M AuditEvent for %s.%s", category_name, field_name,
        )


def register_m2m(model: type):
    """Register all auto-created M2M through tables on *model* for LINK/UNLINK tracking."""
    for field in model._meta.many_to_many:
        through = field.remote_field.through
        if through._meta.auto_created:
            m2m_changed.connect(_on_m2m_changed, sender=through, weak=False)


# ---------------------------------------------------------------------------
# Registration
# ---------------------------------------------------------------------------

def register(
    model: type,
    category_name: str | None = None,
    exclude: set[str] | None = None,
):
    """Register a model for automatic audit tracking.

    Args:
        model: The Django model class to track.
        category_name: EventCategory name. Defaults to the model's class name.
        exclude: Additional field names to exclude from snapshots and diffs
                 for this model (on top of GLOBAL_EXCLUDED_FIELDS).
    """
    name = category_name or model.__name__
    _tracked_models[model] = name
    if exclude:
        _model_excluded_fields[model] = set(exclude)

    pre_save.connect(_on_pre_save, sender=model, weak=False)
    post_save.connect(_on_post_save, sender=model, weak=False)
    pre_delete.connect(_on_pre_delete, sender=model, weak=False)
    post_delete.connect(_on_post_delete, sender=model, weak=False)


def register_all():
    """Register models for audit change-tracking. Called from EventConfig.ready().

    Always registers the project's user model (passwords/last_login
    excluded), ``auth.Group`` and, when django-guardian is installed, its
    object-permission rows. Domain models come from the consumer's
    ``settings.EVENT_TRACKED_MODELS`` — see ``django_events.conf`` for the
    entry format. Unknown models/apps are skipped with a debug log, so a
    partial deployment never breaks startup.
    """
    from django.apps import apps
    from django.contrib.auth import get_user_model
    from django.contrib.auth.models import Group

    from django_events.conf import tracked_models

    User = get_user_model()

    # --- Auth models (always present) -------------------------------------
    register(User, "User", exclude={"last_login", "password"})
    register(Group, "Group")
    register_m2m(User)

    # --- Guardian object-level permissions (optional) ---------------------
    try:
        from guardian.models import GroupObjectPermission, UserObjectPermission
        register(UserObjectPermission, "Permission")
        register(GroupObjectPermission, "Permission")
    except ImportError:
        logger.debug("django-guardian not installed; skipping", exc_info=True)

    # --- Consumer-declared domain models ----------------------------------
    for entry in tracked_models():
        if isinstance(entry, str):
            entry = {"model": entry}
        label = entry.get("model")
        try:
            model = apps.get_model(label)
        except (LookupError, ValueError):
            logger.debug("EVENT_TRACKED_MODELS: %r unavailable; skipping", label, exc_info=True)
            continue
        if model is None:
            continue
        register(model, entry.get("category"), exclude=set(entry.get("exclude") or ()))
        if entry.get("m2m"):
            register_m2m(model)
