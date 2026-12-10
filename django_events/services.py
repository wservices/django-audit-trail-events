"""Service functions for creating event records.

These are the primary entry points for application code to log events.
All events are written to the dedicated events database.
"""
from __future__ import annotations

from typing import Any

from django.http import HttpRequest

from django_events.conf import event_db, event_db_name
from django_events.middleware import get_user_context, get_request_context, get_impersonation_context
from django_events.models import (
    AccessEvent,
    AuditEvent,
    AuthEvent,
    EventCategory,
)


def _user_context_with_actor(user, actor_label: str | None) -> dict:
    """User fields for the event, with a machine-actor fallback.

    When no authenticated user can be resolved (system call, API token,
    Celery worker) and ``actor_label`` is given, it lands in ``user_name``
    so the row still carries an attributable actor.
    """
    context = get_user_context(user)
    if actor_label is not None and not context.get("user_id") and not context.get("user_login"):
        context["user_name"] = actor_label
    return context

def _resolve_db_name(db_name: str | None) -> str:
    """Logical DB label written into rows; falls back to ``EVENT_DB_NAME``."""
    return event_db_name() if db_name is None else db_name


def _get_or_create_category(name: str, etype: int) -> EventCategory:
    cat, _ = EventCategory.objects.using(event_db()).get_or_create(
        name=name, defaults={"etype": etype},
    )
    return cat


# ---------------------------------------------------------------------------
# AuditEvent creation
# ---------------------------------------------------------------------------

def log_audit(
    *,
    action: int,
    table_name: str,
    object_id: str | int,
    category_name: str,
    user=None,
    request: HttpRequest | None = None,
    project_id: int | None = None,
    description: str = "",
    signature_meaning: int | None = None,
    object_changes: list | None = None,
    object_before_change: dict | None = None,
    object_after_change: dict | None = None,
    state_before_change: str | None = None,
    state_after_change: str | None = None,
    reason_id: int | None = None,
    reason_custom_text: str | None = None,
    db_name: str | None = None,
    actor_label: str | None = None,
) -> AuditEvent:
    """Create an AuditEvent for a data change.

    ``actor_label`` names a machine actor (token/service name) and is stored
    in ``user_name`` only when no authenticated user can be resolved.
    """
    category = _get_or_create_category(category_name, EventCategory.EventType.AUDIT)
    event = AuditEvent(
        action=action,
        db_name=_resolve_db_name(db_name),
        table_name=table_name,
        object_id=str(object_id),
        category=category,
        project_id=project_id,
        description=description,
        signature_meaning=signature_meaning,
        object_changes=object_changes or [],
        object_before_change=object_before_change,
        object_after_change=object_after_change,
        state_before_change=state_before_change,
        state_after_change=state_after_change,
        reason_id=reason_id,
        reason_custom_text=reason_custom_text,
        **_user_context_with_actor(user, actor_label),
        **get_impersonation_context(request),
        **get_request_context(request),
    )
    event.save(using=event_db())
    return event


# ---------------------------------------------------------------------------
# AuthEvent creation
# ---------------------------------------------------------------------------

def _auth_description(action: int, user, extra: str = "") -> str:
    """Generate an AuthEvent description.

    Format: "Full Name (#ID, login): action label"
    Without user: "action label" or "action label: extra"
    """
    action_label = AuthEvent.Action(action).label.lower()
    if user and getattr(user, "is_authenticated", False):
        full_name = user.get_full_name() if hasattr(user, "get_full_name") else ""
        name = full_name or getattr(user, "username", "")
        desc = f"{name} (#{user.pk}, {user.username}): {action_label}"
    else:
        desc = action_label
    if extra:
        desc = f"{desc}: {extra}" if ": " not in desc else f"{desc} — {extra}"
    return desc


def log_auth(
    *,
    action: int,
    user=None,
    request: HttpRequest | None = None,
    description: str = "",
    reason_id: int | None = None,
    reason_custom_text: str | None = None,
    db_name: str | None = None,
    actor_label: str | None = None,
) -> AuthEvent:
    """Create an AuthEvent for an authentication action.

    If description is empty, auto-generates it as:
    "Full Name (#ID, login): action label"

    ``actor_label`` names a machine actor and is stored in ``user_name``
    only when no authenticated user can be resolved.
    """
    # Determine category from action
    if action in (AuthEvent.Action.SIGN_IN, AuthEvent.Action.SIGN_OUT):
        category = _get_or_create_category("Authentication", EventCategory.EventType.AUTH)
    else:
        category = _get_or_create_category("Access Control", EventCategory.EventType.AUTH)

    if not description:
        description = _auth_description(action, user)

    event = AuthEvent(
        action=action,
        db_name=_resolve_db_name(db_name),
        category=category,
        description=description,
        reason_id=reason_id,
        reason_custom_text=reason_custom_text,
        **_user_context_with_actor(user, actor_label),
        **get_impersonation_context(request),
        **get_request_context(request),
    )
    event.save(using=event_db())
    return event


# ---------------------------------------------------------------------------
# AccessEvent creation
# ---------------------------------------------------------------------------

def log_access(
    *,
    action: int,
    table_name: str,
    object_id: str | int,
    category_name: str,
    user=None,
    request: HttpRequest | None = None,
    project_id: int | None = None,
    description: str = "",
    reason_id: int | None = None,
    reason_custom_text: str | None = None,
    db_name: str | None = None,
    actor_label: str | None = None,
) -> AccessEvent:
    """Create an AccessEvent for record access.

    When *description* is omitted, it is auto-generated as
    ``"{action_label} {category_name}"``.

    ``actor_label`` names a machine actor and is stored in ``user_name``
    only when no authenticated user can be resolved.
    """
    category = _get_or_create_category(category_name, EventCategory.EventType.ACCESS)
    action_label = AccessEvent.Action(action).label
    event = AccessEvent(
        action=action,
        db_name=_resolve_db_name(db_name),
        table_name=table_name,
        object_id=str(object_id),
        category=category,
        project_id=project_id,
        description=description or f"{action_label} {category_name}",
        reason_id=reason_id,
        reason_custom_text=reason_custom_text,
        **_user_context_with_actor(user, actor_label),
        **get_impersonation_context(request),
        **get_request_context(request),
    )
    event.save(using=event_db())
    return event
