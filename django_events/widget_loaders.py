"""Event widget loaders.

* ``widgets.recent_audit_events`` — last N ``AuditEvent`` rows the user is
  allowed to see (gated by ``event.view_auditevent``).  The events DB is
  the system-of-record; this is a thin read-only window onto it.
"""
from __future__ import annotations

from rest_framework.exceptions import PermissionDenied

# A ``widgets`` app is an optional consumer integration.  Guard the
# imports with no-op fallbacks so this module (and anything that imports it,
# including ``event.apps.ready``) loads cleanly whether or not ``widgets`` is
# installed.  When ``widgets`` is present the real registry is used; when it
# is absent the loader below is simply never registered.
try:  # pragma: no cover - exercised only when the widgets app is installed
    from widgets.config_schema import ConfigField, register_config_schema
    from widgets.registry import register_loader
    WIDGETS_AVAILABLE = True
except ImportError:
    WIDGETS_AVAILABLE = False

    class ConfigField:  # minimal stub so the schema call below is a no-op
        def __init__(self, *args, **kwargs):
            pass

    def register_config_schema(*args, **kwargs):
        return None

    def register_loader(*args, **kwargs):
        def _decorator(func):
            return func
        return _decorator

register_config_schema("widgets.recent_audit_events", [
    ConfigField(
        key="limit", type="integer", label="Limit", default=10,
        min=1, max=50,
        description="Maximum number of audit events to show.",
    ),
])


def _config_limit(config: dict, default: int = 10) -> int:
    try:
        n = int(config.get("limit", default))
    except (TypeError, ValueError):
        return default
    return max(1, min(n, 50))


@register_loader("widgets.recent_audit_events")
def load_recent_audit_events(user, widget, config):
    from django_events.models import AuditEvent

    if not (user.is_superuser or user.has_perm("django_events.view_auditevent")):
        raise PermissionDenied("Insufficient permissions to view audit events.")

    limit = _config_limit(config)
    qs = (
        AuditEvent.objects
        .select_related("category")
        .order_by("-id")[:limit]
    )
    items = []
    for ev in qs:
        ts = ev.timestamp
        items.append({
            "id": str(ev.id),
            "action": ev.get_action_display(),
            "category": ev.category.name if ev.category_id else "",
            "table_name": ev.table_name or "",
            "object_id": ev.object_id or "",
            "user_name": ev.user_name or ev.user_login or "",
            "occurred_at": ts.isoformat() if ts else None,
        })
    return {
        "count": len(items),
        "items": items,
        "url": "/audit",
    }
