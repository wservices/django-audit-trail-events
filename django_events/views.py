"""Event audit trail API endpoints."""
from __future__ import annotations

from django.db.models import Q
from django.http import HttpResponse
from rest_framework import serializers as drf_serializers, viewsets
from rest_framework.decorators import action
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response

from django_events.fields import UUID7
from django_events.conf import event_db
from django_events.permissions import ModelPermission, effective_user
from django_events.models import AuditEvent, AuthEvent, AccessEvent, Event, EventAction, EventCategory


# Mapping of unified-view ``event_type`` discriminator → the model perm
# that grants visibility to *all* rows of that type (rather than just
# rows belonging to the requesting user).
_EVENT_TYPE_PERMS: dict[str, str] = {
    "audit":  "event.view_auditevent",
    "auth":   "event.view_authevent",
    "access": "event.view_accessevent",
}


def viewable_event_types(user) -> list[str]:
    """Return the ``event_type`` discriminators ``user`` can see in full.

    Superusers see everything; others see types matching the per-model
    ``view_<model>`` permission (granted via group or directly). Used by
    the unified ``/api/event/events/`` endpoint to OR in type-wide
    visibility on top of the default "own events only" filter.
    """
    if not user or not user.is_authenticated:
        return []
    if user.is_superuser:
        return list(_EVENT_TYPE_PERMS.keys())
    return [etype for etype, perm in _EVENT_TYPE_PERMS.items() if user.has_perm(perm)]


# ---------------------------------------------------------------------------
# Serializers
# ---------------------------------------------------------------------------

class AuditEventSerializer(drf_serializers.Serializer):
    id = drf_serializers.CharField(read_only=True)
    timestamp = drf_serializers.SerializerMethodField()
    event_type = drf_serializers.SerializerMethodField()
    action = drf_serializers.SerializerMethodField()
    db_name = drf_serializers.CharField()
    table_name = drf_serializers.CharField()
    object_id = drf_serializers.CharField()
    # user_id / project_id are UUIDs (UUID7) in the events DB. They MUST
    # serialize as strings — declaring them as IntegerField makes DRF coerce
    # the UUID to its 128-bit integer form, which JavaScript then truncates
    # to a Number (e.g. "2.1458994254482167e+36").
    project_id = drf_serializers.UUIDField()
    user_id = drf_serializers.UUIDField()
    user_login = drf_serializers.CharField()
    user_name = drf_serializers.CharField()
    category_id = drf_serializers.IntegerField(source="category.id")
    category_name = drf_serializers.CharField(source="category.name")
    description = drf_serializers.CharField()
    signature_meaning = drf_serializers.IntegerField()
    object_changes = drf_serializers.JSONField()
    object_before_change = drf_serializers.JSONField()
    object_after_change = drf_serializers.JSONField()
    state_before_change = drf_serializers.CharField()
    state_after_change = drf_serializers.CharField()
    remote_ip = drf_serializers.CharField()
    request_path = drf_serializers.CharField()

    def get_timestamp(self, obj) -> str | None:
        ts = obj.timestamp
        return ts.isoformat() if ts else None

    def get_event_type(self, obj) -> str:
        return "audit"

    def get_action(self, obj) -> str:
        return obj.get_action_display()


class AuthEventSerializer(drf_serializers.Serializer):
    id = drf_serializers.CharField(read_only=True)
    timestamp = drf_serializers.SerializerMethodField()
    event_type = drf_serializers.SerializerMethodField()
    action = drf_serializers.SerializerMethodField()
    user_id = drf_serializers.UUIDField()
    user_login = drf_serializers.CharField()
    user_name = drf_serializers.CharField()
    category_id = drf_serializers.IntegerField(source="category.id")
    category_name = drf_serializers.CharField(source="category.name")
    description = drf_serializers.CharField()
    remote_ip = drf_serializers.CharField()
    request_path = drf_serializers.CharField()

    def get_timestamp(self, obj) -> str | None:
        ts = obj.timestamp
        return ts.isoformat() if ts else None

    def get_event_type(self, obj) -> str:
        return "auth"

    def get_action(self, obj) -> str:
        return obj.get_action_display()


class AccessEventSerializer(drf_serializers.Serializer):
    id = drf_serializers.CharField(read_only=True)
    timestamp = drf_serializers.SerializerMethodField()
    event_type = drf_serializers.SerializerMethodField()
    action = drf_serializers.SerializerMethodField()
    db_name = drf_serializers.CharField()
    table_name = drf_serializers.CharField()
    object_id = drf_serializers.CharField()
    project_id = drf_serializers.UUIDField()
    user_id = drf_serializers.UUIDField()
    user_login = drf_serializers.CharField()
    user_name = drf_serializers.CharField()
    category_id = drf_serializers.IntegerField(source="category.id")
    category_name = drf_serializers.CharField(source="category.name")
    description = drf_serializers.CharField()
    remote_ip = drf_serializers.CharField()
    request_path = drf_serializers.CharField()

    def get_timestamp(self, obj) -> str | None:
        ts = obj.timestamp
        return ts.isoformat() if ts else None

    def get_event_type(self, obj) -> str:
        return "access"

    def get_action(self, obj) -> str:
        return obj.get_action_display()


# ---------------------------------------------------------------------------
# ViewSets
# ---------------------------------------------------------------------------

class _EventViewSetMixin:
    """Common setup for event viewsets.

    Supports query params:
    - date_from / date_to — filter by UUIDv7 timestamp range (ISO date strings)
    - category — filter by category ID
    - action — filter by action integer
    - user_id — filter by user ID
    - project_id — filter by project ID (AuditEvent/AccessEvent only)
    """
    # ModelPermission maps SAFE_METHODS → ``view_<model>``. The viewsets
    # below are ReadOnly, so only the view perm matters: holders of
    # ``event.view_auditevent`` / ``view_authevent`` / ``view_accessevent``
    # can read the corresponding table; everyone else gets 403.
    permission_classes = [IsAuthenticated, ModelPermission]

    def get_queryset(self):
        qs = super().get_queryset().using(event_db()).select_related("category")
        params = self.request.query_params

        # Date range filtering via UUIDv7 prefix
        date_from = params.get("date_from")
        date_to = params.get("date_to")
        if date_from:
            qs = qs.filter(id__gte=UUID7.range_prefix(date_from, start=True))
        if date_to:
            qs = qs.filter(id__lte=UUID7.range_prefix(date_to, start=False))

        category = params.get("category")
        if category:
            qs = qs.filter(category_id=category)

        action = params.get("action")
        if action:
            qs = qs.filter(action=action)

        user_id = params.get("user_id")
        if user_id:
            qs = qs.filter(user_id=user_id)

        project_id = params.get("project_id")
        if project_id and hasattr(qs.model, "project_id"):
            qs = qs.filter(project_id=project_id)

        return qs


class AuditEventViewSet(_EventViewSetMixin, viewsets.ReadOnlyModelViewSet):
    queryset = AuditEvent.objects.all().order_by("-id")
    serializer_class = AuditEventSerializer


class AuthEventViewSet(_EventViewSetMixin, viewsets.ReadOnlyModelViewSet):
    queryset = AuthEvent.objects.all().order_by("-id")
    serializer_class = AuthEventSerializer


class AccessEventViewSet(_EventViewSetMixin, viewsets.ReadOnlyModelViewSet):
    queryset = AccessEvent.objects.all().order_by("-id")
    serializer_class = AccessEventSerializer


# ---------------------------------------------------------------------------
# Unified Event view — /api/event/events/
# ---------------------------------------------------------------------------

# Action label lookup from the merged EventAction enum
_ACTION_LABELS: dict[int, str] = {val: label for val, label in EventAction.choices}


class EventSerializer(drf_serializers.Serializer):
    id = drf_serializers.CharField(read_only=True)
    timestamp = drf_serializers.SerializerMethodField()
    event_type = drf_serializers.CharField()
    action = drf_serializers.SerializerMethodField()
    user_id = drf_serializers.UUIDField()
    user_login = drf_serializers.CharField()
    user_name = drf_serializers.CharField()
    category_id = drf_serializers.IntegerField()
    description = drf_serializers.CharField()
    remote_ip = drf_serializers.CharField()
    request_path = drf_serializers.CharField()
    db_name = drf_serializers.CharField()
    table_name = drf_serializers.CharField()
    object_id = drf_serializers.CharField()
    project_id = drf_serializers.UUIDField()
    signature_meaning = drf_serializers.IntegerField()
    object_changes = drf_serializers.JSONField()
    object_before_change = drf_serializers.JSONField()
    object_after_change = drf_serializers.JSONField()
    state_before_change = drf_serializers.CharField()
    state_after_change = drf_serializers.CharField()

    # Category name via annotation or manual lookup
    category_name = drf_serializers.SerializerMethodField()

    def get_timestamp(self, obj) -> str | None:
        ts = obj.timestamp
        return ts.isoformat() if ts else None

    def get_action(self, obj) -> str:
        return _ACTION_LABELS.get(obj.action, str(obj.action))

    def get_category_name(self, obj):
        cat_map = self.context.get("category_map", {})
        return cat_map.get(obj.category_id, "")


class EventViewSet(viewsets.ViewSet):
    """Unified read-only endpoint for all event types.

    Visibility rules:

    * Superusers see every event and can filter by ``user_id``.
    * Users holding ``event.view_auditevent`` / ``view_authevent`` /
      ``view_accessevent`` see *all* events of the corresponding type
      (Compliance Managers, auditors, …).
    * Everyone else sees only the events whose ``user_id`` matches their
      own — the audit-trail-of-me view rendered in their profile.

    A user with one of the per-type perms still sees their own events
    of the *other* types: visibility is the union of "my own" plus "all
    of any type I hold the view perm for."

    Supports the same query params as the individual event viewsets:
    date_from, date_to, category, action, event_type, project_id,
    user_id (superuser only).
    """
    permission_classes = [IsAuthenticated]

    def _filtered_queryset(self, request):
        """Apply filters from query params and return (queryset, filter_labels)."""
        qs = Event.objects.using(event_db()).all().order_by("-id")
        filters: dict[str, str] = {}

        user = effective_user(request)
        if not user.is_superuser:
            allowed_types = viewable_event_types(user)
            if allowed_types:
                qs = qs.filter(
                    Q(user_id=user.id) | Q(event_type__in=allowed_types)
                )
            else:
                qs = qs.filter(user_id=user.id)

        params = request.query_params

        date_from = params.get("date_from")
        date_to = params.get("date_to")
        if date_from:
            qs = qs.filter(id__gte=UUID7.range_prefix(date_from, start=True))
            filters["From"] = date_from
        if date_to:
            qs = qs.filter(id__lte=UUID7.range_prefix(date_to, start=False))
            filters["To"] = date_to

        event_type = params.get("event_type")
        if event_type:
            qs = qs.filter(event_type=event_type)
            filters["Event type"] = event_type

        category = params.get("category")
        if category:
            qs = qs.filter(category_id=category)
            cat_name = (
                EventCategory.objects.using(event_db())
                .filter(id=category)
                .values_list("name", flat=True)
                .first()
            )
            filters["Category"] = cat_name or str(category)

        action_param = params.get("action")
        if action_param:
            qs = qs.filter(action=action_param)
            filters["Action"] = action_param

        project_id = params.get("project_id")
        if project_id:
            qs = qs.filter(project_id=project_id)
            filters["Project"] = project_id

        # ``user_id`` is allowed for any caller as long as they're either a
        # superuser or scoping the feed to their own id. This lets the SPA's
        # "User Activities" view ask explicitly for ``user_id=<me>`` so that
        # a Compliance Manager (who would otherwise see all audit events
        # courtesy of view_auditevent) gets only their own rows when they
        # open that page. Non-superusers asking for someone else's id are
        # ignored — the existing perm-aware default filter then applies.
        user_id = params.get("user_id")
        if user_id and (user.is_superuser or str(user_id) == str(user.id)):
            qs = qs.filter(user_id=user_id)
            filters["User ID"] = user_id

        return qs, filters

    @staticmethod
    def _category_map(qs, limit=500):
        cat_ids = set(qs.values_list("category_id", flat=True)[:limit])
        if not cat_ids:
            return {}
        return dict(
            EventCategory.objects.using(event_db())
            .filter(id__in=cat_ids)
            .values_list("id", "name")
        )

    def list(self, request):
        qs, _ = self._filtered_queryset(request)
        cat_map = self._category_map(qs)
        data = qs[:500]
        serializer = EventSerializer(data, many=True, context={"category_map": cat_map})
        return Response(serializer.data)

    def _export_data(self, request):
        """Shared helper: apply filters, fetch events, and build lookup maps."""
        qs, filters = self._filtered_queryset(request)
        data = list(qs[:500])
        cat_map = self._category_map(qs)

        project_ids = {ev.project_id for ev in data if ev.project_id}
        project_map: dict[int, str] = {}
        if project_ids:
            # A ``project`` app is an optional consumer integration and
            # events normally carry no project_id, so this branch is usually
            # unreachable.  Guard it anyway so the export never fails if a
            # legacy event with a project_id is present.
            try:
                from project.models import Project
                project_map = dict(
                    Project.objects.filter(id__in=project_ids).values_list("id", "name")
                )
            except (ImportError, LookupError):
                project_map = {}

        return data, filters, cat_map, project_map

    def _log_export(self, request, filters, format_label):
        """Log an export AccessEvent."""
        from django_events.services import log_access
        from django_events.models import AccessEvent as AccessEventModel

        try:
            filter_desc = ", ".join(f"{k}: {v}" for k, v in filters.items())
            description = f"Export Audit Trail {format_label}"
            if filter_desc:
                description += f". Filters: {filter_desc}"
            log_access(
                action=AccessEventModel.Action.EXPORT,
                table_name="event",
                object_id="0",
                category_name="Access Control",
                user=effective_user(request),
                request=request,
                description=description,
            )
        except Exception:
            pass  # Don't fail the export if logging fails

    @action(detail=False, methods=["get"], url_path="export-pdf")
    def export_pdf(self, request):
        """Export filtered events as a PDF document."""
        from django_events.pdf_export import render_events_pdf

        data, filters, cat_map, project_map = self._export_data(request)

        pdf_bytes = render_events_pdf(
            data,
            filters=filters,
            category_map=cat_map,
            project_map=project_map,
        )

        self._log_export(request, filters, "PDF")

        response = HttpResponse(pdf_bytes, content_type="application/pdf")
        response["Content-Disposition"] = 'attachment; filename="audit-trail.pdf"'
        return response

    @action(detail=False, methods=["get"], url_path="export-csv")
    def export_csv(self, request):
        """Export filtered events as a CSV file."""
        from django_events.csv_export import render_events_csv

        data, filters, cat_map, project_map = self._export_data(request)

        csv_text = render_events_csv(
            data,
            category_map=cat_map,
            project_map=project_map,
        )

        self._log_export(request, filters, "CSV")

        response = HttpResponse(csv_text, content_type="text/csv")
        response["Content-Disposition"] = 'attachment; filename="audit-trail.csv"'
        return response


class EventCategorySerializer(drf_serializers.Serializer):
    id = drf_serializers.IntegerField()
    name = drf_serializers.CharField()
    etype = drf_serializers.IntegerField()


class EventCategoryViewSet(viewsets.ViewSet):
    permission_classes = [IsAuthenticated]

    def list(self, request):
        categories = EventCategory.objects.using(event_db()).all().order_by("name")
        return Response(EventCategorySerializer(categories, many=True).data)


