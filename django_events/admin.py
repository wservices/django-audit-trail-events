from django.contrib import admin

from django_events.conf import event_db

from django_events.models import (
    AccessEvent,
    AuditEvent,
    AuthEvent,
    EventCategory,
    EventReason,
)


@admin.register(EventCategory)
class EventCategoryAdmin(admin.ModelAdmin):
    list_display = ("id", "name", "etype")
    search_fields = ("name",)


@admin.register(EventReason)
class EventReasonAdmin(admin.ModelAdmin):
    list_display = ("id", "reason_code", "action", "category", "archived_at")
    search_fields = ("reason_code", "reason_text")
    list_filter = ("category",)


class _ReadOnlyEventAdmin(admin.ModelAdmin):
    """Base admin for immutable event records."""

    def has_add_permission(self, request):
        return False

    def has_change_permission(self, request, obj=None):
        return False

    def has_delete_permission(self, request, obj=None):
        return False

    def get_queryset(self, request):
        return super().get_queryset(request).using(event_db())

    @admin.display(description="Timestamp", ordering="id")
    def event_timestamp(self, obj):
        ts = obj.timestamp
        if ts is None:
            return "—"
        return ts.strftime("%Y-%m-%d %H:%M:%S")

    ordering = ("-id",)


@admin.register(AuditEvent)
class AuditEventAdmin(_ReadOnlyEventAdmin):
    list_display = ("event_timestamp", "action", "table_name", "object_id", "user_login", "description")
    search_fields = ("table_name", "object_id", "user_login", "description")
    list_filter = ("action",)


@admin.register(AuthEvent)
class AuthEventAdmin(_ReadOnlyEventAdmin):
    list_display = ("event_timestamp", "action", "user_login", "description", "remote_ip")
    search_fields = ("user_login", "description")
    list_filter = ("action",)


@admin.register(AccessEvent)
class AccessEventAdmin(_ReadOnlyEventAdmin):
    list_display = ("event_timestamp", "action", "table_name", "object_id", "user_login")
    search_fields = ("table_name", "object_id", "user_login")
    list_filter = ("action",)
