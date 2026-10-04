from django.apps import AppConfig


class EventConfig(AppConfig):
    """Append-only audit/auth/access event trail."""

    name = "django_events"
    verbose_name = "Event Audit Trail"

    def ready(self):
        from django_events.tracking import register_all
        register_all()
