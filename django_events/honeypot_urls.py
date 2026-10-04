from django.urls import path, re_path
from django_events.honeypot import honeypot_view

urlpatterns = [
    re_path(r"^.*$", honeypot_view, name="honeypot"),
]
