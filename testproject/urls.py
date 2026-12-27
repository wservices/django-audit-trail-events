"""Harness URL configuration for the django-audit-trail-events test project."""
from django.contrib import admin
from django.urls import include, path

urlpatterns = [
    path("admin/", admin.site.urls),
    path("api/event/", include("django_events.urls")),
]
