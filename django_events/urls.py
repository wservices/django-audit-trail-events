from __future__ import annotations

from rest_framework.routers import DefaultRouter

from . import views

router = DefaultRouter()
router.register(r"events", views.EventViewSet, basename="event")
router.register(r"audit-events", views.AuditEventViewSet, basename="auditevent")
router.register(r"auth-events", views.AuthEventViewSet, basename="authevent")
router.register(r"access-events", views.AccessEventViewSet, basename="accessevent")
router.register(r"categories", views.EventCategoryViewSet, basename="eventcategory")

urlpatterns = router.urls
