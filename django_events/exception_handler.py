"""Custom DRF exception handler that logs unauthorized access attempts."""
from __future__ import annotations

import logging

from rest_framework import status
from rest_framework.views import exception_handler as drf_exception_handler

logger = logging.getLogger(__name__)


def audit_exception_handler(exc, context):
    """Wrap the default DRF exception handler to log 403 and 401 responses as AuthEvents."""
    response = drf_exception_handler(exc, context)
    if response is None:
        return None

    if response.status_code not in (status.HTTP_401_UNAUTHORIZED, status.HTTP_403_FORBIDDEN):
        return response

    try:
        from django_events.middleware import sanitize_path
        from django_events.models import AuthEvent
        from django_events.services import log_auth

        request = context.get("request")
        user = getattr(request, "user", None) if request else None
        method = request.method if request else "?"
        path = sanitize_path(request.get_full_path()) if request else "?"

        detail = ""
        if hasattr(exc, "detail"):
            detail = str(exc.detail)[:500]

        description = f"Request not authorized: {method} {path} ({detail})"

        log_auth(
            action=AuthEvent.Action.UNAUTHORIZED_ACCESS,
            user=user if user and getattr(user, "is_authenticated", False) else None,
            request=request,
            description=description,
        )
    except Exception:
        logger.debug("Failed to log unauthorized access event", exc_info=True)

    return response
