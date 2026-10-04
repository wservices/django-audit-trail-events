"""Honeypot endpoints for detecting unauthorized access attempts.

These fake login/admin endpoints are never used by the real application.
Any request to them is a sign of scanning, brute-force, or credential
stuffing activity.  All attempts are logged as AuthEvent(action=SIGN_IN_TRAP).
"""
from __future__ import annotations

import logging
import time

from django.contrib.auth import get_user_model
from django.http import JsonResponse
from django.views.decorators.csrf import csrf_exempt

logger = logging.getLogger(__name__)

User = get_user_model()


@csrf_exempt
def honeypot_view(request, **kwargs):
    """Log every request and return a plausible-looking error after a delay."""
    # Small delay to slow down automated scanners
    time.sleep(1.5)

    # Extract whatever credentials were submitted
    username = (
        request.POST.get("username")
        or request.POST.get("user")
        or request.POST.get("login")
        or request.POST.get("email")
        or ""
    )
    if not username and request.content_type and "json" in request.content_type:
        import json
        try:
            body = json.loads(request.body)
            username = body.get("username") or body.get("user") or body.get("login") or body.get("email") or ""
        except Exception:
            pass

    # Look up if the username matches a real user (for the log)
    user = None
    if username:
        user = User.objects.filter(username=username).first() or User.objects.filter(email=username).first()

    try:
        from django_events.models import AuthEvent
        from django_events.services import log_auth

        user_desc = f"username: '{username}'"
        if user:
            user_desc += f", ID: {user.pk}, exists: true"
        else:
            user_desc += ", exists: false"

        log_auth(
            action=AuthEvent.Action.SIGN_IN_TRAP,
            user=user,
            request=request,
            description=f"Honeypot trap: {request.method} {request.get_full_path()} — {user_desc}",
        )
    except Exception:
        logger.debug("Failed to log honeypot event", exc_info=True)

    return JsonResponse(
        {"detail": "Invalid credentials."},
        status=401,
    )
