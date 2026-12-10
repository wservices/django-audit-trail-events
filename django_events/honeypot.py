"""Honeypot endpoints for detecting unauthorized access attempts.

These fake login/admin endpoints are never used by the real application.
Any request to them is a sign of scanning, brute-force, or credential
stuffing activity.  All attempts are logged as AuthEvent(action=SIGN_IN_TRAP).
"""
from __future__ import annotations

import json
import logging
import re
import time

from django.conf import settings
from django.contrib.auth import get_user_model
from django.http import JsonResponse
from django.views.decorators.csrf import csrf_exempt

from django_events.middleware import sanitize_path

logger = logging.getLogger(__name__)

_CONTROL_CHARS_RE = re.compile(r"[\r\n\t\x00-\x1f\x7f]")
_MAX_USERNAME_LOG_LEN = 150
_MAX_HONEYPOT_DELAY = 2.0


def _sanitize_username(raw) -> str:
    if not isinstance(raw, str):
        return ""
    return _CONTROL_CHARS_RE.sub(" ", raw).strip()[:_MAX_USERNAME_LOG_LEN]


@csrf_exempt
def honeypot_view(request, **kwargs):
    """Log every request and return a plausible-looking error."""
    # Optional delay (disabled by default to avoid synchronous worker exhaustion).
    delay = getattr(settings, "EVENT_HONEYPOT_DELAY", 0.0)
    try:
        delay_val = min(max(float(delay), 0.0), _MAX_HONEYPOT_DELAY)
    except (TypeError, ValueError):
        delay_val = 0.0
    if delay_val > 0:
        time.sleep(delay_val)

    # Extract submitted username/login identifier (never log passwords).
    raw_username = (
        request.POST.get("username")
        or request.POST.get("user")
        or request.POST.get("login")
        or request.POST.get("email")
        or ""
    )
    if not raw_username and request.content_type and "json" in request.content_type:
        try:
            body = json.loads(request.body[:4096])
            if isinstance(body, dict):
                raw_username = (
                    body.get("username")
                    or body.get("user")
                    or body.get("login")
                    or body.get("email")
                    or ""
                )
        except Exception:
            pass

    username = _sanitize_username(raw_username)

    user = None
    if username:
        User = get_user_model()
        user = User.objects.filter(username=username).first() or User.objects.filter(email=username).first()

    try:
        from django_events.models import AuthEvent
        from django_events.services import log_auth

        user_desc = f"username: '{username}'"
        if user:
            user_desc += f", ID: {user.pk}, exists: true"
        else:
            user_desc += ", exists: false"

        safe_path = sanitize_path(request.get_full_path())
        log_auth(
            action=AuthEvent.Action.SIGN_IN_TRAP,
            user=user,
            request=request,
            description=f"Honeypot trap: {request.method} {safe_path} — {user_desc}",
        )
    except Exception:
        logger.debug("Failed to log honeypot event", exc_info=True)

    return JsonResponse(
        {"detail": "Invalid credentials."},
        status=401,
    )
