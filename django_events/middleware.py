"""Event middleware: request ID assignment and thread-local request storage.

Also provides helper functions to extract user and request context for
event creation — usable from anywhere without passing parameters.
"""
from __future__ import annotations

import re
import threading
import uuid
from typing import Any

from django.http import HttpRequest

_thread_locals = threading.local()


# ---------------------------------------------------------------------------
# Thread-local accessors
# ---------------------------------------------------------------------------

def get_current_request() -> HttpRequest | None:
    """Return the current request from thread-local storage."""
    return getattr(_thread_locals, "request", None)


def get_current_user():
    """Return the current *effective* user, or None.

    Prefers ``request.su`` (the impersonation-aware effective user) so audit
    events are attributed to the user actions are being performed *as*; falls
    back to ``request.user`` for paths that haven't gone through the
    ``RequestSwitchUserMiddleware`` (e.g. management commands).
    """
    request = get_current_request()
    if request is None:
        return None
    user = getattr(request, "su", None) or getattr(request, "user", None)
    if user is not None and getattr(user, "is_authenticated", False):
        return user
    return None


# ---------------------------------------------------------------------------
# User-Agent parsing
# ---------------------------------------------------------------------------

_OS_PATTERNS = [
    (re.compile(r"Windows NT 10\.0"), "Windows 10"),
    (re.compile(r"Windows NT 11\.0"), "Windows 11"),
    (re.compile(r"Windows NT 6\.3"), "Windows 8.1"),
    (re.compile(r"Windows NT 6\.2"), "Windows 8"),
    (re.compile(r"Windows NT 6\.1"), "Windows 7"),
    (re.compile(r"Windows NT (\S+)"), "Windows \\1"),
    (re.compile(r"Mac OS X ([\d_]+)"), "macOS"),
    (re.compile(r"Android ([\d.]+)"), "Android \\1"),
    (re.compile(r"iPhone OS ([\d_]+)"), "iOS"),
    (re.compile(r"iPad.*OS ([\d_]+)"), "iPadOS"),
    (re.compile(r"Linux"), "Linux"),
    (re.compile(r"CrOS"), "ChromeOS"),
]

_BROWSER_PATTERNS = [
    (re.compile(r"Edg/([\d.]+)"), "Edge"),
    (re.compile(r"OPR/([\d.]+)"), "Opera"),
    (re.compile(r"Vivaldi/([\d.]+)"), "Vivaldi"),
    (re.compile(r"Firefox/([\d.]+)"), "Firefox"),
    (re.compile(r"Version/([\d.]+).*Safari/"), "Safari"),
    (re.compile(r"Chrome/([\d.]+)"), "Chrome"),
    (re.compile(r"MSIE ([\d.]+)"), "IE"),
    (re.compile(r"Trident/.*rv:([\d.]+)"), "IE"),
]


def parse_user_agent(ua: str) -> tuple[str, str]:
    """Parse a User-Agent string into (os, browser) labels.

    Returns short human-readable strings like ("Windows 10", "Chrome 120.0").
    """
    if not ua:
        return ("", "")

    client_os = ""
    for pattern, label in _OS_PATTERNS:
        m = pattern.search(ua)
        if m:
            client_os = pattern.sub(label, m.group(0))
            break

    client_browser = ""
    for pattern, name in _BROWSER_PATTERNS:
        m = pattern.search(ua)
        if m:
            client_browser = f"{name} {m.group(1)}"
            break

    return (client_os, client_browser)


# ---------------------------------------------------------------------------
# Context helpers — usable from anywhere
# ---------------------------------------------------------------------------

def client_ip(request) -> str:
    """Return the real client IP, honoring reverse-proxy headers.

    Order:

    1. ``X-Forwarded-For`` — leftmost entry is the original client when
       the proxy is correctly configured to overwrite the header rather
       than append to it.  Comma-separated chain ``client, proxy1, proxy2``.
    2. ``X-Real-IP`` — single-value alternative some proxies use.
    3. ``REMOTE_ADDR`` — falls back to the TCP peer (the proxy itself
       when one is in front of Django).

    The reverse proxy is assumed to strip any client-supplied
    ``X-Forwarded-*`` headers before adding its own. Returns ``""`` if
    nothing is set.
    """
    if request is None:
        return ""
    xff = request.META.get("HTTP_X_FORWARDED_FOR", "")
    if xff:
        first = xff.split(",", 1)[0].strip()
        if first:
            return first
    real = request.META.get("HTTP_X_REAL_IP", "").strip()
    if real:
        return real
    return request.META.get("REMOTE_ADDR", "") or ""


def get_user_context(user=None) -> dict[str, Any]:
    """Extract user fields for event creation.

    If user is None, tries to get it from the current thread-local request.
    """
    if user is None:
        user = get_current_user()
    if not user or not getattr(user, "is_authenticated", False):
        return {"user_id": None, "user_login": "", "user_name": ""}
    return {
        "user_id": user.pk,
        "user_login": getattr(user, "username", ""),
        "user_name": user.get_full_name() if hasattr(user, "get_full_name") else "",
    }


def get_impersonation_context(request=None) -> dict[str, Any]:
    """Extract impersonator fields if impersonation is active.

    Detects impersonation via ``request.user != request.su`` — i.e. the real
    authenticated token owner differs from the effective user.  Returns a
    dict with impersonator_id/login/name, all empty when no impersonation
    is in effect.
    """
    empty = {"impersonator_id": None, "impersonator_login": "", "impersonator_name": ""}
    if request is None:
        request = get_current_request()
    if request is None:
        return empty

    real_user = getattr(request, "user", None)
    su = getattr(request, "su", None)
    if real_user is None or su is None:
        return empty
    if not getattr(real_user, "is_authenticated", False):
        return empty
    if getattr(real_user, "pk", None) == getattr(su, "pk", None):
        return empty

    return {
        "impersonator_id": real_user.pk,
        "impersonator_login": getattr(real_user, "username", ""),
        "impersonator_name": real_user.get_full_name() if hasattr(real_user, "get_full_name") else "",
    }


def get_request_context(request=None) -> dict[str, str]:
    """Extract request fields for event creation.

    If request is None, tries to get it from the current thread-local.
    Parses User-Agent into client_os and client_browser.
    """
    if request is None:
        request = get_current_request()
    if not request:
        return {}
    ua = request.META.get("HTTP_USER_AGENT", "")
    client_os, client_browser = parse_user_agent(ua)
    return {
        # client_ip() walks X-Forwarded-For / X-Real-IP so the audit
        # trail records the original client, not the reverse proxy.
        "remote_ip": client_ip(request),
        "client_os": client_os,
        "client_browser": client_browser,
        "request_uuid": getattr(request, "request_id", None) or None,
        "request_path": request.get_full_path()[:2048],
    }


class override_current_user:
    """Context manager to temporarily set a user in thread-local storage.

    Useful for anonymous code paths (e.g. OnlyOffice callbacks) where
    the user is known from the payload but not from the Django request.

    Usage::

        from django_events.middleware import override_current_user

        with override_current_user(user):
            lock.save()  # signal handler sees this user
    """

    def __init__(self, user):
        self._user = user
        self._prev_request = None

    def __enter__(self):
        self._prev_request = getattr(_thread_locals, "request", None)
        # Create a minimal fake request-like object with the user attached
        fake = type("_FakeRequest", (), {
            "user": self._user,
            "META": getattr(self._prev_request, "META", {}),
            "request_id": getattr(self._prev_request, "request_id", None),
            "get_full_path": lambda self_: getattr(self._prev_request, "get_full_path", lambda: "")(),
        })()
        _thread_locals.request = fake
        return self

    def __exit__(self, *exc):
        _thread_locals.request = self._prev_request
        return False


class RequestIDMiddleware:
    """Attach a stable request ID to each request for audit logging.

    Reads X-Request-ID from the incoming request header if present,
    otherwise generates a new UUID. Stores it as ``request.request_id``
    and echoes it back in the response header.
    """

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        incoming = request.META.get("HTTP_X_REQUEST_ID")
        request.request_id = uuid.UUID(incoming) if incoming else uuid.uuid4()
        response = self.get_response(request)
        response["X-Request-ID"] = str(request.request_id)
        return response


class AuditRequestMiddleware:
    """Store the current request in thread-local storage for signal handlers."""

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        _thread_locals.request = request
        try:
            response = self.get_response(request)
        finally:
            _thread_locals.request = None
        return response
