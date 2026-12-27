"""Event middleware: request ID assignment and thread-local request storage.

Also provides helper functions to extract user and request context for
event creation — usable from anywhere without passing parameters.
"""
from __future__ import annotations

import ipaddress
import re
import threading
import uuid
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from django.conf import settings
from django.http import HttpRequest

_SENSITIVE_QUERY_KEYS = frozenset({
    "access_token",
    "api_key",
    "apikey",
    "auth",
    "authorization",
    "code",
    "key",
    "otp",
    "pass",
    "passphrase",
    "password",
    "refresh_token",
    "secret",
    "session",
    "signature",
    "token",
})


_SENSITIVE_KEY_PARTS = ("token", "secret", "passw", "passphrase", "credential", "signature", "session")
_SENSITIVE_KEY_ENDINGS = ("key", "otp", "_code", "-code", "jwt")


def _is_sensitive_key(name: str) -> bool:
    """Whether a query parameter's name suggests a secret, such as ``mfa_token``."""
    name = name.strip().lower()
    return (
        name in _SENSITIVE_QUERY_KEYS
        or any(part in name for part in _SENSITIVE_KEY_PARTS)
        or name.endswith(_SENSITIVE_KEY_ENDINGS)
    )


def sanitize_path(full_path: str, max_length: int = 2048) -> str:
    """Redact values of sensitive query parameters before logging a URL path."""
    if not full_path:
        return ""
    if "?" not in full_path:
        return full_path[:max_length]
    parts = urlsplit(full_path)
    pairs = parse_qsl(parts.query, keep_blank_values=True)
    redacted = [
        (k, "REDACTED" if _is_sensitive_key(k) else v)
        for k, v in pairs
    ]
    cleaned = urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(redacted), parts.fragment))
    return cleaned[:max_length]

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

    ua = ua[:512]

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

def _valid_ip(value: str) -> str:
    """Return *value* if it is an IP address, or an empty string."""
    value = value.strip()
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return ""
    return value


def client_ip(request) -> str:
    """Return the client IP.

    Uses ``REMOTE_ADDR`` by default so untrusted callers cannot spoof their
    audit IP via ``X-Forwarded-For`` / ``X-Real-IP``. Set
    ``EVENT_TRUST_PROXY_HEADERS = True`` when Django sits behind a trusted
    reverse proxy that sets those headers.

    A proxy appends the address it received the request from to
    ``X-Forwarded-For``, so what the client sent itself is on the left. Counted
    from the right, the address is the ``EVENT_TRUSTED_PROXY_COUNT``-th: 1 (the
    default) with a single proxy. A proxy that is reached through a unix socket
    adds no address and doesn't count. Too low a number records a proxy's
    address; too high a number one of the client's choice.
    """
    if request is None:
        return ""
    if getattr(settings, "EVENT_TRUST_PROXY_HEADERS", False):
        count = max(int(getattr(settings, "EVENT_TRUSTED_PROXY_COUNT", 1) or 1), 1)
        forwarded = request.META.get("HTTP_X_FORWARDED_FOR") or ""
        addresses = [ip for ip in map(_valid_ip, forwarded.split(",")) if ip]
        if addresses:
            return addresses[-min(count, len(addresses))][:45]
        real = _valid_ip(request.META.get("HTTP_X_REAL_IP") or "")
        if real:
            return real[:45]
    return (request.META.get("REMOTE_ADDR", "") or "")[:45]


def _uuid_or_none(value) -> uuid.UUID | None:
    """Return *value* as a UUID, or None for non-UUID PKs (e.g. integer auth.User)."""
    if isinstance(value, uuid.UUID):
        return value
    if isinstance(value, str):
        try:
            return uuid.UUID(value)
        except ValueError:
            return None
    return None


def get_user_context(user=None) -> dict[str, Any]:
    """Extract user fields for event creation.

    If user is None, tries to get it from the current thread-local request.
    Supports both UUID-PK and integer-PK user models (non-UUID PKs store
    ``user_id=None`` while still recording ``user_login`` and ``user_name``).
    """
    if user is None:
        user = get_current_user()
    if not user or not getattr(user, "is_authenticated", False):
        return {"user_id": None, "user_login": "", "user_name": ""}
    return {
        "user_id": _uuid_or_none(user.pk),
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
        "impersonator_id": _uuid_or_none(real_user.pk),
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
        "client_os": client_os[:255],
        "client_browser": client_browser[:255],
        "request_uuid": getattr(request, "request_id", None) or None,
        "request_path": sanitize_path(request.get_full_path()),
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

    Generates a new UUID, stores it as ``request.request_id`` and returns it in
    the X-Request-ID response header. The header of the incoming request is
    ignored, as the client could choose the id its audit records carry. Set
    ``EVENT_TRUST_REQUEST_ID = True`` only when a proxy in front overwrites it.
    """

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        trusted = getattr(settings, "EVENT_TRUST_REQUEST_ID", False)
        incoming = request.META.get("HTTP_X_REQUEST_ID") if trusted else None
        try:
            request.request_id = uuid.UUID(incoming) if incoming else uuid.uuid4()
        except (ValueError, AttributeError):
            request.request_id = uuid.uuid4()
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
