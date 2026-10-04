"""Permission classes used by the event API viewsets.

The single permission class the event API needs. Evaluates against the *effective* user — ``request.su``
when an impersonation middleware provides one, else ``request.user``.
"""
from __future__ import annotations

from rest_framework.permissions import SAFE_METHODS, BasePermission


def effective_user(request):
    """The user permission checks evaluate against (impersonation-aware)."""
    return getattr(request, "su", None) or request.user


class ModelPermission(BasePermission):
    """Enforce ``view_<model>`` for reads and ``add/change/delete_<model>`` for writes."""

    def has_permission(self, request, view) -> bool:
        user = effective_user(request)
        if not user or not user.is_authenticated:
            return False
        queryset = getattr(view, "queryset", None)
        model = getattr(queryset, "model", None)
        if model is None:
            return False
        opts = model._meta
        if request.method in SAFE_METHODS:
            perm = f"{opts.app_label}.view_{opts.model_name}"
        elif request.method == "POST":
            perm = f"{opts.app_label}.add_{opts.model_name}"
        elif request.method in ("PUT", "PATCH"):
            perm = f"{opts.app_label}.change_{opts.model_name}"
        else:
            perm = f"{opts.app_label}.delete_{opts.model_name}"
        return user.has_perm(perm)
