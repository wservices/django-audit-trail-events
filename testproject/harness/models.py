"""Harness models: the minimal user the package's tests need.

UUIDv7 primary key (via the package's own vendored field) so event rows
reference users the same way the consumer platforms do.
"""
from __future__ import annotations

from django.contrib.auth.models import AbstractUser

from django_events.fields import UUIDField


class User(AbstractUser):
    id = UUIDField(primary_key=True, editable=False, version=7, verbose_name="ID")

    class Meta(AbstractUser.Meta):
        pass
