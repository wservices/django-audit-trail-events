import json
import os
import time
import uuid
from datetime import datetime, timezone

from django.core.exceptions import ValidationError
from django.db import models


class _UUIDEncoder(json.JSONEncoder):
    """JSON encoder that handles UUID objects."""
    def default(self, obj):
        if isinstance(obj, uuid.UUID):
            return str(obj)
        return super().default(obj)


# Monkey-patch the default JSON encoder to handle UUIDs globally
_original_default = json.JSONEncoder.default


def _patched_default(self, obj):
    if isinstance(obj, uuid.UUID):
        return str(obj)
    return _original_default(self, obj)


json.JSONEncoder.default = _patched_default


class UUID7(uuid.UUID):
    """UUID subclass with UUIDv7 timestamp extraction properties.

    Allows ``instance.pk.timestamp_ms`` and ``instance.pk.datetime``
    on any model that uses :class:`UUIDField` with version 7.
    """

    @property
    def timestamp_ms(self) -> int:
        """Millisecond Unix timestamp encoded in the first 48 bits."""
        return int(self.hex[:12], 16)

    @property
    def datetime(self) -> datetime:
        """UTC datetime extracted from the UUIDv7 timestamp."""
        return datetime.fromtimestamp(self.timestamp_ms / 1000, tz=timezone.utc)

    @classmethod
    def lowest_at(cls, timestamp: float) -> "UUID7":
        """The lowest UUIDv7 of a Unix time in seconds, for range queries."""
        ms = max(0, int(timestamp * 1000)) & 0xFFFF_FFFF_FFFF
        return cls(int=(ms << 80) | (0x7 << 76) | (0b10 << 62))

    @staticmethod
    def range_prefix(date_str: str, start: bool = True) -> str:
        """Convert an ISO date string to a UUIDv7 hex prefix for range queries.

        If start=True, returns the lowest possible UUIDv7 for that date (00:00:00).
        If start=False, returns the highest possible UUIDv7 for that date (23:59:59.999).
        """
        dt = datetime.fromisoformat(date_str)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)

        if not start:
            dt = dt.replace(hour=23, minute=59, second=59, microsecond=999999)

        ts_ms = int(dt.timestamp() * 1000) & 0xFFFF_FFFF_FFFF
        high = (ts_ms << 16) | (0x7 << 12) | (0xFFF if not start else 0x000)
        low = (0b10 << 62) | (0x3FFF_FFFF_FFFF_FFFF if not start else 0)
        return f"{high:016x}{low:016x}"


def uuidv7() -> UUID7:
    """Generate a UUIDv7 (RFC 9562)."""
    value = bytearray(os.urandom(16))
    timestamp = int(time.time() * 1000)

    value[0] = (timestamp >> 40) & 0xFF
    value[1] = (timestamp >> 32) & 0xFF
    value[2] = (timestamp >> 24) & 0xFF
    value[3] = (timestamp >> 16) & 0xFF
    value[4] = (timestamp >> 8) & 0xFF
    value[5] = timestamp & 0xFF

    value[6] = (value[6] & 0x0F) | 0x70
    value[8] = (value[8] & 0x3F) | 0x80

    return UUID7(bytes=bytes(value))


class UUIDField(models.UUIDField):
    """
    A custom UUID field that generates different UUID versions.

    Values are returned as :class:`UUID7` instances when version 7 is used,
    enabling ``instance.pk.timestamp_ms`` and ``instance.pk.datetime``.
    """

    def __init__(
        self,
        version: int | None = None,
        *args,
        **kwargs,
    ):
        if kwargs.get("null"):
            kwargs.setdefault("default", None)
        elif version:
            if version == 2:
                raise ValidationError("UUID version 2 is not supported.")
            if version < 1 or version > 7:
                raise ValidationError("UUID version must be between 1 and 7.")

            version_map = {
                1: uuid.uuid1,
                3: uuid.uuid3,
                4: uuid.uuid4,
                5: uuid.uuid5,
                7: uuidv7,
            }
            kwargs.setdefault("default", version_map[version])
        else:
            kwargs.setdefault("default", uuidv7)

        if version:
            if version == 2:
                raise ValidationError("UUID version 2 is not supported.")
            if version < 1 or version > 7:
                raise ValidationError("UUID version must be between 1 and 7.")

        self._uuid_version = version or 7
        super().__init__(*args, **kwargs)

    def from_db_value(self, value, expression, connection):
        if value is None:
            return value
        if not isinstance(value, uuid.UUID):
            value = uuid.UUID(value)
        if self._uuid_version == 7 and not isinstance(value, UUID7):
            return UUID7(int=value.int)
        return value

    def to_python(self, value):
        value = super().to_python(value)
        if value is not None and self._uuid_version == 7 and not isinstance(value, UUID7):
            return UUID7(int=value.int)
        return value
