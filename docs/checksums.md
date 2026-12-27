# Checksums

Each stream has a hash chain. The checksum of an event covers its content and
the checksum of the event before it, so an edited or deleted event no longer
fits.

- `entry` is the SHA-512 hash of the content of the event.
- `global_chain` is the hash of the previous `global_chain` and `entry`.
- `project_chain` is the same within one `project_id`, for audit and access
  events.

## Run it from cron

```text
*/15 * * * *  python manage.py generate_checksums > /dev/null
20 4 * * *    python manage.py verify_checksums --quiet
```

`generate_checksums` seals new events. Until then an event isn't protected.
Several runs at once don't disturb each other.

Events of the last minute wait for the next run, as an older event may still be
on its way into the database. `EVENT_SEAL_DELAY` changes that time.

`verify_checksums` recomputes everything. It ends with status 1 if something
doesn't fit.

## What a report means

| Message | Meaning |
|---|---|
| `OK` | Everything is sealed and fits. |
| `OK (unsealed tail)` | The newest events aren't sealed yet. Normal. |
| `content altered at event …` | The event was edited after it was sealed. |
| `chain link broken at event …` | A checksum was edited or removed. |
| `project chain link broken at event …` | The same, in the chain of a project. |
| `orphaned checksum(s)` | Sealed events were deleted. |
| `unsealed gap in sealed prefix at event …` | An event appeared among sealed ones: it was inserted with an earlier time, stored later than `EVENT_SEAL_DELAY`, or its checksum was removed. |

Treat a broken chain as an incident. Keep a copy of the database before you do
anything else, and don't create the checksums again: that would hide the
change.

## Limits

The hashes use no secret key. Whoever can write to the event tables **and** the
checksum tables without limits can compute a new chain that fits. To notice
that too, store the newest `global_chain` of each stream elsewhere from time to
time, for example in a log on another machine:

```python
from django_events.models import AuditEventChecksum

last = AuditEventChecksum.objects.order_by("-id").first()
print(last.id, last.global_chain)
```

Later, compare it with the value stored for that id.

A sealed event proves that it hasn't changed since it was sealed. It doesn't
prove that it was true when it was recorded.
