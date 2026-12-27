# django-audit-trail-events

An append-only, hash-chained audit trail for Django. It records who changed
what, who signed in and who opened which record, and it can prove later that
nobody edited those records.

It suits projects that need tamper-evident records in the style of GxP or
FDA 21 CFR Part 11. The package gives you the technical part of such a trail;
it doesn't make a system compliant by itself.

- **Three event streams**: data changes, authentication, and record access.
- **Automatic tracking** of the models you list, with the values before and after.
- **SHA-512 hash chains** that reveal an edited or deleted event.
- **A separate database** if you want one, where the application can only add events.
- **An admin** to browse events, and to revert or recover objects.
- **A REST API** with CSV and PDF export.

```{note}
The project was called `django-events` before version 0.3.0. The Python module
is still `django_events`, so imports, settings and tables stay as they are. See
{doc}`upgrading`.
```

## Requirements

- Python 3.11 or newer
- Django 5.2 or newer, Django REST framework 3.15 or newer
- PostgreSQL for the events. SQLite and MySQL don't work, as a migration
  creates a PostgreSQL view.

```{toctree}
:caption: Getting started
:maxdepth: 2

installation
concepts
```

```{toctree}
:caption: Guides
:maxdepth: 2

tracking
recording
database
checksums
admin
api
honeypot
reversion
```

```{toctree}
:caption: Reference
:maxdepth: 2

settings
commands
security
upgrading
changelog
development
```
