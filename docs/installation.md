# Installation

## Install the package

Install it from its Git tag:

```bash
pip install "django-audit-trail-events @ git+https://github.com/wservices/django-audit-trail-events.git@v0.3.0"
```

```{warning}
Don't install `django-events` from PyPI. That is another project with a similar
name.
```

## Add it to your settings

This is the smallest setup. It keeps the events in your main database:

```python
INSTALLED_APPS = [
    # ...
    "django_events",
]

MIDDLEWARE = [
    "django_events.middleware.RequestIDMiddleware",  # first
    # ...
    "django.contrib.auth.middleware.AuthenticationMiddleware",
    "django_events.middleware.AuditRequestMiddleware",  # after authentication
    # ...
]

EVENT_DB_ALIAS = "default"
```

`EVENT_DB_ALIAS` is needed here because the package expects a database called
`event` otherwise. For production, consider {doc}`a separate database <database>`.

`AuditRequestMiddleware` makes the current request available while it is
handled. That is how an event gets its user, address and path without you
passing the request around.

## Create the tables

```bash
python manage.py migrate
```

The user model and `auth.Group` are tracked from now on.

## Check that it works

Change a user in the admin, then:

```python
>>> from django_events.models import AuditEvent
>>> event = AuditEvent.objects.last()
>>> event.get_action_display(), event.table_name, event.user_login
('Update', 'auth_user', 'admin')
>>> event.object_changes
[['~', 'first_name', '', 'Ada']]
```

## Next steps

1. {doc}`List the models to track <tracking>`, and exclude their secret fields.
2. If a proxy is in front of Django, set `EVENT_TRUST_PROXY_HEADERS`. Without
   it, every event has the address of the proxy. See {doc}`settings`.
3. Run {doc}`the checksum commands <checksums>` from cron. Without them, an
   edited event isn't noticed.
