# Recording events yourself

```python
from django_events.models import AccessEvent, AuditEvent, AuthEvent
from django_events.services import log_access, log_audit, log_auth
```

All arguments are keywords. Each function stores the event and returns it. It
raises an error if that fails.

## A change of data

```python
log_audit(
    action=AuditEvent.Action.UPDATE,
    table_name="shop_certificate",
    object_id=certificate.pk,
    category_name="Certificate",
    description="Certificate revoked.",
    request=request,
)
```

Further arguments: `project_id`, `object_changes`, `object_before_change`,
`object_after_change`, `state_before_change`, `state_after_change` and
`signature_meaning`.

## Authentication

```python
log_auth(action=AuthEvent.Action.PASSWORD_CHANGED, user=user, request=request)
```

Signing in and out isn't recorded by itself. Connect it to the signals of
Django:

```python
from django.contrib.auth.signals import user_logged_in
from django.dispatch import receiver

@receiver(user_logged_in)
def record_sign_in(sender, request, user, **kwargs):
    log_auth(action=AuthEvent.Action.SIGN_IN, user=user, request=request)
```

To record each answer with status 401 or 403 of Django REST framework:

```python
REST_FRAMEWORK = {
    "EXCEPTION_HANDLER": "django_events.exception_handler.audit_exception_handler",
}
```

## Access to a record

```python
log_access(
    action=AccessEvent.Action.DOWNLOAD,
    table_name="shop_invoice",
    object_id=invoice.pk,
    category_name="Invoice",
    request=request,
)
```

## Arguments they share

| Argument | Meaning |
|---|---|
| `user` | The user. Default: the user of the current request. |
| `request` | The request. Default: the current one, from `AuditRequestMiddleware`. |
| `description` | A text for people. Sign-in and access events get one if you leave it out. |
| `actor_label` | A name for a machine, such as `"token:backup"`. Used only when there is no user. |
| `reason_id`, `reason_custom_text` | Why it was done: an `EventReason`, or a free text. |
| `db_name` | The label of the database. Default: `EVENT_DB_NAME`. |

```{warning}
Never put a password, a key or a token in `description` or in the values. It
can't be removed later.
```
