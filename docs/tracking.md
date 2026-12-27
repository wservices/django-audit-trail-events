# Tracking models

List the models in `EVENT_TRACKED_MODELS`:

```python
EVENT_TRACKED_MODELS = [
    "shop.Order",
    {
        "model": "shop.Certificate",
        "category": "Certificate",
        "exclude": {"private_key", "passphrase"},
        "m2m": True,
    },
]
```

`model`
: The label of the model, `app_label.ModelName`.

`category`
: The name shown for these events. Default: the name of the class.

`exclude`
: Fields that are never copied into an event.

`m2m`
: Also record changes of the many-to-many relations of the model. Relations
  with a `through` model of your own are not covered; track that model instead.

These are always tracked: the user model, `auth.Group`, and the object
permissions of django-guardian if it is installed.

A label that doesn't exist is skipped, with a message at debug level. Check for
typing errors with `django_events.tracking._tracked_models`.

## Exclude secrets

**An event keeps a copy of the values, and you can't remove it later.** Exclude
every field with a secret, and think about fields where people may enter one,
such as a free text or the body of a request.

These names are excluded in every model:

`password`, `secret`, `secret_key`, `totp_secret`, `api_secret`, `passphrase`,
`private_key`, `encrypted_private_key`, `private_key_data`, `created_at`,
`updated_at`, `created`, `modified`, `last_login`

Only the exact names count. A field called `api_token` has to be listed.

A change of an excluded field alone creates no event. To record that a password
was changed, use `log_auth` or `log_audit`, see {doc}`recording`.

## What isn't seen

Tracking uses the signals of Django, so it misses what sends none:

- `QuerySet.update()`, `bulk_create()` and `bulk_update()`
- plain SQL and changes by other programs
- fixtures loaded with `loaddata`

Call `log_audit` for these if they matter.

## The format of a change

`object_changes` is a list of changed fields:

```python
["~", "status", "draft", "approved"]  # changed: old, new
["+", "status", "draft"]              # added
["-", "status", "draft"]              # removed
```

If the model has a field `status` or `state`, its value is also stored in
`state_before_change` and `state_after_change`. A field `project` is stored in
`project_id`, which has a hash chain of its own.

## Code without a user

In a callback or a task there may be no signed-in user. Name one:

```python
from django_events.middleware import override_current_user

with override_current_user(user):
    order.save()
```
