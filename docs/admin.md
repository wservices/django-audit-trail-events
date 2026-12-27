# Admin

The three streams are in the admin, read-only. Who may see them is decided by
the usual permissions `view_auditevent`, `view_authevent` and
`view_accessevent`.

## History, revert and recovery

`EventVersionAdmin` adds a history to a model you track, similar to
django-reversion:

```python
from django.contrib import admin
from django_events.version_admin import EventVersionAdmin

@admin.register(Order)
class OrderAdmin(EventVersionAdmin, admin.ModelAdmin):
    ...
```

It has to come before `ModelAdmin`. You get:

- the history of an object, with each change compared to the current values;
- **Revert** to the values before or after an event;
- **Recover** for deleted objects.

Each of them is recorded as a new event.

## Permissions

| Action | Needs |
|---|---|
| See the history | View or change permission for the object |
| Revert | Change permission for the object |
| Recover | Add and change permission for the model |

A revert or recovery writes only the fields the user may edit in the form.
Fields that are read-only, excluded or missing in `fieldsets` keep their value,
and a message names them. Superusers restore all fields.

An object that `get_queryset` hides from a user has no history for them either.
This can't be checked for **deleted** objects: everybody with the permissions
above sees all deleted objects of the model.

## What isn't restored

- Excluded fields, such as passwords. A recovered user needs a new password.
- A link to an object that no longer exists. If the field may be empty it is
  emptied, otherwise the recovery fails.
- Files. Only their names are stored.
