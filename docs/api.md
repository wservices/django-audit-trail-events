# REST API and exports

```python
urlpatterns = [
    path("api/event/", include("django_events.urls")),
]
```

All addresses are read-only and need a signed-in user.

| Address | Content | Who sees what |
|---|---|---|
| `events/` | All streams together | Own events; all events of a stream with its view permission; superusers everything |
| `events/export-csv/`, `events/export-pdf/` | The same, as a file | The same |
| `audit-events/`, `auth-events/`, `access-events/` | One stream | Only with the view permission of the stream |
| `categories/` | The categories | Everybody signed in |

If `request.su` is set, its permissions count, not those of `request.user`.

```{note}
If your users have integer keys, "own events" are found by login name. Don't
give the name of a deleted user to somebody else, or they see the old events.
```

## Filters

| Parameter | Value |
|---|---|
| `date_from`, `date_to` | A date, such as `2026-12-01`, in UTC. Both days are included. |
| `event_type` | `audit`, `auth` or `access`. Only for `events/`. |
| `category` | The id of a category |
| `action` | The number of an action |
| `project_id` | A UUID |
| `user_id` | A UUID. On `events/`, others than superusers can only give their own. |

A wrong value is answered with status 400.

## Limits

`events/` and the exports return the newest 500 events. The header
`X-Total-Count` of `events/` says how many match. An export that leaves events
out says so: in its last row (CSV) or its header (PDF). Narrow the filters to
get the rest.

The addresses for one stream use the pagination of your project.

## Exports

Each export is recorded as an `AccessEvent`.

In CSV files, a cell that a spreadsheet would run as a formula starts with an
apostrophe. The PDF loads no pictures or other files.
