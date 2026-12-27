# Concepts

## The three streams

| Model | Records | Actions |
|---|---|---|
| `AuditEvent` | Changes of data | Create, Update, Delete, Link, Unlink |
| `AuthEvent` | Authentication | Sign in, Sign out, Password reset request, Password changed, User locked, Unauthorized access attempt, Unsupported browser, Sign in trap, Upload abort |
| `AccessEvent` | Access to records | View, Pre-view, History view, Edit, Download, Export |

"Link" and "Unlink" are changes of a many-to-many relation.

`Event` is a read-only model over a database view that joins the three.

## Append-only

`save()` on a stored event and `delete()` raise `RuntimeError`. To correct a
mistake, record another event.

This protects against mistakes in your code, not against somebody with access
to the database. `QuerySet.update()`, `QuerySet.delete()` and plain SQL still
work if the database role allows them. Two things close that gap:

- a database role that may only read and insert, see {doc}`database`;
- the hash chains, which reveal a change afterwards, see {doc}`checksums`.

## What an event contains

| Fields | Content |
|---|---|
| `id` | A UUIDv7. It holds the time, which `event.timestamp` returns. |
| `user_id`, `user_login`, `user_name` | The user the action was performed as. `user_id` is empty when your user model has integer keys. |
| `impersonator_id`, `impersonator_login`, `impersonator_name` | The user who really acted, if they had switched to another account. |
| `remote_ip`, `client_os`, `client_browser` | Where the request came from. |
| `request_uuid`, `request_path` | The request. Secrets in the query string are replaced. |
| `category`, `description`, `reason`, `reason_custom_text` | What happened, for people. |
| `table_name`, `object_id`, `project_id` | The object, for audit and access events. |
| `object_changes`, `object_before_change`, `object_after_change` | The change, for audit events. |

Login and name are copied, so an event stays readable after the user is
deleted.

## Order

UUIDv7 ids sort by time, to the millisecond. Two events of the same
millisecond have no defined order.

## Acting as another user

If your project lets staff act as a customer, set `request.su` to that customer
in a middleware and leave `request.user` as it is. Events then name the
customer as the user and the member of staff as the impersonator.

## When an event can't be stored

Tracking never stops your application. If an event can't be written, the error
is logged by the logger `django_events.tracking` and the change itself stays.
Watch that logger. The `log_*` functions raise the error instead, and leave the
decision to you.

Values that don't fit are shortened, and characters PostgreSQL refuses are
replaced.
