# Changelog

## 0.3.0

- The project is called `django-audit-trail-events`; it was `django-events`.
  The Python module, the app label and the tables are still `django_events`.
- Documentation on <https://django-audit-trail-events.readthedocs.io/>.

## 0.2.3

- Security: a revert or recovery with `EventVersionAdmin` only writes fields the
  user may edit in the form. It could restore a withdrawn superuser flag.
- Security: the event page of an object that `get_queryset` hides is closed.
- Security: more names of query parameters are redacted, such as `mfa_token`.
- Recent events are sealed by a later run (`EVENT_SEAL_DELAY`), and a late event
  no longer breaks the chain.
- Values that are too long or can't be stored no longer lose the event.
- API, CSV and PDF show the acting user, and say when events are missing.
- Verifying the checksums needs little memory.

## 0.2.2

- Security: the `X-Request-ID` of a client is ignored, unless
  `EVENT_TRUST_REQUEST_ID` is set.
- Security: the CSV export also neutralises formulas behind line breaks and
  invisible characters, and those with full-width signs.

## 0.2.1

- Security: with `EVENT_TRUST_PROXY_HEADERS`, the address is counted from the
  right of `X-Forwarded-For`. The client could choose it.

## 0.2.0

- `migrate_reversion` moves the history of django-reversion.
- Support Django 5.2, and user models with integer keys.
- SHA-512 checksums, and stricter permissions, exports and middleware.

## 0.1.0

- First version.
