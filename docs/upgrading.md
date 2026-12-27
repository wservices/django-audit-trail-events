# Upgrading

## To 0.3.0: the new name

The project is now called `django-audit-trail-events`. Another project already
has the name `django-events` on PyPI.

1. Remove the old package first. Both contain the module `django_events`, and
   removing the old one last would delete the files of the new one:

   ```bash
   pip uninstall django-events
   ```

2. Install the new one and change the name in your requirements. See
   {doc}`installation`.

Nothing else changes. The module, the app label and the tables are still called
`django_events`, so there is no migration, and the hash chains stay valid.

## To 0.2.3

- `generate_checksums` skips the last 60 seconds. In tests that seal what they
  just recorded, set `EVENT_SEAL_DELAY = 0`.
- A revert or recovery in the admin writes only the fields the user may edit.
- CSV exports have two more columns, "Acting User Login" and "Acting User
  Name", after "User Full Name".

## To 0.2.2

- `X-Request-ID` of a request is ignored. If your proxy sets it, turn on
  `EVENT_TRUST_REQUEST_ID`.

## To 0.2.1

- The address is counted from the right of `X-Forwarded-For`. With more than
  one proxy, set `EVENT_TRUSTED_PROXY_COUNT`. Events recorded before may have a
  false address if `EVENT_TRUST_PROXY_HEADERS` was on.
