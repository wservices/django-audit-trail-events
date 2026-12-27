# A separate database

With the events in a database of their own, the application can use a role that
may add events but not change them. Somebody who takes over the application then
can't clean up the trail.

## Settings

```python
DATABASES = {
    "default": {...},
    "event": env.db("EVENT_DATABASE_URL"),                  # may read and insert
    "event_migrate": env.db("EVENT_MIGRATE_DATABASE_URL"),  # owner of the tables
}
DATABASE_ROUTERS = ["django_events.router.EventsDatabaseRouter"]
EVENT_DB_ALIAS = "event"
```

Both aliases point to the same database. The router sends reading and writing
to `event`, and lets migrations run only on `event_migrate`.

```{important}
Give the login of `event_migrate` only to the job that runs the migrations, not
to the web process. If the running application knows the owner's login, the
limited role protects nothing.

For the web process, let `event_migrate` be a copy of `event` when
`EVENT_MIGRATE_DATABASE_URL` isn't set.
```

## Roles

```sql
CREATE ROLE events_owner LOGIN PASSWORD '...';
CREATE ROLE events_app LOGIN PASSWORD '...';
CREATE DATABASE myproject_events OWNER events_owner;
```

Create the tables:

```bash
python manage.py migrate --database=event_migrate
```

Then, as `events_owner` in the new database:

```sql
GRANT USAGE ON SCHEMA public TO events_app;
GRANT SELECT, INSERT ON ALL TABLES IN SCHEMA public TO events_app;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO events_app;
ALTER DEFAULT PRIVILEGES IN SCHEMA public
    GRANT SELECT, INSERT ON TABLES TO events_app;
ALTER DEFAULT PRIVILEGES IN SCHEMA public
    GRANT USAGE, SELECT ON SEQUENCES TO events_app;
```

Categories and reasons are ordinary data that can be edited in the admin. With
this role that fails, unless you also grant `UPDATE` and `DELETE` on
`django_events_eventcategory` and `django_events_eventreason`.

## Check it

```sql
SELECT has_table_privilege('events_app', 'django_events_auditevent', 'UPDATE');  -- f
SELECT has_table_privilege('events_app', 'django_events_auditevent', 'DELETE');  -- f
```

## What a second database changes

- An event is stored even if the transaction of the change is rolled back
  afterwards. The trail may then show a change that didn't happen.
- Back up both databases.
