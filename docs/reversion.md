# Moving from django-reversion

`migrate_reversion` turns the versions of django-reversion into audit events.
They keep their original time.

1. List your models in `EVENT_TRACKED_MODELS`, with their excluded fields.
   Those are left out of the old versions too.
2. See how many versions there are:

   ```bash
   python manage.py migrate_reversion --dry-run
   ```

3. Move them **before** you run `generate_checksums` for the first time:

   ```bash
   python manage.py migrate_reversion --seal
   ```

```{important}
Old events can't be added among events that are already sealed.
`generate_checksums` leaves them out, and `verify_checksums` reports a gap.
```

You can run it again: versions that were moved are skipped.

The first version of an object becomes a "Create" event and the others become
"Update". Versions whose data can't be read are skipped and named.

To leave out further fields:

```bash
python manage.py migrate_reversion --exclude-fields=api_key,token
```

Then replace `VersionAdmin` with {doc}`EventVersionAdmin <admin>`.
