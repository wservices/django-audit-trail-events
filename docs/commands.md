# Commands

`generate_checksums`
: Seals new events. See {doc}`checksums`.

`verify_checksums`
: Verifies the chains. Ends with status 1 if one is broken.
  `--stream audit|auth|access` verifies only that stream and can be repeated;
  `--quiet` prints only problems.

`migrate_reversion`
: Moves the versions of django-reversion. See {doc}`reversion`.
  `--dry-run`, `--model app.Model` (can be repeated), `--exclude-fields a,b`,
  `--batch-size 500`, `--reversion-db default`, `--seal`.

`record_deployment`
: Records a release as an audit event, with the commit and the latest
  migrations. Run it at the end of a deployment. `--repo` is the Git checkout,
  by default the parent of `BASE_DIR`; `--migrations` is how many to list.
  The environment variables `DEPLOY_ACTOR` and `DEPLOY_RUN_URL` add who
  started it and a link to the run.
