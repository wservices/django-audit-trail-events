# AGENTS.md — django-audit-trail-events

Instructions for AI coding agents working in this repository.

**Product:** a reusable append-only audit/auth/access event trail for
Django. GxP / FDA 21 CFR Part 11 style evidence layer — tamper-evidence and
immutability are the product. Public open-source repository (MIT).

## The load-bearing contracts

1. **Append-only.** Event rows are never updated or deleted — in code
   (`EventRecord.save`/`delete` raise), in admin (read-only), and in your
   changes. A mistake is corrected by a compensating entry. The checksum
   chains (`generate_checksums` / `verify_checksums`) must keep detecting
   tampering — never weaken them.
2. **Never log PII, secrets, passwords, keys, document content, or
   biometric data into events.** `description` carries labels, ids and
   reason codes only. Sensitive model fields go into the model's tracking
   `exclude` set (see `tracking.GLOBAL_EXCLUDED_FIELDS` and the
   `EVENT_TRACKED_MODELS` entries), never into snapshots.
3. **Plain Django naming.** The app label is the default `django_events`;
   tables use Django's default naming. Do not add custom `label` or
   `db_table` overrides.

## Conventions

- Call shapes change only additively (e.g. the `actor_label` kwarg) and stay
  backwards compatible — consumers pin call sites.
- Consumer-specific imports do not belong here. Optional integrations
  (guardian, mptt, widgets, project) stay guarded `ImportError`-only
  imports; consumer model registration goes through
  `settings.EVENT_TRACKED_MODELS`, never through hardcoded imports in
  `tracking.py`.
- `EVENT_DB_ALIAS` is the single-DB collapse knob; `EVENT_DB_NAME` sets the
  logical label written into rows. The dedicated-database production
  pattern (`event` + `event_migrate` aliases + `EventsDatabaseRouter`) must
  keep working — that is what `testproject/settings_split.py` pins.
- The migrations contain a Postgres view: **SQLite is not an option**;
  tests always run against the throwaway cluster from
  `scripts/ci-postgres.sh`.

## Validation ritual (must be green before any commit)

```bash
python3 -m venv .venv && .venv/bin/pip install -e .[dev]
./scripts/test.sh
```

i.e. `django check` on `testproject.settings` and
`testproject.settings_split`, the full suite on the single-DB harness, and
`django_events.test_router_isolation` on the split harness. Do not weaken
assertions to get green — adapt the harness instead.

## Git

- Commit as coherent units; clear messages (what + why).
- **Do not push** unless the user explicitly asks; never force-push.
- Tags mark releases (`v0.1.0`, …); consumers pin the tag in their
  requirements.
- **This is a public open-source repository (MIT).** Never commit secrets,
  internal infrastructure details, customer data, or any company/product
  branding — the package and its docs must stay neutral and generic.
